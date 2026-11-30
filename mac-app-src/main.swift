// PairTransfer —— SMB 双向互访助手(macOS 原生版)
//   ① 一键把 Mac 文件夹共享给 Windows(一键还原完整撤销)
//   ② 实时状态总览(共享点、Windows 活动连接)
import AppKit
import WebKit
import Darwin
import SystemConfiguration

// MARK: - 路径与全局

let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
let dataDir = ProcessInfo.processInfo.environment["PAIRTRANSFER_DATA_DIR"]
    ?? homeDir + "/Library/Application Support/PairTransfer"
let stateFile = dataDir + "/smb-state.txt"
let appLogFile = dataDir + "/pair-transfer.log"
let connFile = dataDir + "/mac-conn.txt"
let sharesCacheFile = dataDir + "/shares-cache.json"
let smbdPlist = "/System/Library/LaunchDaemons/com.apple.smbd.plist"

// MARK: - 日志

final class LogStore {
    static let shared = LogStore()
    var silent = false
    private var lines: [String] = []
    private let lock = NSLock()
    private let fmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    func add(_ msg: String) {
        let line = "[" + fmt.string(from: Date()) + "] " + msg
        lock.lock()
        lines.append(line)
        if lines.count > 300 { lines.removeFirst(lines.count - 300) }
        try? FileManager.default.createDirectory(atPath: dataDir, withIntermediateDirectories: true)
        if let h = FileHandle(forWritingAtPath: appLogFile) {
            _ = try? h.seekToEnd()
            try? h.write(contentsOf: Data((line + "\n").utf8))
            try? h.close()
        } else {
            try? (line + "\n").write(toFile: appLogFile, atomically: true, encoding: .utf8)
        }
        lock.unlock()
        if !silent { print(line) }
    }

    func tail(_ n: Int) -> String {
        lock.lock()
        defer { lock.unlock() }
        return lines.suffix(n).joined(separator: "\n")
    }
}

func log(_ s: String) { LogStore.shared.add(s) }

// MARK: - 进程执行

struct Cmd {
    let code: Int32
    let out: String
    var ok: Bool { code == 0 }
}

func run(_ exe: String, _ args: [String]) -> Cmd {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do {
        try p.run()
    } catch {
        return Cmd(code: -1, out: "调用失败: " + error.localizedDescription)
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    var text = String(decoding: data, as: UTF8.self)
    while text.hasSuffix("\n") || text.hasSuffix("\r") { text.removeLast() }
    return Cmd(code: p.terminationStatus, out: text)
}

// 转义为 AppleScript 字符串字面量
func quoted(_ s: String) -> String {
    return "\"" + s.replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

// shell 单引号转义:路径中的 $、反引号、双引号等不会被 /bin/sh 展开
func shq(_ s: String) -> String {
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

func adminRun(_ script: String, prompt: String) -> Cmd {
    let src = "do shell script " + quoted(script)
        + " with administrator privileges with prompt " + quoted(prompt)
    return run("/usr/bin/osascript", ["-e", src])
}

// MARK: - 状态文件

func readKV(_ path: String) -> [String: String] {
    var kv: [String: String] = [:]
    guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { return kv }
    let text = content.hasPrefix("\u{FEFF}") ? String(content.dropFirst()) : content
    for raw in text.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
        let line = String(raw)
        guard let i = line.firstIndex(of: "=") else { continue }
        let k = String(line[..<i])
        if k.isEmpty { continue }
        kv[k] = String(line[line.index(after: i)...]).trimmingCharacters(in: .newlines)
    }
    return kv
}

@discardableResult
func writeKV(_ path: String, _ pairs: [(String, String)]) -> Bool {
    do {
        try FileManager.default.createDirectory(
            atPath: (path as NSString).deletingLastPathComponent,
            withIntermediateDirectories: true)
        let text = pairs.map { $0.0 + "=" + $0.1 }.joined(separator: "\n") + "\n"
        try text.write(toFile: path, atomically: true, encoding: .utf8)
        return true
    } catch {
        log("写文件失败: " + error.localizedDescription)
        return false
    }
}

// 只更新指定键，保留同文件中的其他记录（例如共享与挂载信息互不覆盖）
@discardableResult
func updateKV(_ path: String, _ updates: [(String, String)]) -> Bool {
    var kv = readKV(path)
    for (key, value) in updates {
        if value.isEmpty { kv.removeValue(forKey: key) } else { kv[key] = value }
    }
    let preferred = ["addr", "share", "user", "volume", "interface"]
    var pairs: [(String, String)] = preferred.compactMap { key in
        kv[key].map { (key, $0) }
    }
    for key in kv.keys.sorted() where !preferred.contains(key) {
        pairs.append((key, kv[key] ?? ""))
    }
    return writeKV(path, pairs)
}

// MARK: - 系统查询

// smbd 由 launchd 按需拉起(无连接时 pgrep 查不到),以 445 端口监听或服务已装载为准
func smbdRunning() -> Bool {
    if run("/usr/bin/pgrep", ["-x", "smbd"]).ok { return true }
    let r = run("/bin/launchctl", ["print", "system/com.apple.smbd"])
    return r.ok && (r.out.contains("state = running") || r.out.contains("job state = running"))
}

struct SharePoint: Codable {
    let recordName: String
    let smbName: String
    let path: String
    let smbShared: Bool
    let guestAccess: Bool
    let readOnly: Bool
    let encrypted: Bool
}

struct ShareQueryFailure: Error {
    let detail: String
}

struct ShareCache: Codable {
    let savedAt: Date
    let shares: [SharePoint]
}

// macOS 13+ 的 sharing 位于 /usr/sbin(旧的 /usr/bin 已移除)
let sharingTool = FileManager.default.fileExists(atPath: "/usr/sbin/sharing")
    ? "/usr/sbin/sharing" : "/usr/bin/sharing"

func jsonBool(_ value: Any?, default fallback: Bool) -> Bool {
    if let b = value as? Bool { return b }
    if let n = value as? NSNumber { return n.boolValue }
    if let s = value as? String {
        let v = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if ["1", "true", "yes", "on"].contains(v) { return true }
        if ["0", "false", "no", "off"].contains(v) { return false }
    }
    if let array = value as? [Any], let first = array.first {
        return jsonBool(first, default: fallback)
    }
    return fallback
}

func parseSharesJSON(_ data: Data) throws -> [SharePoint] {
    let object: Any
    do {
        object = try JSONSerialization.jsonObject(with: data, options: [])
    } catch {
        throw ShareQueryFailure(detail: "系统共享列表不是有效的 JSON")
    }

    var rows: [(String, [String: Any])] = []
    if let dict = object as? [String: Any] {
        for (key, value) in dict {
            if let item = value as? [String: Any] { rows.append((key, item)) }
        }
    } else if let array = object as? [[String: Any]] {
        for item in array {
            let key = item["name"] as? String ?? ""
            rows.append((key, item))
        }
    } else {
        throw ShareQueryFailure(detail: "系统共享列表格式无法识别")
    }

    var points: [SharePoint] = []
    for (key, item) in rows {
        let recordName = ((item["name"] as? String)
            ?? ((item["name"] as? [Any])?.first as? String)
            ?? key).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !recordName.isEmpty else { continue }
        let path = (item["path"] as? String)
            ?? ((item["path"] as? [Any])?.first as? String)
            ?? ""
        guard !path.isEmpty else { continue }
        let rawSMBName = ((item["smb_name"] as? String)
            ?? ((item["smb_name"] as? [Any])?.first as? String)
            ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        points.append(SharePoint(
            recordName: recordName,
            smbName: rawSMBName.isEmpty ? recordName : rawSMBName,
            path: path,
            smbShared: jsonBool(item["smb_shared"], default: false),
            guestAccess: jsonBool(item["smb_guest_access"], default: false),
            readOnly: jsonBool(item["smb_read_only"], default: false),
            encrypted: jsonBool(item["smb_sealed"], default: false)
        ))
    }
    return points.sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending }
}

func listShares() throws -> [SharePoint] {
    if ProcessInfo.processInfo.environment["PAIRTRANSFER_SELFTEST"] == "1",
       let fixture = ProcessInfo.processInfo.environment["PAIRTRANSFER_SHARES_FIXTURE"] {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: fixture))
            return try parseSharesJSON(data)
        } catch let e as ShareQueryFailure {
            throw e
        } catch {
            throw ShareQueryFailure(detail: "测试共享列表读取失败: " + error.localizedDescription)
        }
    }

    let r = run(sharingTool, ["-l", "-f", "json"])
    let text = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
    if text.isEmpty || text == "No share point records." {
        if r.ok { return [] }
        throw ShareQueryFailure(detail: "无法读取 macOS 共享列表: "
            + (text.isEmpty ? "系统命令执行失败。" : text))
    }
    guard r.ok else {
        let detail = text.count > 500 ? String(text.prefix(500)) + "…" : text
        throw ShareQueryFailure(detail: "无法读取 macOS 共享列表: " + detail)
    }
    guard let data = text.data(using: .utf8) else {
        throw ShareQueryFailure(detail: "系统共享列表编码异常")
    }
    do {
        return try parseSharesJSON(data)
    } catch {
        let detail = text.count > 500 ? String(text.prefix(500)) + "…" : text
        throw ShareQueryFailure(detail: "无法读取 macOS 共享列表: " + detail)
    }
}

func saveShareCache(_ shares: [SharePoint]) {
    let cache = ShareCache(savedAt: Date(), shares: shares)
    guard let data = try? JSONEncoder().encode(cache) else { return }
    try? FileManager.default.createDirectory(atPath: dataDir, withIntermediateDirectories: true)
    try? data.write(to: URL(fileURLWithPath: sharesCacheFile), options: .atomic)
}

func loadShareCache() -> [SharePoint]? {
    guard let data = FileManager.default.contents(atPath: sharesCacheFile),
          let cache = try? JSONDecoder().decode(ShareCache.self, from: data) else {
        return nil
    }
    return cache.shares
}

func standardizedSharePath(_ path: String) -> String {
    guard !path.isEmpty else { return "" }
    let url = URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath()
    return url.path.precomposedStringWithCanonicalMapping
}

func sameSharePath(_ a: String, _ b: String) -> Bool {
    let pa = standardizedSharePath(a)
    let pb = standardizedSharePath(b)
    return !pa.isEmpty && pa == pb
}

func shareQueryHelp(_ detail: String) -> String {
    var msg = "无法读取 macOS 共享列表。"
        + "请点“刷新共享状态”授权读取;也可以在 系统设置 → 隐私与安全性 → 完全磁盘访问权限 中允许本应用。"
    if !detail.isEmpty { msg += " 详细信息: " + detail }
    return msg
}

func isPrivateIP(_ ip: String) -> Bool {
    let parts = ip.split(separator: ".").compactMap { Int($0) }
    guard parts.count == 4 else { return false }
    if parts[0] == 10 { return true }
    if parts[0] == 192 && parts[1] == 168 { return true }
    if parts[0] == 172 && parts[1] >= 16 && parts[1] <= 31 { return true }
    if parts[0] == 100 && parts[1] >= 64 && parts[1] <= 127 { return true }
    return false
}

func lanIPAddress() -> (interface: String, ip: String)? {
    var addrs: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&addrs) == 0 else { return nil }
    defer { freeifaddrs(addrs) }
    var candidates: [(name: String, ip: String)] = []
    var ptr = addrs
    while let p = ptr {
        let ifa = p.pointee
        defer { ptr = ifa.ifa_next }
        guard let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
        let name = String(cString: ifa.ifa_name)
        let flags = Int32(bitPattern: ifa.ifa_flags)
        if (flags & IFF_LOOPBACK) != 0 || (flags & IFF_UP) == 0
            || (flags & IFF_POINTOPOINT) != 0 { continue }
        var host = [CChar](repeating: 0, count: 1025)
        let rc = getnameinfo(sa, socklen_t(sa.pointee.sa_len),
                             &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
        guard rc == 0 else { continue }
        let ip = String(cString: host)
        guard isPrivateIP(ip) else { continue }
        candidates.append((name, ip))
    }

    var primaryInterface: String?
    if let store = SCDynamicStoreCreate(nil, "PairTransfer" as CFString, nil, nil),
       let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString)
            as? [String: Any],
       let primary = value["PrimaryInterface"] as? String {
        primaryInterface = primary
    }
    if let primary = primaryInterface, primary.hasPrefix("en"),
       let match = candidates.first(where: { $0.name == primary }) {
        return (match.name, match.ip)
    }
    if let match = candidates.first(where: { $0.name.hasPrefix("en") }) {
        return (match.name, match.ip)
    }
    let fallback = candidates.first {
        !$0.name.hasPrefix("utun") && !$0.name.hasPrefix("awdl") && !$0.name.hasPrefix("llw")
    }
    return fallback.map { ($0.name, $0.ip) }
}

func lanIP() -> String? { lanIPAddress()?.ip }

// 445 端口上的活动连接(Windows 客户端)
// macOS 26:本进程直接 spawn netstat/lsof 或读 net.inet.tcp.pcblist 时,
// 若进程未被信任(无完全磁盘访问权限),内核只返回空壳表,静默无数据;
// 故改用 smbconns.c 经 sysctl 解析,并在被限流时上报,提示用户授权
@_silgen_name("smb_client_list")
private func _smb_client_list(_ out: UnsafeMutablePointer<CChar>, _ cap: Int32) -> Int32

var connDetectBlocked = false

struct ClientProbe {
    let available: Bool
    let count: Int
    let ips: [String]
}

func smbClients() -> ClientProbe {
    var buf = [CChar](repeating: 0, count: 1024)
    let rc = _smb_client_list(&buf, Int32(buf.count))
    if rc < 0 {
        connDetectBlocked = true
        return ClientProbe(available: false, count: 0, ips: [])
    }
    connDetectBlocked = false
    let text = String(cString: buf)
    let parts = text.split(separator: "|", maxSplits: 1)
    guard parts.count == 2 else { return ClientProbe(available: true, count: 0, ips: []) }
    let count = Int(parts[0]) ?? 0
    let ips = Set(parts[1].split(separator: ",").map(String.init).filter { !$0.isEmpty }).sorted()
    return ClientProbe(available: true, count: count, ips: ips)
}

func smbdUsers() -> [String] {
    let r = run("/bin/ps", ["-axo", "user=,comm="])
    var users = Set<String>()
    for raw in r.out.split(separator: "\n") {
        let line = String(raw).trimmingCharacters(in: .whitespaces)
        let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count >= 2 else { continue }
        let command = parts.last ?? ""
        guard command == "smbd" || command.hasSuffix("/smbd") else { continue }
        if parts[0] != "root" { users.insert(parts[0]) }
    }
    return users.sorted()
}

// 系统设置的共享面板不监听 sharing 命令行对外部共享点的增删,
// 广播它自己的“设置已变更”通知,让已打开的面板尽量即时刷新。
func nudgeSharingSettingsRefresh() {
    DistributedNotificationCenter.default().postNotificationName(
        Notification.Name("SharingPrefNotification_SetupChanged"),
        object: nil, userInfo: nil, deliverImmediately: true)
}

// MARK: - 受管共享状态

struct ManagedShare: Codable {
    var recordName: String
    var smbName: String
    var path: String
    var wasExisting: Bool
    var originalSMBShared: Bool?
    var originalGuestAccess: Bool?
    var originalReadOnly: Bool?
}

struct ManagedState {
    var records: [ManagedShare]
    var smbdWasOriginal: Bool?
    var loadError: String?
}

func boolFromState(_ value: String?) -> Bool? {
    guard let v = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else { return nil }
    if ["1", "true", "yes"].contains(v) { return true }
    if ["0", "false", "no"].contains(v) { return false }
    return nil
}

func loadManagedState(_ kv: [String: String]) -> ManagedState {
    var records: [ManagedShare] = []
    var loadError: String?
    var originalSmbd = boolFromState(kv["smbd_was_orig"])

    if let json = kv["shares_json"], !json.isEmpty {
        do {
            records = try JSONDecoder().decode([ManagedShare].self, from: Data(json.utf8))
        } catch {
            loadError = "配置记录损坏，无法解析受管共享列表: " + error.localizedDescription
        }
    } else {
        if originalSmbd == nil, let legacy = boolFromState(kv["smbd_was"]) {
            originalSmbd = legacy
        }
        var shares = (kv["shares"] ?? kv["share"] ?? "")
            .split(separator: "|").map(String.init).filter { !$0.isEmpty }
        if shares.isEmpty, let s = kv["share"], !s.isEmpty { shares = [s] }
        var paths = (kv["paths"] ?? kv["path"] ?? "")
            .split(separator: "|").map(String.init).filter { !$0.isEmpty }
        if paths.isEmpty, let p = kv["path"], !p.isEmpty { paths = [p] }
        if !shares.isEmpty, !paths.isEmpty, shares.count != paths.count {
            loadError = "配置记录中的共享名与路径数量不一致（旧版分隔格式可能已损坏），"
                + "为避免误删共享，已停止自动还原。请保留 smb-state.txt 后联系支持。"
        }

        for (i, share) in shares.enumerated() {
            let path = i < paths.count ? paths[i] : ""
            let smbName: String
            if share == kv["share"], let saved = kv["smb_share"], !saved.isEmpty {
                smbName = saved
            } else {
                smbName = share
            }
            let wasExisting = !path.isEmpty && kv["existed:" + path] == "1"
            records.append(ManagedShare(
                recordName: share,
                smbName: smbName,
                path: path,
                wasExisting: wasExisting,
                originalSMBShared: nil,
                originalGuestAccess: nil,
                originalReadOnly: nil
            ))
        }
    }

    var order: [String] = []
    var byKey: [String: ManagedShare] = [:]
    for record in records {
        let normalizedPath = standardizedSharePath(record.path)
        let key = normalizedPath.isEmpty
            ? "name:" + record.recordName + "\u{0}" + record.smbName
            : "path:" + normalizedPath
        if var existing = byKey[key] {
            existing.wasExisting = existing.wasExisting || record.wasExisting
            existing.originalSMBShared = existing.originalSMBShared ?? record.originalSMBShared
            existing.originalGuestAccess = existing.originalGuestAccess ?? record.originalGuestAccess
            existing.originalReadOnly = existing.originalReadOnly ?? record.originalReadOnly
            if record.wasExisting {
                existing.recordName = record.recordName
                existing.smbName = record.smbName
            }
            byKey[key] = existing
        } else {
            byKey[key] = record
            order.append(key)
        }
    }
    records = order.compactMap { byKey[$0] }
    if loadError == nil, !records.isEmpty {
        let existingPaths = Set(records.filter { $0.wasExisting }.map { standardizedSharePath($0.path) })
        for i in records.indices where !records[i].wasExisting {
            if existingPaths.contains(standardizedSharePath(records[i].path)) {
                // 旧版本记录可能把预置共享误标为新建；按路径只命中一个共享点，降级为“保留”更安全
                records[i].wasExisting = true
            }
        }
    }
    return ManagedState(records: records, smbdWasOriginal: originalSmbd, loadError: loadError)
}

@discardableResult
func saveManagedState(records: [ManagedShare], smbdWasOriginal: Bool?) -> Bool {
    guard let data = try? JSONEncoder().encode(records),
          let json = String(data: data, encoding: .utf8) else {
        log("保存配置记录失败: 无法序列化共享列表。")
        return false
    }
    var pairs: [(String, String)] = [("version", "2"), ("shares_json", json)]
    if let original = smbdWasOriginal {
        pairs.append(("smbd_was_orig", original ? "1" : "0"))
    }
    return writeKV(stateFile, pairs)
}

func matchingSystemShare(for record: ManagedShare, in shares: [SharePoint]) -> SharePoint? {
    if !record.path.isEmpty,
       let exact = shares.first(where: { sameSharePath($0.path, record.path) }) {
        return exact
    }
    if record.path.isEmpty {
        return shares.first {
            $0.recordName == record.recordName || $0.smbName == record.smbName
        }
    }
    return nil
}

func listSharesForAction(prompt: String) -> ([SharePoint]?, String?) {
    do {
        return (try listShares(), nil)
    } catch is ShareQueryFailure {
        let read = adminRun(sharingTool + " -l -f json", prompt: prompt)
        if !read.ok {
            return (nil, adminFailureMessage(read, fallback: "读取共享列表失败。"))
        }
        let text = normalizeAdminJSON(read.out)
        if text.isEmpty || text == "No share point records." { return ([], nil) }
        guard let data = text.data(using: .utf8) else {
            return (nil, "系统共享列表编码异常。")
        }
        do {
            return (try parseSharesJSON(data), nil)
        } catch {
            return (nil, shareQueryHelp(error.localizedDescription))
        }
    } catch {
        return (nil, "读取共享列表失败: " + error.localizedDescription)
    }
}

func refreshSharesWithAdmin() -> [String: Any] {
    let r = adminRun(sharingTool + " -l -f json",
                     prompt: "SMB 双向互访助手需要管理员权限来刷新共享状态")
    if !r.ok {
        let msg = adminFailureMessage(r, fallback: "刷新共享状态失败。")
        log("[失败] " + msg)
        return fail(msg)
    }
    let text = normalizeAdminJSON(r.out)
    if text.isEmpty || text == "No share point records." {
        saveShareCache([])
        shareQueryFailureCount = 0
        lastShareQueryFailure = nil
        return good("共享状态已刷新")
    }
    guard let data = text.data(using: .utf8) else {
        return fail("系统共享列表编码异常。")
    }
    do {
        let shares = try parseSharesJSON(data)
        saveShareCache(shares)
        shareQueryFailureCount = 0
        lastShareQueryFailure = nil
        log("[OK] 已刷新共享状态(" + String(shares.count) + " 个共享点)。")
        return good("共享状态已刷新")
    } catch {
        let msg = "无法解析共享列表: " + text
        log("[失败] " + msg)
        return fail(msg)
    }
}

func isAdministratorCancellation(_ output: String) -> Bool {
    let text = output.lowercased()
    return text.contains("-128")
        || text.contains("user canceled")
        || text.contains("user cancelled")
        || output.contains("用户已取消")
        || output.contains("已取消")
        || output.contains("取消操作")
}

func adminFailureMessage(_ result: Cmd, fallback: String) -> String {
    guard !result.ok else { return "" }
    if isAdministratorCancellation(result.out) {
        return "已取消管理员授权，未做修改。"
    }
    let detail = result.out.isEmpty ? "系统未返回详细信息。" : result.out
    return fallback + " " + detail
}

let adminListMarker = "__PAIRTRANSFER_SHARES_JSON__"

func appendAdminShareQuery(to commands: inout [String]) {
    commands.append("printf '\\n" + adminListMarker + "\\n'")
    commands.append(sharingTool + " -l -f json")
}

// do shell script 会把脚本输出合并成一个字符串；JSON 内的反斜杠可能被再转义一次，
// 解析失败时先尝试还原常见转义，避免“操作已成功但无法验证”。
func normalizeAdminJSON(_ text: String) -> String {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return trimmed }
    if (try? JSONSerialization.jsonObject(with: Data(trimmed.utf8))) != nil {
        return trimmed
    }
    let escaped = trimmed
        .replacingOccurrences(of: "\\\"", with: "\"")
        .replacingOccurrences(of: "\\\\", with: "\\")
    if (try? JSONSerialization.jsonObject(with: Data(escaped.utf8))) != nil {
        return escaped
    }
    return trimmed
}

func parseAdminShareOutput(_ output: String) -> ([SharePoint]?, String?) {
    guard let marker = output.range(of: adminListMarker) else {
        return (nil, "管理员脚本未返回共享列表。")
    }
    let jsonText = normalizeAdminJSON(String(output[marker.upperBound...]))
    if jsonText.isEmpty || jsonText == "No share point records." { return ([], nil) }
    guard let data = jsonText.data(using: .utf8) else {
        return (nil, "管理员脚本返回的共享列表编码异常。")
    }
    do {
        return (try parseSharesJSON(data), nil)
    } catch {
        return (nil, "无法解析管理员脚本返回的共享列表: " + jsonText)
    }
}

func adminOutputBeforeShareList(_ output: String) -> String {
    guard let marker = output.range(of: adminListMarker) else { return output }
    return String(output[..<marker.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
}

// MARK: - 已挂载的 SMB 卷

struct MountedSMBShare {
    let host: String
    let share: String
    let volume: String
}

func parseMountSource(_ source: String) -> (host: String, share: String)? {
    guard let url = URL(string: "smb:" + source), let host = url.host else { return nil }
    let share = url.path.split(separator: "/").last.map(String.init) ?? ""
    guard !host.isEmpty, !share.isEmpty else { return nil }
    return (host, share.removingPercentEncoding ?? share)
}

func mountedSMBVolumes() -> (items: [MountedSMBShare], error: String?) {
    let output: String
    if ProcessInfo.processInfo.environment["PAIRTRANSFER_SELFTEST"] == "1",
       let fixture = ProcessInfo.processInfo.environment["PAIRTRANSFER_MOUNTS_FIXTURE"] {
        guard let text = try? String(contentsOfFile: fixture, encoding: .utf8) else {
            return ([], "测试挂载列表读取失败")
        }
        output = text
    } else {
        let r = run("/sbin/mount", [])
        guard r.ok else { return ([], r.out.isEmpty ? "无法读取挂载列表" : r.out) }
        output = r.out
    }
    var items: [MountedSMBShare] = []
    for raw in output.split(separator: "\n") {
        let line = String(raw)
        guard let onRange = line.range(of: " on /"),
              let metaRange = line.range(of: " (smbfs", range: onRange.upperBound..<line.endIndex) else {
            continue
        }
        let source = String(line[..<onRange.lowerBound])
        let volumeStart = line.index(before: onRange.upperBound)
        let volume = String(line[volumeStart..<metaRange.lowerBound])
        guard let parsed = parseMountSource(source) else { continue }
        items.append(MountedSMBShare(host: parsed.host, share: parsed.share, volume: volume))
    }
    return (items, nil)
}

func findMountedSMB(host: String, share: String, volume: String = "") -> MountedSMBShare? {
    let items = mountedSMBVolumes().items
    if !volume.isEmpty,
       let exact = items.first(where: {
           $0.volume == volume && $0.share.caseInsensitiveCompare(share) == .orderedSame
       }) {
        return exact
    }
    return items.first {
        $0.host.caseInsensitiveCompare(host) == .orderedSame
            && $0.share.caseInsensitiveCompare(share) == .orderedSame
    }
}

// MARK: - 状态计算

private var lastClientKey: String?
private var lastClientProbeUnavailable = false
private var lastShareQueryFailure: String?
private var shareQueryFailureCount = 0

func computeStatus() -> [String: Any] {
    let ip = lanIP()
    let ipText = ip ?? "Mac的IP"
    let smbd = smbdRunning()
    let kv = readKV(stateFile)
    let state = loadManagedState(kv)

    var points: [SharePoint] = []
    var shareQueryError: String?
    do {
        points = try listShares()
        lastShareQueryFailure = nil
        shareQueryFailureCount = 0
        saveShareCache(points)
    } catch let error as ShareQueryFailure {
        shareQueryError = error.detail
        shareQueryFailureCount += 1
        if let cached = loadShareCache() { points = cached }
        if lastShareQueryFailure != error.detail {
            lastShareQueryFailure = error.detail
            log("[警告] " + shareQueryHelp(error.detail))
        }
    } catch {
        shareQueryError = error.localizedDescription
        shareQueryFailureCount += 1
        if let cached = loadShareCache() { points = cached }
    }

    let active = state.records.last
    let actual = active.flatMap { matchingSystemShare(for: $0, in: points) }
    var a: [String: Any]
    if let loadError = state.loadError {
        a = ["ok": false, "warn": true,
             "text": "① Mac → Windows:⚠ " + loadError + " 请保留配置并联系支持,不要直接还原。"]
    } else if let record = active {
        if shareQueryError != nil && points.isEmpty {
            a = ["ok": false, "warn": true,
                 "text": "① Mac → Windows:⚠ 有配置记录,但无法读取系统共享列表。请授予“完全磁盘访问权限”后重新打开本应用。"]
        } else if shareQueryError != nil {
            a = ["ok": false, "warn": true,
                 "text": "① Mac → Windows:⚠ 当前显示上次成功读取的状态;点击“刷新共享状态”可重新验证。"]
        } else if !smbd {
            a = ["ok": false, "warn": true,
                 "text": "① Mac → Windows:⚠ 有配置记录,但“文件共享”未开启。"]
        } else if let current = actual {
            if current.smbShared {
                a = ["ok": true, "warn": false,
                     "text": "① Mac → Windows:✓ 已共享(共享名 " + current.smbName + " → " + current.path + ")"]
            } else {
                a = ["ok": false, "warn": true,
                     "text": "① Mac → Windows:⚠ 共享点存在,但 SMB 协议未启用。可重新点“一键配置 SMB 共享”。"]
            }
        } else {
            a = ["ok": false, "warn": true,
                 "text": "① Mac → Windows:⚠ 有配置记录,但共享点已不存在(" + record.path + ")。可点“一键还原”清理后重新配置。"]
        }
    } else {
        a = ["ok": false, "warn": false, "text": "① Mac → Windows:未配置"]
    }

    let shareName = actual?.smbName ?? active?.smbName ?? ""
    let unc = "\\\\" + ipText + "\\" + (shareName.isEmpty ? "共享名" : shareName)
    let winurl = "smb://" + ipText + "/" + (shareName.isEmpty ? "共享名" : shareName)
    let folderText = actual?.path ?? active?.path ?? "未设置"

    let clients = smbClients()
    let users = smbdUsers()
    let clientKey = clients.ips.joined(separator: ",") + "|" + users.joined(separator: ",")
    if clients.available {
        if lastClientProbeUnavailable {
            lastClientProbeUnavailable = false
            log("[提示] Windows 连接检测已恢复。")
        }
        // 连接/断开只在状态变化时记一次日志,避免每 5 秒刷屏
        if clientKey != lastClientKey {
            let firstPoll = lastClientKey == nil
            lastClientKey = clientKey
            if !clients.ips.isEmpty {
                log("[提示] Windows 已连接:来自 " + clients.ips.joined(separator: "、")
                    + " · " + String(clients.count) + " 个连接")
            } else if !users.isEmpty {
                log("[提示] Windows 已连接:活动会话用户 " + users.joined(separator: "、"))
            } else if !firstPoll {
                log("[提示] Windows 连接已断开。")
            }
        }
    } else if !lastClientProbeUnavailable {
        lastClientProbeUnavailable = true
        log("[警告] 无法读取 TCP 连接表,Windows 连接检测需要“完全磁盘访问权限”。")
    }

    var c: [String: Any]
    if !clients.ips.isEmpty {
        let text = "③ Windows 连接我的共享:✓ 在线(来自 " + clients.ips.joined(separator: "、") + ")"
            + (clients.count > 0 ? " · " + String(clients.count) + " 个连接" : "")
        c = ["ok": true, "warn": false, "text": text]
    } else if !users.isEmpty {
        c = ["ok": true, "warn": false,
             "text": "③ Windows 连接我的共享:✓ 有活动会话(用户 " + users.joined(separator: "、") + ")"]
    } else if !clients.available {
        c = ["ok": false, "warn": true,
             "text": "③ Windows 连接我的共享:⚠ 检测受限，需要“完全磁盘访问权限”"]
    } else {
        c = ["ok": false, "warn": false, "text": "③ Windows 连接我的共享:尚无活动连接"]
    }

    let conn = readKV(connFile)
    let mountAddr = conn["addr"] ?? ""
    let mountShare = conn["share"] ?? ""
    let mountUser = conn["user"] ?? ""
    let mountVolume = conn["volume"] ?? ""
    let mountInterface = conn["interface"] ?? ""
    let mountInfo = mountedSMBVolumes()
    var b: [String: Any]
    var mounted: MountedSMBShare?
    if !mountAddr.isEmpty && !mountShare.isEmpty {
        if !mountVolume.isEmpty {
            mounted = mountInfo.items.first {
                $0.volume == mountVolume
                    && $0.share.caseInsensitiveCompare(mountShare) == .orderedSame
            }
        }
        if mounted == nil {
            mounted = mountInfo.items.first {
                $0.host.caseInsensitiveCompare(mountAddr) == .orderedSame
                    && $0.share.caseInsensitiveCompare(mountShare) == .orderedSame
            }
        }
    }
    if mountAddr.isEmpty || mountShare.isEmpty {
        b = ["ok": false, "warn": false, "text": "② Windows → Mac:未挂载"]
    } else if let volume = mounted {
        b = ["ok": true, "warn": false,
             "text": "② Windows → Mac:✓ 已挂载于 " + volume.volume
                 + "(\\\\" + mountAddr + "\\" + mountShare + ")"]
    } else if let error = mountInfo.error {
        b = ["ok": false, "warn": true,
             "text": "② Windows → Mac:⚠ 无法读取挂载状态:" + error]
    } else {
        b = ["ok": false, "warn": true,
             "text": "② Windows → Mac:⚠ 有连接记录,但当前未挂载(" + mountAddr + "\\" + mountShare + ")"]
    }

    let clientsActive = !clients.ips.isEmpty || !users.isEmpty
    return [
        "a": a, "b": b, "c": c,
        "unc": unc, "winurl": winurl,
        "folder": folderText,
        "share": shareName,
        "shareOk": (a["ok"] as? Bool) ?? false,
        "shareWarn": (a["warn"] as? Bool) ?? false,
        "shareQueryError": shareQueryError != nil,
        "shareQueryDetail": shareQueryError ?? "",
        "shareQueryStale": shareQueryError != nil && !points.isEmpty,
        "needsShareRefresh": shareQueryFailureCount >= 1,
        "stateError": state.loadError ?? "",
        "configured": active != nil,
        "smbd": smbd,
        "connDetectBlocked": connDetectBlocked,
        "clients": [
            "active": clientsActive,
            "count": clients.count,
            "ips": clients.ips,
            "users": users,
        ],
        "mount": [
            "addr": mountAddr,
            "share": mountShare,
            "user": mountUser,
            "interface": mountInterface,
            "volume": mounted?.volume ?? "",
            "active": mounted != nil,
        ],
        "log": LogStore.shared.tail(100),
    ]
}

// MARK: - 动作

func fail(_ msg: String) -> [String: Any] { return ["ok": false, "message": msg] }
func good(_ msg: String) -> [String: Any] { return ["ok": true, "message": msg] }

func actSetup(_ rawFolder: String) -> [String: Any] {
    let trimmed = rawFolder.trimmingCharacters(in: .whitespacesAndNewlines)
    let defaultFolder = homeDir + "/Public"
    var folder = trimmed.isEmpty ? defaultFolder : (trimmed as NSString).expandingTildeInPath
    if folder.count > 1 { while folder.hasSuffix("/") { folder.removeLast() } }
    folder = URL(fileURLWithPath: folder).standardizedFileURL.resolvingSymlinksInPath().path
    var isDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: folder, isDirectory: &isDir), isDir.boolValue else {
        return fail("该文件夹不存在:" + folder + " —— 请检查路径或选择现有文件夹(不自动新建)。")
    }
    let kv = readKV(stateFile)
    let state = loadManagedState(kv)
    if let loadError = state.loadError {
        return fail(loadError + " 请勿覆盖或删除配置记录。")
    }

    let (queried, queryError) = listSharesForAction(
        prompt: "SMB 双向互访助手需要管理员权限来读取现有共享列表")
    guard let points = queried else {
        let msg = queryError ?? "无法读取共享列表。"
        // 授权弹窗被取消时脚本未执行，直接返回，不要显示成“共享列表读取失败”
        if msg.contains("已取消") { return fail("已取消管理员授权，未做修改。") }
        return fail(msg)
    }

    let existing = points.first { sameSharePath($0.path, folder) }
    let inferredName = (folder as NSString).lastPathComponent
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard !inferredName.isEmpty else { return fail("无法从路径推断共享名:" + folder) }
    let recordName = existing?.recordName ?? inferredName
    let smbName = existing?.smbName ?? inferredName

    if existing == nil {
        let collision = points.first {
            $0.recordName.caseInsensitiveCompare(recordName) == .orderedSame
                || $0.smbName.caseInsensitiveCompare(smbName) == .orderedSame
        }
        if let collision {
            return fail("共享名“" + smbName + "”已被其他文件夹占用:"
                + collision.path + "。请先重命名该文件夹，或在系统设置中修改已有共享名。")
        }
    }

    let smbdWas = smbdRunning()
    var records = state.records
    let isFirst = records.isEmpty
    let smbdOriginal = state.smbdWasOriginal ?? smbdWas
    let networkInterface = lanIPAddress()?.interface ?? ""

    var managed: ManagedShare
    if let index = records.firstIndex(where: {
        (!folder.isEmpty && sameSharePath($0.path, folder))
            || ($0.path.isEmpty && ($0.recordName == recordName || $0.smbName == smbName))
    }) {
        managed = records.remove(at: index)
        managed.path = folder
        if let current = existing {
            managed.recordName = current.recordName
            managed.smbName = current.smbName
        }
    } else {
        managed = ManagedShare(
            recordName: recordName,
            smbName: smbName,
            path: folder,
            wasExisting: existing != nil,
            originalSMBShared: existing?.smbShared,
            originalGuestAccess: existing?.guestAccess,
            originalReadOnly: existing?.readOnly
        )
    }
    records.append(managed)
    let managedIndex = records.count - 1

    var cmds: [String] = []
    cmds.append("/bin/launchctl enable system/com.apple.smbd 2>/dev/null || true")
    if !smbdWas {
        cmds.append("/bin/launchctl bootstrap system " + shq(smbdPlist) + " 2>/dev/null"
            + " || /bin/launchctl load -w " + shq(smbdPlist) + " 2>/dev/null || true")
    }
    if let current = existing {
        // -s 001 确保该共享点确实启用了 SMB；旧版本只改来宾/只读，可能把已关闭的 SMB 误判为成功
        cmds.append(sharingTool + " -e " + shq(current.recordName)
            + " -s 001 -g 000 -R 0 2>&1 || true")
    } else {
        // 新共享直接以最终选项创建，避免共享名与 SMB 名不一致
        cmds.append(sharingTool + " -a " + shq(folder) + " -s 001 -g 000 -R 0 2>&1 || true")
    }
    // smbd 只在启动时读取共享点列表，必须在写入共享点后再重启
    cmds.append("/bin/launchctl kickstart -k system/com.apple.smbd 2>/dev/null || true")
    appendAdminShareQuery(to: &cmds)

    let prevStateData = FileManager.default.contents(atPath: stateFile)
    guard saveManagedState(records: records, smbdWasOriginal: smbdOriginal) else {
        return fail("无法保存配置记录，尚未修改系统共享。请检查磁盘空间和 ~/Library/Application Support/PairTransfer 权限。")
    }

    if isFirst {
        log("已记录配置前状态(文件共享服务:" + (smbdWas ? "运行中" : "未开启")
            + ",共享点:" + (existing != nil ? "已存在" : "无") + ")。")
    } else {
        log("检测到未撤销的先前配置,保留最初状态记录。")
    }

    log("正在配置(可能弹出管理员密码框)…")
    let r = adminRun(cmds.joined(separator: "\n"),
                     prompt: "SMB 双向互访助手需要管理员权限来配置共享")
    let commandOutput = adminOutputBeforeShareList(r.out)
    if !commandOutput.isEmpty { log(commandOutput) }
    if !r.ok {
        // 只有授权被取消/脚本未执行时才能断言“未修改”；其他失败保留记录供还原
        if isAdministratorCancellation(r.out) {
            if let d = prevStateData {
                try? d.write(to: URL(fileURLWithPath: stateFile), options: .atomic)
            } else {
                try? FileManager.default.removeItem(atPath: stateFile)
            }
        } else {
            // 可能已部分执行，刷新缓存，避免状态页继续显示旧结果
            if let current = listSharesForAction(
                prompt: "SMB 双向互访助手需要管理员权限来检查配置结果").0 {
                saveShareCache(current)
            }
        }
        let msg = adminFailureMessage(r, fallback: "管理员操作未执行。")
        log("[失败] " + msg)
        return fail(msg)
    }

    var (verifiedList, verifyError) = parseAdminShareOutput(r.out)
    if verifiedList == nil {
        let fallback = listSharesForAction(
            prompt: "SMB 双向互访助手需要管理员权限来验证共享结果")
        verifiedList = fallback.0
        verifyError = fallback.1 ?? verifyError
    }
    guard let afterList = verifiedList else {
        let msg = "共享命令已执行，但无法验证共享列表。"
            + (verifyError ?? "")
            + " 配置记录已保留，请授予完全磁盘访问权限后重试。"
        log("[失败] " + msg)
        return fail(msg)
    }
    guard let nowShared = afterList.first(where: { sameSharePath($0.path, folder) }) else {
        let detail = commandOutput.isEmpty ? "系统未返回详细信息。" : commandOutput
        let msg = "共享点创建未成功:" + detail
            + " 可打开 系统设置 → 通用 → 共享 → 文件共享 手动添加后重试。"
        log("[失败] " + msg)
        return fail(msg)
    }
    guard nowShared.smbShared else {
        let msg = "共享点存在，但 SMB 协议未启用。请在 系统设置 → 通用 → 共享 → 文件共享 → 选项 中确认启用 SMB。"
        log("[失败] " + msg)
        return fail(msg)
    }

    var serviceUp = false
    for _ in 0..<15 {
        serviceUp = smbdRunning()
        if serviceUp { break }
        Thread.sleep(forTimeInterval: 0.4)
    }
    guard serviceUp else {
        let msg = "共享点已创建,但文件共享服务未能启动。"
            + "请到 系统设置 → 通用 → 共享 确认“文件共享”已开启后重试。"
        log("[失败] " + msg)
        return fail(msg)
    }

    managed = ManagedShare(
        recordName: nowShared.recordName,
        smbName: nowShared.smbName,
        path: nowShared.path,
        wasExisting: managed.wasExisting,
        originalSMBShared: managed.originalSMBShared,
        originalGuestAccess: managed.originalGuestAccess,
        originalReadOnly: managed.originalReadOnly
    )
    records[managedIndex] = managed
    if !saveManagedState(records: records, smbdWasOriginal: smbdOriginal) {
        log("[警告] 共享已配置成功，但更新后的 SMB 名称未能写入配置记录。")
    }
    if !networkInterface.isEmpty {
        _ = updateKV(connFile, [("interface", networkInterface)])
    }

    log("[OK] 文件共享服务已运行,smbd 已按最新共享列表重启。")
    log("[OK] SMB 配置完成: 共享名 " + nowShared.smbName + " → " + nowShared.path)
    log("Windows 连接: 资源管理器地址栏输入 \\\\" + (lanIP() ?? "Mac的IP") + "\\" + nowShared.smbName
        + " → 用户名 = Mac 登录账号,密码 = Mac 登录密码(勾选“记住”)")
    log("[提示] 本应用不会再修改文件夹权限，桌面/文稿/下载中的文件按当前 Mac 账号权限访问。")
    nudgeSharingSettingsRefresh()
    return good("SMB 配置完成")
}

func actRevertSmb() -> [String: Any] {
    let kv = readKV(stateFile)
    let state = loadManagedState(kv)
    guard state.loadError == nil else {
        return fail(state.loadError ?? "配置记录损坏。")
    }
    guard !state.records.isEmpty else { return fail("没有需要还原的配置记录。") }
    guard state.smbdWasOriginal != nil else {
        return fail("配置记录缺少“文件共享”原始状态，无法安全还原。请保留 smb-state.txt 并重新配置后再试。")
    }
    if state.records.contains(where: { $0.path.isEmpty }) {
        return fail("配置记录缺少共享路径，无法安全判断应删除还是保留。请先重新点“一键配置 SMB 共享”修复记录。")
    }

    let (queried, queryError) = listSharesForAction(
        prompt: "SMB 双向互访助手需要管理员权限来读取当前共享列表")
    guard let currentShares = queried else {
        let msg = queryError ?? "无法读取当前共享列表，尚未修改任何设置。"
        if msg.contains("已取消") { return fail("已取消管理员授权，未做修改。") }
        return fail(msg)
    }

    var warnings: [String] = []
    var cmds: [String] = []
    for record in state.records {
        guard let actual = matchingSystemShare(for: record, in: currentShares) else {
            // 共享点已不存在，无需执行删除或回滚命令
            continue
        }
        if record.wasExisting {
            var options: [String] = []
            if let original = record.originalSMBShared {
                options += ["-s", original ? "001" : "000"]
            }
            if let original = record.originalGuestAccess {
                options += ["-g", original ? "001" : "000"]
            }
            if let original = record.originalReadOnly {
                options += ["-R", original ? "1" : "0"]
            }
            if options.isEmpty {
                warnings.append("“" + actual.smbName + "”是旧版本记录，未保存原始访问选项，已保留当前设置。")
            } else {
                cmds.append(sharingTool + " -e " + shq(actual.recordName) + " "
                    + options.joined(separator: " ") + " 2>&1 || true")
            }
        } else {
            cmds.append(sharingTool + " -r " + shq(actual.recordName) + " 2>&1 || true")
        }
    }

    let smbdOriginal = state.smbdWasOriginal
    if smbdOriginal == false {
        // 关闭“文件共享”:先 disable 防止 launchd 再次拉起，再卸载
        cmds.append("/bin/launchctl disable system/com.apple.smbd 2>/dev/null || true")
        cmds.append("/bin/launchctl bootout system " + shq(smbdPlist) + " 2>/dev/null"
            + " || /bin/launchctl unload -w " + shq(smbdPlist) + " 2>/dev/null || true")
    } else if smbdOriginal == true {
        // 文件共享原本开启:重启 smbd 让它重新读取共享点列表
        cmds.append("/bin/launchctl kickstart -k system/com.apple.smbd 2>/dev/null || true")
    }
    appendAdminShareQuery(to: &cmds)

    log("正在还原(可能弹出管理员密码框)…")
    let r = adminRun(cmds.joined(separator: "\n"),
                     prompt: "SMB 双向互访助手需要管理员权限来还原配置")
    let commandOutput = adminOutputBeforeShareList(r.out)
    if !commandOutput.isEmpty { log(commandOutput) }
    if !r.ok {
        let msg = adminFailureMessage(r, fallback: "管理员操作未执行。")
        log("[失败] " + msg)
        return fail(msg)
    }

    var (verifiedList, verifyError) = parseAdminShareOutput(r.out)
    if verifiedList == nil {
        let fallback = listSharesForAction(
            prompt: "SMB 双向互访助手需要管理员权限来验证还原结果")
        verifiedList = fallback.0
        verifyError = fallback.1 ?? verifyError
    }
    guard let afterShares = verifiedList else {
        let msg = "还原命令已执行，但无法验证结果。"
            + (verifyError ?? "")
            + " 配置记录已保留，可授予完全磁盘访问权限后重试。"
        log("[失败] " + msg)
        return fail(msg)
    }

    var failures: [String] = []
    for record in state.records {
        let actual = matchingSystemShare(for: record, in: afterShares)
        if record.wasExisting {
            if actual == nil {
                warnings.append("原共享点已不存在，无法恢复其访问选项: " + record.path)
                continue
            }
            guard let current = actual else { continue }
            let smbOK = record.originalSMBShared == nil || current.smbShared == record.originalSMBShared
            let guestOK = record.originalGuestAccess == nil || current.guestAccess == record.originalGuestAccess
            let readOnlyOK = record.originalReadOnly == nil || current.readOnly == record.originalReadOnly
            if !smbOK || !guestOK || !readOnlyOK {
                failures.append(current.smbName)
            }
        } else if let current = actual {
            failures.append(current.smbName)
        }
    }
    guard failures.isEmpty else {
        let msg = "还原未完成，以下共享点仍存在或访问选项未恢复:"
            + failures.joined(separator: "、") + "。配置记录已保留，可重试。"
        log("[失败] " + msg)
        return fail(msg)
    }

    var closedSharing = false
    if smbdOriginal == false {
        // launchd 关闭是异步的,稍等再判定
        var stillOn = false
        for _ in 0..<10 {
            stillOn = smbdRunning()
            if !stillOn { break }
            Thread.sleep(forTimeInterval: 0.4)
        }
        guard !stillOn else {
            let msg = "共享点已移除,但“文件共享”仍处于开启状态。"
                + "请打开 系统设置 → 通用 → 共享 手动关闭“文件共享”,然后重试还原。"
            log("[失败] " + msg)
            return fail(msg)
        }
        closedSharing = true
    } else if smbdOriginal == true {
        var stillOn = false
        for _ in 0..<10 {
            stillOn = smbdRunning()
            if stillOn { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard stillOn else {
            let msg = "共享选项已恢复，但“文件共享”未能重新启动。配置记录已保留，可重试或到系统设置中开启。"
            log("[失败] " + msg)
            return fail(msg)
        }
    }

    do {
        if FileManager.default.fileExists(atPath: stateFile) {
            try FileManager.default.removeItem(atPath: stateFile)
        }
    } catch {
        let msg = "共享已还原，但配置记录无法删除: " + error.localizedDescription
        log("[失败] " + msg)
        return fail(msg)
    }
    let done = "已还原 SMB 环境" + (closedSharing ? ":“文件共享”已关闭" : "")
    for warning in warnings { log("[提示] " + warning) }
    log("[OK] " + done + "。本应用未改动文件夹权限。若“系统设置”窗口正开着,请关闭后重新打开查看。")
    nudgeSharingSettingsRefresh()
    return good(done)
}

// MARK: - 挂载 Windows 共享

func cleanWindowsHost(_ raw: String) -> String? {
    let host = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !host.isEmpty else { return nil }
    let invalid = CharacterSet(charactersIn: "/\\@ \t\r\n")
    guard host.rangeOfCharacter(from: invalid) == nil else { return nil }
    return host
}

func cleanWindowsShare(_ raw: String) -> String? {
    let share = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        .trimmingCharacters(in: CharacterSet(charactersIn: "/\\"))
    guard !share.isEmpty, !share.contains("/"), !share.contains("\\") else { return nil }
    return share
}

func makeSMBMountURL(host: String, share: String, user: String) -> URL? {
    var components = URLComponents()
    components.scheme = "smb"
    if host.contains(":") {
        components.host = host.hasPrefix("[") ? host : "[" + host + "]"
    } else {
        components.host = host
    }
    components.path = "/" + share
    if !user.isEmpty { components.user = user }
    return components.url
}

// mount_smbfs 的凭据语法是 //[domain;][user[:password]@]server/share，
// 直接交给 URLComponents 的 user 会把反斜杠转成 %5C，导致部分 SMB 服务拒绝认证。
func makeSMBMountScriptURL(host: String, share: String, user: String) -> String? {
    guard let base = makeSMBMountURL(host: host, share: share, user: "") else { return nil }
    guard !user.isEmpty else { return base.absoluteString }
    var userInfo = user
    if let slash = userInfo.firstIndex(of: "\\") {
        let domain = String(userInfo[..<slash])
        let name = String(userInfo[userInfo.index(after: slash)...])
        guard !name.isEmpty else { return nil }
        userInfo = (domain.isEmpty ? "" : domain + ";") + name
    }
    guard !userInfo.contains("@") else { return nil }
    guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else { return nil }
    components.percentEncodedUser = userInfo.addingPercentEncoding(
        withAllowedCharacters: CharacterSet.urlUserAllowed) ?? ""
    return components.url?.absoluteString
}

func tcpPortOpen(host: String, port: Int, timeout: Int = 2) -> Bool {
    let r = run("/usr/bin/nc", [
        "-z", "-G", String(timeout), "-w", String(timeout), host, String(port)
    ])
    return r.ok
}

func actTestWindows(_ rawAddr: String) -> [String: Any] {
    guard let addr = cleanWindowsHost(rawAddr) else {
        return fail("请填写有效的 Windows IP 地址或主机名。")
    }
    log("测试 " + addr + ":445 …")
    if tcpPortOpen(host: addr, port: 445) {
        log("[OK] " + addr + ":445 可达。")
        return good(addr + " 的 SMB 服务可达")
    }
    let msg = "无法连接 " + addr + ":445。请确认 Windows 已完成共享配置、两台电脑在同一局域网，且防火墙允许 SMB。"
    log("[失败] " + msg)
    return fail(msg)
}

func actMountWindows(_ rawAddr: String, _ rawShare: String, _ rawUser: String) -> [String: Any] {
    guard let addr = cleanWindowsHost(rawAddr) else {
        return fail("请填写有效的 Windows IP 地址或主机名。")
    }
    guard let share = cleanWindowsShare(rawShare) else {
        return fail("请填写有效的 Windows 共享名。")
    }
    let user = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let url = makeSMBMountURL(host: addr, share: share, user: user),
          let scriptURL = makeSMBMountScriptURL(host: addr, share: share, user: user) else {
        return fail("无法生成 SMB 地址，请检查 Windows 地址和共享名。")
    }

    let saved = readKV(connFile)
    let savedAddr = cleanWindowsHost(saved["addr"] ?? "") ?? ""
    let savedShare = cleanWindowsShare(saved["share"] ?? "") ?? ""
    let savedVolume = saved["volume"] ?? ""
    let sameSavedTarget = savedAddr.caseInsensitiveCompare(addr) == .orderedSame
        && savedShare.caseInsensitiveCompare(share) == .orderedSame
    if let mounted = findMountedSMB(
        host: addr,
        share: share,
        volume: sameSavedTarget ? savedVolume : ""
    ) {
        let ok = updateKV(connFile, [
            ("addr", addr), ("share", share), ("user", user), ("volume", mounted.volume)
        ])
        if !ok { log("[警告] 已挂载，但连接信息保存失败。") }
        return good("该共享已挂载于 " + mounted.volume)
    }

    guard tcpPortOpen(host: addr, port: 445) else {
        let msg = "无法连接 " + addr + ":445。请先确认 Windows 端已完成配置。"
        log("[失败] " + msg)
        return fail(msg)
    }

    log("挂载 " + url.absoluteString + " …(若系统弹出登录框，请输入 Windows 账号密码)")
    DispatchQueue.main.sync { NSApp.activate(ignoringOtherApps: true) }
    let r = run("/usr/bin/osascript", ["-e", "mount volume " + quoted(scriptURL)])
    if !r.ok {
        let detail = r.out.isEmpty ? "系统未返回详细信息。" : r.out
        let msg = "挂载未完成: " + detail
        log("[失败] " + msg)
        return fail(msg)
    }

    var mounted: MountedSMBShare?
    for _ in 0..<20 {
        mounted = findMountedSMB(host: addr, share: share)
        if mounted != nil { break }
        Thread.sleep(forTimeInterval: 0.25)
    }
    guard let volume = mounted else {
        let msg = "挂载命令已返回，但未找到对应的 /Volumes 卷。请检查共享名或系统登录框是否已取消。"
        log("[失败] " + msg)
        return fail(msg)
    }

    if !updateKV(connFile, [
        ("addr", addr), ("share", share), ("user", user), ("volume", volume.volume)
    ]) {
        log("[警告] 已挂载，但连接信息保存失败。")
    }
    log("[OK] 已挂载到 " + volume.volume + "。")
    return good("已挂载到 " + volume.volume)
}

func actUnmountWindows(_ rawAddr: String, _ rawShare: String) -> [String: Any] {
    let saved = readKV(connFile)
    let rawAddrText = rawAddr.trimmingCharacters(in: .whitespacesAndNewlines)
    let rawShareText = rawShare.trimmingCharacters(in: .whitespacesAndNewlines)
    let addr: String
    if rawAddrText.isEmpty {
        addr = cleanWindowsHost(saved["addr"] ?? "") ?? ""
    } else {
        guard let parsed = cleanWindowsHost(rawAddrText) else {
            return fail("Windows 地址格式无效，请检查后重试。")
        }
        addr = parsed
    }
    let share: String
    if rawShareText.isEmpty {
        share = cleanWindowsShare(saved["share"] ?? "") ?? ""
    } else {
        guard let parsed = cleanWindowsShare(rawShareText) else {
            return fail("Windows 共享名格式无效，请检查后重试。")
        }
        share = parsed
    }
    guard !addr.isEmpty, !share.isEmpty else {
        return fail("没有可用于断开挂载的 Windows 地址和共享名。")
    }
    let savedAddr = cleanWindowsHost(saved["addr"] ?? "") ?? ""
    let savedShare = cleanWindowsShare(saved["share"] ?? "") ?? ""
    let savedVolume = saved["volume"] ?? ""
    let sameSavedTarget = savedAddr.caseInsensitiveCompare(addr) == .orderedSame
        && savedShare.caseInsensitiveCompare(share) == .orderedSame
    guard let mounted = findMountedSMB(
        host: addr,
        share: share,
        volume: sameSavedTarget ? savedVolume : ""
    ) else {
        if sameSavedTarget {
            _ = updateKV(connFile, [("addr", ""), ("share", ""), ("user", ""), ("volume", "")])
        }
        return fail("未发现已挂载的 " + addr + "\\" + share + "。")
    }

    log("正在断开 " + mounted.volume + " …")
    let r = run("/usr/sbin/diskutil", ["unmount", mounted.volume])
    if !r.ok {
        let detail = r.out.isEmpty ? "卷可能正被文件占用。" : r.out
        let msg = "断开挂载失败: " + detail
        log("[失败] " + msg)
        return fail(msg)
    }
    if sameSavedTarget {
        _ = updateKV(connFile, [("addr", ""), ("share", ""), ("user", ""), ("volume", "")])
    }
    log("[OK] 已断开 " + mounted.volume + "。")
    return good("已断开挂载")
}

func actPickFolder(_ initial: String, _ parent: NSWindow?, _ done: @escaping ([String: Any]) -> Void) {
    NSApp.activate(ignoringOtherApps: true)
    let panel = NSOpenPanel()
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.allowsMultipleSelection = false
    panel.prompt = "选择"
    panel.message = "选择要共享给 Windows 的文件夹"
    let expanded = (initial as NSString).expandingTildeInPath
    if !initial.isEmpty, FileManager.default.fileExists(atPath: expanded) {
        panel.directoryURL = URL(fileURLWithPath: expanded)
    } else if FileManager.default.fileExists(atPath: homeDir + "/Downloads") {
        panel.directoryURL = URL(fileURLWithPath: homeDir + "/Downloads")
    }
    let finish: (NSApplication.ModalResponse) -> Void = { resp in
        if resp == .OK, let url = panel.url {
            done(["ok": true, "path": url.path])
        } else {
            done(["ok": false, "path": ""])
        }
    }
    if let parent {
        panel.beginSheetModal(for: parent) { resp in finish(resp) }
    } else {
        panel.begin { resp in finish(resp) }
    }
}

// MARK: - JS 桥

final class Bridge: NSObject, WKScriptMessageHandler {
    weak var webView: WKWebView?
    weak var window: NSWindow?
    private var uiReadyLogged = false
    // 串行执行状态查询与配置/还原:避免并发读写共享状态(lastClientKey、状态文件等)
    private let workQueue = DispatchQueue(label: "pairtransfer.actions")

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any] else { return }
        let action = body["action"] as? String ?? ""
        let id = body["id"] as? Int ?? -1
        let args = body["args"] as? [String: Any] ?? [:]

        if action == "pickFolder" {
            let initial = args["initial"] as? String ?? ""
            DispatchQueue.main.async {
                actPickFolder(initial, self.window) { result in
                    self.reply(id: id, obj: result)
                }
            }
            return
        }
        if action == "copy" {
            let text = args["text"] as? String ?? ""
            DispatchQueue.main.async {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                self.reply(id: id, obj: ["ok": true])
            }
            return
        }
        if action == "quit" {
            DispatchQueue.main.async { NSApp.terminate(nil) }
            return
        }
        if action == "open_privacy" {
            DispatchQueue.main.async {
                let candidates = [
                    "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles",
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
                ]
                for text in candidates {
                    if let url = URL(string: text), NSWorkspace.shared.open(url) {
                        self.reply(id: id, obj: ["ok": true])
                        return
                    }
                }
                self.reply(id: id, obj: ["ok": false, "message": "无法打开系统设置。"])
            }
            return
        }

        workQueue.async {
            if action == "status", !self.uiReadyLogged {
                self.uiReadyLogged = true
                log("界面已连接(原生窗口加载完成)。")
            }
            var result: [String: Any]
            switch action {
            case "status":
                result = computeStatus()
            case "setup":
                result = actSetup(args["folder"] as? String ?? "")
            case "revert_smb":
                result = actRevertSmb()
            case "refresh_shares":
                result = refreshSharesWithAdmin()
            case "test_windows":
                result = actTestWindows(args["addr"] as? String ?? "")
            case "mount_windows":
                result = actMountWindows(
                    args["addr"] as? String ?? "",
                    args["share"] as? String ?? "",
                    args["user"] as? String ?? ""
                )
            case "unmount_windows":
                result = actUnmountWindows(
                    args["addr"] as? String ?? "",
                    args["share"] as? String ?? ""
                )
            default:
                result = fail("未知操作")
            }
            DispatchQueue.main.async { self.reply(id: id, obj: result) }
        }
    }

    func reply(id: Int, obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
              let json = String(data: data, encoding: .utf8) else { return }
        webView?.evaluateJavaScript("window.__reply(" + String(id) + ", " + json + ");",
                                    completionHandler: nil)
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private let bridge = Bridge()

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()

        let cfg = WKWebViewConfiguration()
        cfg.userContentController.add(bridge, name: "api")
        webView = WKWebView(frame: .zero, configuration: cfg)
        bridge.webView = webView

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 860),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "SMB 双向互访助手 - Mac ↔ Windows"
        window.minSize = NSSize(width: 620, height: 680)
        window.contentView = webView
        window.isReleasedWhenClosed = false
        let autosaveName = "PairTransfer.MainWindow"
        if !window.setFrameUsingName(autosaveName) { window.center() }
        _ = window.setFrameAutosaveName(autosaveName)
        window.makeKeyAndOrderFront(nil)
        bridge.window = window
        NSApp.activate(ignoringOtherApps: true)

        if let url = Bundle.main.url(forResource: "ui", withExtension: "html") {
            webView.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        } else {
            webView.loadHTMLString("<h3 style='font:14px -apple-system;padding:20px'>界面资源缺失(ui.html)</h3>",
                                   baseURL: nil)
        }

        log("app started (macOS native)")
        log("欢迎使用。可以在本机共享 Mac 文件夹给 Windows，也可以把 Windows 共享挂载到 /Volumes。")
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    private func buildMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 SMB 双向互访助手",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
                        keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 SMB 双向互访助手",
                        action: #selector(NSApplication.terminate(_:)),
                        keyEquivalent: "q")
        appItem.submenu = appMenu
        NSApp.mainMenu = mainMenu
    }
}

// MARK: - 入口

if ProcessInfo.processInfo.environment["PAIRTRANSFER_SELFTEST"] == "1" {
    LogStore.shared.silent = true
    let st = computeStatus()
    if let data = try? JSONSerialization.data(withJSONObject: st, options: [.prettyPrinted, .sortedKeys]),
       let text = String(data: data, encoding: .utf8) {
        print(text)
    }
    exit(0)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
