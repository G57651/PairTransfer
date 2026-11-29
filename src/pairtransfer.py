#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PairTransfer —— SMB 双向互访助手(Mac 版服务端)
本地 Web 界面方案:启动 127.0.0.1:7593 服务并自动打开浏览器,彻底规避 tkinter 黑屏问题。
仅用 Python 标准库;需要管理员权限的操作走 macOS 系统管理员密码弹窗。
"""
import json
import os
import subprocess
import threading
import time
import webbrowser
import http.server
import socketserver
from urllib.parse import urlparse, parse_qs, unquote

PORT = 7593
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("PAIRTRANSFER_DATA_DIR") or os.path.expanduser(
    "~/Library/Application Support/PairTransfer")
STATE_FILE = os.path.join(DATA_DIR, "smb-state.txt")
CONN_FILE = os.path.join(DATA_DIR, "win-conn.txt")
SMBD_PLIST = "/System/Library/LaunchDaemons/com.apple.smbd.plist"

LOG_LINES = []          # 内存日志(供页面显示)
LOG_LOCK = threading.Lock()
SERVER = None           # 全局引用,退出时用
CONFIGURING = False     # SMB 环境配置进行中(供顶部横幅显示)

def log(msg):
    with LOG_LOCK:
        LOG_LINES.append("[" + time.strftime("%H:%M:%S") + "] " + msg)
        if len(LOG_LINES) > 300:
            del LOG_LINES[:len(LOG_LINES) - 300]
    print("[" + time.strftime("%H:%M:%S") + "] " + msg, flush=True)

def log_tail(n=40):
    with LOG_LOCK:
        return list(LOG_LINES[-n:])

def run(cmd, timeout=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as ex:
        return -1, str(ex)

def admin_run(script, prompt):
    esc = script.replace("\\", "\\\\").replace('"', '\\"')
    return run(["osascript", "-e",
                'do shell script "' + esc + '" with administrator privileges with prompt "' + prompt + '"'],
               timeout=600)

def smbd_running():
    return run(["pgrep", "-x", "smbd"])[0] == 0

def list_sharepoints():
    rc, out = run(["sharing", "-l"])
    points = []
    cur = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("name:"):
            if cur:
                points.append(cur)
            cur = {"name": line.split(":", 1)[1].strip()}
        elif line.startswith("path:") and cur is not None:
            cur["path"] = line.split(":", 1)[1].strip()
    if cur:
        points.append(cur)
    return points

def read_kv(path):
    kv = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                i = line.find("=")
                if i > 0:
                    kv[line[:i]] = line[i + 1:].strip()
    except Exception:
        pass
    return kv

def save_kv_file(path, kv):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            for k, v in kv.items():
                f.write(k + "=" + v + "\n")
    except Exception as ex:
        log("写文件失败: " + str(ex))

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None

# ---------------- 状态计算 ----------------

def compute_status():
    ip = lan_ip() or "Mac的IP"
    smbd = smbd_running()
    points = list_sharepoints()
    kv = read_kv(STATE_FILE)

    if "share" in kv:
        exists = any(p.get("name") == kv["share"] for p in points)
        if smbd and exists:
            a = {"ok": True, "text": "① Mac → Windows:✓ 已共享(共享名 " + kv["share"] + " → " + kv["path"] + ")"}
        else:
            a = {"ok": False, "text": "① Mac → Windows:⚠ 有配置记录,但" + ("文件共享未开启" if not smbd else "共享点已不存在")
                 + "(点\"一键还原\"清理后重新配置)"}
    else:
        a = {"ok": False, "text": "① Mac → Windows:未配置"}

    unc = "\\\\" + ip + "\\" + (kv.get("share") or "共享名")
    folder_text = kv.get("path") or "未设置"

    kv2 = read_kv(CONN_FILE)
    mounted = ""
    if "share" in kv2:
        vol = "/Volumes/" + kv2["share"]
        if os.path.exists(vol):
            mounted = vol
    b = {"ok": bool(mounted), "text": "② Windows → Mac:" + ("✓ 已挂载( " + mounted + " )" if mounted else "未挂载")}

    rc, out = run(["ps", "-axo", "user:32,comm"])
    users = set()
    for line in out.splitlines():
        if line.rstrip().endswith("smbd"):
            parts = line.split()
            if len(parts) >= 2:
                users.add(parts[0])
    users.discard("root")   # 监听主进程归 root,连接会话进程归登录用户
    if users:
        c = {"ok": True, "text": "③ Windows 连接我的共享:✓ 有活动连接(用户: " + "、".join(sorted(users)) + ")"}
    else:
        c = {"ok": False, "text": "③ Windows 连接我的共享:尚无活动连接"}

    if CONFIGURING:
        bann = {"kind": "busy", "text": "⚙ 正在配置 SMB 共享…(等待管理员密码/系统操作)"}
    elif users:
        bann = {"kind": "ok", "text": "🔗 Windows 已连接(用户: " + "、".join(sorted(users)) + ")"}
    elif "share" in kv and a["ok"]:
        bann = {"kind": "ok", "text": "✓ SMB 共享运行中,等待 Windows 连接"}
    elif "share" in kv:
        bann = {"kind": "warn", "text": "⚠ 配置记录异常(见状态栏①)"}
    else:
        bann = {"kind": "idle", "text": "SMB 共享未开启 —— 点①「一键配置 SMB 共享」开始"}

    win_mount_hint = "smb://" + ip + "/" + (kv.get("share") or "共享名")
    return {
        "a": a, "b": b, "c": c,
        "banner": bann,
        "unc": unc,
        "folder": folder_text,
        "winurl": "smb://" + ip + "/" + (kv.get("share") or "共享名"),
        "smbd": smbd,
        "log": "\n".join(log_tail()),
    }

# ---------------- 动作 ----------------

def act_setup(folder):
    global CONFIGURING
    if CONFIGURING:
        return {"ok": False, "message": "正在配置中,请等待当前配置完成。"}
    folder = (folder or "").strip()
    if not folder or not os.path.isdir(folder):
        return {"ok": False, "message": "该文件夹不存在:" + folder + " —— 请检查路径或选择现有文件夹(不自动新建)。"}
    CONFIGURING = True
    try:
        share = os.path.basename(folder.rstrip("/"))
        smbd_was = smbd_running()
        existed = any(p.get("path") == folder for p in list_sharepoints())
        pre_mode = oct(os.stat(folder).st_mode & 0o777)

        old = read_kv(STATE_FILE)
        smbd_was_orig = old.get("smbd_was_orig", "1" if smbd_was else "0")
        mode_orig = old.get("mode_orig", pre_mode)
        save_kv_file(STATE_FILE, {
            "share": share, "path": folder,
            "smbd_was": "1" if smbd_was else "0", "smbd_was_orig": smbd_was_orig,
            "existed": "1" if existed else "0",
            "mode": pre_mode, "mode_orig": mode_orig,
        })
        log("已记录配置前状态(文件共享服务: " + ("运行中" if smbd_was else "未开启")
            + ",共享点: " + ("已存在" if existed else "无") + ")。")

        cmds = []
        if not smbd_was:
            cmds.append('launchctl load -w "' + SMBD_PLIST + '"')
        if not existed:
            cmds.append('sharing -a "' + folder + '"')
        cmds.append('chmod a+rwX "' + folder + '"')

        log("正在配置(可能弹出管理员密码框)…")
        rc, out = admin_run("\n".join(cmds), "SMB 双向互访助手需要管理员权限来配置共享")
        if out:
            log(out)
        if rc != 0:
            msg = "配置未完成。若密码弹窗被取消请重试;若 sharing 命令不受支持,请按 系统设置 → 通用 → 共享 → 文件共享 手动添加该文件夹(共享名即文件夹名)。"
            log("[失败] " + msg)
            return {"ok": False, "message": msg}

        if not smbd_was:
            if smbd_running():
                log("[OK] 文件共享服务(smbd)已开启。")
            else:
                log("[提示] smbd 未检测到,可能需要几秒生效,或在系统设置里确认\"文件共享\"已开启。")
        log("[OK] SMB 配置完成: 共享名 " + share + " → " + folder)
        log("Windows 连接: 资源管理器地址栏输入 \\\\" + (lan_ip() or "Mac的IP") + "\\" + share +
            " → 用户名 = Mac 登录账号,密码 = Mac 登录密码(勾选记住)")
        return {"ok": True, "message": "SMB 配置完成"}
    finally:
        CONFIGURING = False

def act_revert_smb():
    kv = read_kv(STATE_FILE)
    if not kv:
        return {"ok": False, "message": "没有需要还原的配置记录。"}
    share = kv.get("share", "")
    folder = kv.get("path", "")
    smbd_was_orig = kv.get("smbd_was_orig", "1")
    mode_orig = kv.get("mode_orig", "")

    cmds = []
    if share:
        cmds.append('sharing -r "' + share + '" 2>/dev/null || true')
    if smbd_was_orig == "0":
        cmds.append('launchctl unload -w "' + SMBD_PLIST + '" 2>/dev/null || true')
    if folder and mode_orig:
        cmds.append('chmod "' + mode_orig + '" "' + folder + '"')

    log("正在还原(可能弹出管理员密码框)…")
    rc, out = admin_run("\n".join(cmds), "SMB 双向互访助手需要管理员权限来还原配置")
    if out:
        log(out)
    if rc != 0:
        msg = "还原未完成,可重试或手动在系统设置 → 共享 中移除共享点。"
        log("[失败] " + msg)
        return {"ok": False, "message": msg}
    try:
        os.remove(STATE_FILE)
    except Exception:
        pass
    log("[OK] 已还原全部 SMB 环境修改,恢复到配置前状态(文件夹与文件保留)。")
    return {"ok": True, "message": "已还原"}

def act_test(addr):
    addr = (addr or "").strip()
    if not addr:
        return {"ok": False, "message": "请先填写 Windows 的 IP 地址"}
    import socket as s
    c = s.socket()
    c.settimeout(1.5)
    try:
        c.connect((addr, 445))
        open_ = True
    except Exception:
        open_ = False
    finally:
        try:
            c.close()
        except Exception:
            pass
    if open_:
        log("[OK] " + addr + " 的 SMB 服务可达,可以挂载。")
        return {"ok": True, "message": addr + " 的 SMB 服务可达"}
    msg = "无法连接 " + addr + ":445。请确认 Windows 端已运行本软件并完成\"一键配置 SMB 共享\",且两台电脑在同一网络。"
    log("[失败] " + msg)
    return {"ok": False, "message": msg}

def act_mount(addr, share, user):
    addr = (addr or "").strip()
    share = (share or "").strip().strip("/")
    if not addr or not share:
        return {"ok": False, "message": "请填写 Windows 地址和共享名"}
    url = "smb://" + (user + "@" if user else "") + addr + "/" + share
    log("挂载 " + url + " …(若弹出密码框,输入 Windows 账号密码并勾选\"记住密码\")")
    rc, out = run(["osascript", "-e", 'mount volume "' + url + '"'], timeout=300)
    if rc == 0 and os.path.isdir("/Volumes/" + share):
        save_kv_file(CONN_FILE, {"addr": addr, "share": share, "user": user or ""})
        log("[OK] 已挂载到 /Volumes/" + share + ",在 Finder 侧边栏可看到,直接编辑 Windows 的文件。")
        return {"ok": True, "message": "已挂载到 /Volumes/" + share}
    msg = "挂载未完成: " + (out or "请检查共享名/账号密码。")
    log("[失败] " + msg)
    return {"ok": False, "message": msg}

def act_unmount():
    kv = read_kv(CONN_FILE)
    share = kv.get("share") or ""
    vol = "/Volumes/" + share if share else ""
    if not share or not os.path.exists(vol):
        return {"ok": False, "message": "未发现已挂载的 Windows 共享。"}
    rc, out = run(["diskutil", "unmount", vol])
    if rc != 0:
        run(["osascript", "-e", 'tell application "Finder" to eject "' + share + '"'])
    log("[OK] 已断开挂载 " + vol + "。")
    return {"ok": True, "message": "已断开挂载"}

def act_revert_all():
    r1 = act_revert_smb()
    r2 = act_unmount()
    try:
        os.remove(CONN_FILE)
    except Exception:
        pass
    ok = r1.get("ok") and r2.get("ok")
    log("[OK] 一键还原完成(共享环境 + Windows 挂载)。")
    return {"ok": ok, "message": "已还原全部"}

# ---------------- HTTP 服务 ----------------

PAGE = r"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>SMB 双向互访助手 - Mac</title>
<style>
body{margin:0;background:#f3f4f6;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#111827}
.wrap{max-width:680px;margin:0 auto;padding:16px}
.stat{padding:4px 10px;border-radius:6px;margin:4px 0;font-size:13px;background:#fff;border:1px solid #e5e7eb}
.stat.ok{color:#006400;font-weight:600}.stat.warn{color:#b8860b;font-weight:600}.stat.idle{color:#6b7280}
.banner{padding:9px 12px;border-radius:8px;font-weight:600;font-size:13px;margin:6px 0}
.banner.busy{background:#dbeafe;color:#1e3a8a}
.banner.ok{background:#d1fae5;color:#065f46}
.banner.warn{background:#fee2e2;color:#991b1b}
.banner.idle{background:#f3f4f6;color:#6b7280}
.stat.ok{color:#006400}.stat.warn{color:#b8860b}.stat.idle{color:#6b7280}
fieldset{border:1px solid #d1d5db;border-radius:10px;margin:10px 0;background:#fff}
legend{font-weight:600;font-size:14px;padding:0 8px}
.row{display:flex;align-items:center;gap:6px;margin:8px 0;flex-wrap:wrap}
.row label{min-width:74px;text-align:right;color:#374151;font-size:13px}
input[type=text],input[type=password]{padding:7px 9px;border:1px solid #d1d5db;border-radius:7px;font-size:13px;min-width:150px;background:#fff}
input.lg{min-width:230px}
button{padding:7px 13px;border:0;border-radius:8px;background:#2563eb;color:#fff;cursor:pointer;font-size:13px}
button.gray{background:#6b7280}button:hover{filter:brightness(.95)}
button:disabled{opacity:.55;cursor:wait}
.green{color:#006400;font-weight:600;font-size:13px}
.grayhint{color:#6b7280;font-size:12px;margin:6px 0}
#log{background:#111827;color:#e5e7eb;font:12px Menlo,monospace;padding:10px;border-radius:8px;height:190px;overflow:auto;white-space:pre-wrap}
</style></head><body><div class="wrap">
<h3 style="margin:4px 0">SMB 双向互访助手 - Mac <span style="font-size:12px;color:#6b7280">↔ Windows 版 PairTransfer.exe</span></h3>
<div class="banner idle" id="banner">SMB 共享未开启 —— 点①「一键配置 SMB 共享」开始</div>
<div class="stat" id="statA">① Mac → Windows:检查中…</div>
<div class="stat" id="statB">② Windows → Mac:检查中…</div>
<div class="stat" id="statC">③ Windows 连接我的共享:检查中…</div>

<fieldset><legend>① 把 Mac 共享给 Windows(Windows 用资源管理器访问、编辑)</legend>
<div class="row"><label>文件夹:</label><input type="text" id="folder" class="lg"></div>
<div class="row"><label>常用位置:</label><select id="homeDirs" style="padding:6px;border-radius:7px;border:1px solid #d1d5db;min-width:230px"></select>
<button class="gray" onclick="pickHome()">列出主目录文件夹</button></div>
<div class="row" style="justify-content:flex-end"><button onclick="doSetup(this)">一键配置 SMB 共享</button>
<button class="gray" onclick="doRevertSmb(this)">一键还原 SMB 环境</button></div>
<div class="green" id="unc" style="cursor:pointer" title="点击复制到剪贴板" onclick="copyUnc(this)">Windows 连接:检查中…</div>
<div class="grayhint">Windows 端在资源管理器输入上面 UNC 地址,用 Mac 账号密码登录(可勾选记住)</div>
</fieldset>

<fieldset><legend>② 挂载 Windows 的共享到 Mac(像本地磁盘一样直接编辑 Windows 的文件)</legend>
<div class="row"><label>Windows 地址:</label><input type="text" id="addr" value="192.168.1.51">
<label>共享名:</label><input type="text" id="share" value="SMB共享">
<button onclick="doTest(this)">测试连接</button></div>
<div class="row"><label>账 号:</label><input type="text" id="user" value="cc465">
<label>密 码:</label><input type="password" id="pwd" placeholder="仅在系统弹窗输入,此处不保存"></div>
<div class="row" style="justify-content:flex-end"><button onclick="doMount(this)">挂载到 /Volumes</button>
<button class="gray" onclick="doUnmount(this)">断开挂载</button>
<button class="gray" onclick="doRevertAll(this)">一键还原全部</button></div>
<div class="grayhint">首次挂载 macOS 会弹出密码框:输入 Windows 账号密码并勾选"记住密码",以后免输(存入钥匙串)。</div>
<div class="grayhint">Windows 端先运行 Windows 版完成"一键配置 SMB 共享"。</div>
</fieldset>

<div class="row" style="justify-content:space-between"><b style="font-size:13px">操作日志:</b>
<button class="gray" onclick="doQuit(this)">退出程序</button></div>
<div id="log"></div>
</div>
<script>
function setStatRaw(id,s){const el=document.getElementById(id);el.textContent=s.text;el.className='stat '+(s.ok?'ok':'idle');}
function v(id){return document.getElementById(id).value;}
function disable(b){b.disabled=true;}function enable(b){b.disabled=false;}
async function post(url,data){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data||{})});return r.json();}
let lastUnc='';
async function refresh(){try{const s=await(await fetch('/api/status')).json();setStatRaw('statA',s.a);setStatRaw('statB',s.b);setStatRaw('statC',s.c);setStatRaw('banner',s.banner);lastUnc=s.unc;document.getElementById('unc').textContent='Windows 连接: '+s.unc+'   (文件夹: '+s.folder+')';const lg=document.getElementById('log');lg.textContent=s.log||'';lg.scrollTop=lg.scrollHeight;}catch(e){}}
function copyUnc(el){if(!lastUnc)return;navigator.clipboard.writeText(lastUnc).then(()=>{el.textContent='Windows 连接: '+lastUnc+'   ✓ 已复制';setTimeout(()=>{el.textContent='Windows 连接: '+lastUnc+'   (点击复制)';},1500);}).catch(()=>{});}
async function doSetup(btn){disable(btn);try{const r=await post('/api/setup',{folder:v('folder')});if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);await refresh();}
async function doRevertSmb(btn){disable(btn);try{const r=await post('/api/revert_smb');if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);await refresh();}
async function doTest(btn){disable(btn);try{const r=await post('/api/test',{addr:v('addr')});if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);}
async function doMount(btn){disable(btn);try{const r=await post('/api/mount',{addr:v('addr'),share:v('share'),user:v('user')});if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);await refresh();}
async function doUnmount(btn){disable(btn);try{const r=await post('/api/unmount');if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);await refresh();}
async function doRevertAll(btn){if(!confirm('一键还原将同时:\n· 移除 Mac 的共享点并还原环境\n· 断开 Windows 的挂载\n\n继续?'))return;disable(btn);try{const r=await post('/api/revert_all');if(r.message)alert(r.message);}catch(e){alert('请求失败:'+e);}enable(btn);await refresh();}
async function doQuit(btn){disable(btn);try{await post('/api/quit');}catch(e){}}
function pickHome(){fetch('/api/listdir?path=~').then(r=>r.json()).then(d=>{const sel=document.getElementById('homeDirs');sel.innerHTML='';(d.dirs||[]).forEach(n=>{const o=document.createElement('option');o.value=d.base+'/'+n;o.textContent=n;sel.appendChild(o);});});}
function chooseHome(){const sel=document.getElementById('homeDirs');if(sel.value)document.getElementById('folder').value=sel.value;}
document.getElementById('homeDirs').addEventListener('change',chooseHome);
refresh();setInterval(refresh,5000);
</script></body></html>"""

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        pass

    def send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_html(self, html):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/" or u.path.startswith("/index"):
            self.send_html(PAGE)
            return
        if u.path == "/api/status":
            self.send_json(compute_status())
            return
        if u.path == "/api/listdir":
            q = parse_qs(u.query)
            path = (q.get("path") or ["~"])[0]
            path = os.path.expanduser(path)
            dirs = []
            try:
                for n in sorted(os.listdir(path), key=str.lower):
                    if os.path.isdir(os.path.join(path, n)) and not n.startswith("."):
                        dirs.append(n)
            except Exception:
                pass
            self.send_json({"base": path, "dirs": dirs})
            return
        self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = {}
        if length > 0:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                body = {}
        if u.path == "/api/status":
            self.send_json(compute_status())
            return
        if u.path == "/api/setup":
            self.send_json(act_setup(body.get("folder")))
            return
        if u.path == "/api/revert_smb":
            self.send_json(act_revert_smb())
            return
        if u.path == "/api/test":
            self.send_json(act_test(body.get("addr")))
            return
        if u.path == "/api/mount":
            self.send_json(act_mount(body.get("addr"), body.get("share"), body.get("user")))
            return
        if u.path == "/api/unmount":
            self.send_json(act_unmount())
            return
        if u.path == "/api/revert_all":
            self.send_json(act_revert_all())
            return
        if u.path == "/api/quit":
            self.send_json({"ok": True, "message": "程序将退出"})
            threading.Timer(0.6, lambda: os._exit(0)).start()
            return
        self.send_json({"error": "not found"}, 404)

class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        srv = Server(("127.0.0.1", PORT), Handler)
    except OSError:
        # 端口被占用 → 已有实例在运行,直接打开界面即可
        url = "http://127.0.0.1:" + str(PORT)
        log("已有实例在运行,打开 " + url)
        webbrowser.open(url)
        return
    global SERVER
    SERVER = srv
    log("服务已启动: http://127.0.0.1:" + str(PORT))
    if os.environ.get("PAIRTRANSFER_NOOPEN") != "1":
        try:
            webbrowser.open("http://127.0.0.1:" + str(PORT))
        except Exception:
            pass
    srv.serve_forever()

if __name__ == "__main__":
    main()
