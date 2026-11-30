// PairTransfer —— SMB 双向互访助手(Mac ↔ Windows)
// ① 一键配置 Windows 共享(一键还原完整撤销)  ② 对方连接检测  ③ 双向状态总览
// 编译:csc /target:winexe /codepage:65001 /r:System.Windows.Forms.dll /r:System.Drawing.dll PairTransfer.cs
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace PairTransfer
{
    public class MainForm : Form
    {
        private TextBox smbFolderBox, smbLog;
        private string stateFile;
        private Label banner;
        private volatile bool smbConfiguring;
        private volatile bool smbReverting;
        private string curSessIp = "", curSessUser = "";
        private int curOpenFiles;
        private bool curShareConfigured, curShareOk, curShareReady;
        private string curShareName = "", curSharePath = "";
        private Button setupBtn, stopBtn;
        private Label lblStatA, lblStatC;
        private Label urlLbl;
        private string lastUrl = "";
        private string lastAutoCopied = "";
        private string exeDir;
        private string logFile;
        private string myIp;
        private object stateLock = new object();
        private volatile bool statusBusy;
        private DateTime lastHistCheck = DateTime.MinValue;
        private string lastHistRaw = "";
        private System.Windows.Forms.Timer statusTimer;
        private object refreshLock = new object();
        private const string FirewallRuleName = "SMB-MacShare-445";
        private const string FirewallRuleMarker = "PairTransfer-managed-SMB-rule";
        private const string RestorePendingError = "还原未完成或正在进行";

        private bool SmbBusy
        {
            get { return smbConfiguring || smbReverting; }
        }

        public MainForm()
        {
            Text = "SMB 双向互访助手 - Mac ↔ Windows";
            ClientSize = new Size(680, 560);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9F);
            AutoScaleMode = AutoScaleMode.Font;

            exeDir = AppDomain.CurrentDomain.BaseDirectory;
            logFile = Path.Combine(exeDir, "pair-transfer.log");
            stateFile = Path.Combine(exeDir, "smb-state.txt");
            myIp = GetLanIp();

            // ---- 顶部横幅(常驻:配置中 / 对方连接 / 共享运行)----
            banner = new Label
            {
                Text = "SMB 共享未开启",
                Location = new Point(8, 6),
                Size = new Size(660, 30),
                AutoSize = false,
                AutoEllipsis = true,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold),
                BackColor = Color.FromArgb(229, 231, 235),
                ForeColor = Color.FromArgb(55, 65, 81)
            };

            // ---- 双向状态总览 ----
            lblStatA = new Label { Text = "① Windows → Mac:检查中…", Location = new Point(8, 42), Size = new Size(660, 20), AutoSize = false, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.Gray };
            lblStatC = new Label { Text = "② 对方连接我的共享:检查中…", Location = new Point(8, 62), Size = new Size(660, 20), AutoSize = false, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.Gray };

            // ---- ① 把 Windows 共享给 Mac ----
            GroupBox grpA = new GroupBox { Text = "① 把 Windows 共享给 Mac(Mac 用 Finder 访问、编辑)", Location = new Point(8, 82), Size = new Size(632, 118) };
            var lbl1 = new Label { Text = "文件夹:", AutoSize = true, Location = new Point(14, 30) };
            smbFolderBox = new TextBox { Location = new Point(66, 26), Width = 210, Text = "D:\\SMB共享" };
            var browseBtn = new Button { Text = "浏览", Location = new Point(284, 25), Size = new Size(56, 24) };
            browseBtn.Click += delegate { PickFolder(); };
            setupBtn = new Button { Text = "一键配置 SMB 共享", Location = new Point(348, 25), Size = new Size(132, 24) };
            setupBtn.Click += delegate { SmbSetup(); };
            stopBtn = new Button { Text = "一键还原 SMB 环境", Location = new Point(488, 25), Size = new Size(132, 24) };
            stopBtn.Click += delegate { SmbStop(); };
            urlLbl = new Label { Text = "Mac 连接: 检查中…", Location = new Point(14, 58), Size = new Size(600, 20), AutoSize = false, AutoEllipsis = true, Font = new Font("Consolas", 10.5F, FontStyle.Bold), ForeColor = Color.FromArgb(0, 100, 0), Cursor = Cursors.Hand };
            urlLbl.Click += delegate { CopyUrl(); };
            var hintA1 = new Label { Text = "Mac 在 Finder 按 Cmd+K 输入上面地址,用 Windows 账号密码登录(可勾选记住密码)", AutoSize = true, Location = new Point(14, 82), ForeColor = Color.Gray };
            grpA.Controls.AddRange(new Control[] { lbl1, smbFolderBox, browseBtn, setupBtn, stopBtn, hintA1, urlLbl });

            // ---- 日志 ----
            var lblLog = new Label { Text = "操作日志:", AutoSize = true, Location = new Point(8, 206) };
            smbLog = new TextBox
            {
                Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
                Location = new Point(8, 224), Size = new Size(632, 328),
                BackColor = Color.FromArgb(24, 24, 24), ForeColor = Color.FromArgb(232, 232, 232),
                Font = new Font("Microsoft YaHei UI", 10F), WordWrap = true
            };

            Controls.AddRange(new Control[] { banner, lblStatA, lblStatC, grpA, lblLog, smbLog });
            Shown += delegate { PollStatus(); };   // 窗体显示后再异步读取系统状态,避免启动卡顿
            FormClosing += delegate(object sender, FormClosingEventArgs e)
            {
                if (!SmbBusy) return;
                e.Cancel = true;
                MessageBox.Show(this, "正在处理 SMB 环境,请等待当前操作完成后再关闭程序。", "提示");
            };

            SmbLog("欢迎使用。一键配置把 Windows 共享给 Mac;Mac 端通过 PairTransfer-Mac.app 挂载本机共享,即可双向实时编辑。");
            FileLog("app started (SMB bidirectional)");

            // 共享状态实时检测:每 5 秒在后台线程刷新一次状态栏(不卡界面、不刷日志)
            statusTimer = new System.Windows.Forms.Timer();
            statusTimer.Interval = 5000;
            statusTimer.Tick += delegate { PollStatus(); };
            statusTimer.Start();
        }

        private void PollStatus()
        {
            if (statusBusy || SmbBusy) return;   // 配置/还原期间不并发刷新状态
            statusBusy = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { RefreshStatus(); }
                catch { }
                finally { statusBusy = false; }
            });
        }

        private void SetStat(Label lbl, string text, Color color)
        {
            if (lbl.IsDisposed) return;
            if (lbl.InvokeRequired)
            {
                try { lbl.BeginInvoke(new MethodInvoker(delegate { SetStat(lbl, text, color); })); }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return;
            }
            if (lbl.IsDisposed) return;
            lbl.Text = text;
            lbl.ForeColor = color;
        }

        // ==================== 双向状态总览 ====================

        private void RefreshStatus()
        {
            if (!Monitor.TryEnter(refreshLock)) return;
            try
            {
                RefreshStatusCore();
            }
            finally
            {
                Monitor.Exit(refreshLock);
            }
        }

        private void RefreshStatusCore()
        {
            string detectedIp = GetLanIp();
            if (!string.IsNullOrEmpty(detectedIp)) myIp = detectedIp;

            Dictionary<string, string> kv = ReadSmbState();
            bool stateBroken = File.Exists(stateFile) && !IsUsableSmbState(kv);
            bool stateLegacy = !stateBroken && File.Exists(stateFile) && kv.Count > 0 &&
                StateValue(kv, "version").Trim().Length == 0;
            bool stateReady = !kv.ContainsKey("ready") || StateValue(kv, "ready") != "0";
            string recordedShare = stateBroken || stateLegacy ? "" : StateValue(kv, "share");
            // 方向①:Windows → Mac。用一次 Get-SmbShare 同时得到"共享服务是否可用"和精确的共享状态,
            // 避免每 5 秒额外启动 net.exe,也避免 net share 截断长共享名导致误报。
            List<string> shareNames;
            string shareState = "UNKNOWN";
            bool listingOk = TryListSmbShares(out shareNames);
            if (listingOk && recordedShare.Length > 0)
            {
                int hits = 0;
                foreach (string n in shareNames)
                    if (string.Equals(n, recordedShare, StringComparison.OrdinalIgnoreCase)) hits++;
                shareState = hits > 1 ? "MULTIPLE" : (hits == 1 ? "FOUND" : "MISSING");
            }
            bool sharePresent = shareState == "FOUND";
            if (!listingOk)
            {
                SetStat(lblStatA, "① Windows → Mac:检查失败(共享服务未响应)", Color.DarkOrange);
            }
            else if (stateBroken)
            {
                SetStat(lblStatA, "① Windows → Mac:⚠ 撤销记录文件损坏,请检查 " + stateFile, Color.DarkOrange);
            }
            else if (stateLegacy)
            {
                SetStat(lblStatA, "① Windows → Mac:⚠ 旧版配置记录,建议先一键还原再重新配置以收紧防火墙范围", Color.DarkOrange);
            }
            else if (kv.ContainsKey("share"))
            {
                if (!stateReady)
                {
                    bool restorePending = string.Equals(StateValue(kv, "last_error").Trim(), RestorePendingError,
                        StringComparison.Ordinal);
                    SetStat(lblStatA, restorePending
                        ? "① Windows → Mac:⚠ 上次还原未完成,请查看日志后重试或手动处理剩余项"
                        : "① Windows → Mac:⚠ 上次配置未完成,请查看日志后重试或还原", Color.DarkOrange);
                }
                else if (sharePresent)
                {
                    SetStat(lblStatA, "① Windows → Mac:✓ 已共享(共享名 " + kv["share"] + " → " + StateValue(kv, "path") + ")", Color.SeaGreen);
                }
                else if (shareState != "MISSING")
                {
                    SetStat(lblStatA, "① Windows → Mac:⚠ 无法确认共享状态,请稍后重试或查看日志", Color.DarkOrange);
                }
                else
                {
                    SetStat(lblStatA, "① Windows → Mac:有配置记录但共享已不存在(点\"一键还原\"清理)", Color.DarkOrange);
                }
            }
            else
            {
                SetStat(lblStatA, "① Windows → Mac:未配置", Color.Gray);
            }
            bool shareRecorded = !stateBroken && kv.ContainsKey("share") && StateValue(kv, "share").Length > 0;
            lastUrl = "smb://" + (myIp ?? GetLanIp() ?? "Windows的IP")
                + (shareRecorded ? "/" + StateValue(kv, "share") : "");
            SetStat(urlLbl, "Mac 连接: " + lastUrl, Color.FromArgb(0, 100, 0));
            // 只有确实配置了共享才自动复制,避免启动时用无意义的地址覆盖用户剪贴板
            if (shareRecorded && lastAutoCopied != lastUrl && CopyToClipboard(lastUrl))
            {
                lastAutoCopied = lastUrl;   // 只有复制成功才标记,失败则下轮轮询自动重试
            }

            // 方向②:对方是否连接了我共享出去的文件夹
            // 在线:实时 SMB 会话(Get-SmbSession)+ 正在打开的文件(Get-SmbOpenFile)
            // 历史:安全日志 4624 网络登录事件(本程序以管理员运行,可读)
            if (!shareRecorded)
            {
                curSessIp = "";
                curSessUser = "";
                curOpenFiles = 0;
                SetStat(lblStatC, stateBroken
                    ? "② 对方连接我的共享:配置记录异常,无法判断"
                    : "② 对方连接我的共享:共享未开启", Color.Gray);
            }
            else
            {
                RefreshPeerStatus(myIp ?? "");
            }

            curShareConfigured = stateBroken || stateLegacy || kv.ContainsKey("share");
            curShareReady = stateReady && !stateBroken && !stateLegacy;
            curShareName = StateValue(kv, "share");
            curShareOk = curShareConfigured && curShareReady && listingOk &&
                curShareName.Length > 0 && sharePresent;
            curSharePath = kv.ContainsKey("path") ? kv["path"] : "";
            UpdateBanner();
        }

        // 未开启共享时不再每 5 秒启动一次 PowerShell,避免空转占用 CPU。
        private void RefreshPeerStatus(string selfIp)
        {
            string sess = Run("powershell.exe", "-NoProfile -Command \"$s = @(Get-SmbSession | ForEach-Object { $_.ClientComputerName + '|' + $_.ClientUserName + '|' + $_.NumOpens }); 'FILES=' + @(Get-SmbOpenFile).Count; $s\"");
            string sessIp = "", sessUser = "";
            int openFiles = 0;
            foreach (string raw in sess.Split('\n'))
            {
                string line = StripRunHeader(raw);
                if (line.Length == 0) continue;
                if (line.StartsWith("FILES=")) { int.TryParse(line.Substring(6).Trim(), out openFiles); continue; }
                string[] parts = line.Split('|');
                if (parts.Length < 3 || parts[0].Trim().Length == 0) continue;
                string ip = NormalizeClientName(parts[0]);
                if (ip.Length == 0 || IsLocalClientName(ip, selfIp)) continue;
                sessIp = ip;
                sessUser = parts[1].Trim();
            }
            if (sessIp.Length > 0)
            {
                string s3 = "② 对方连接我的共享:✓ 在线(来自 " + sessIp + ",用户 " + (sessUser.Length == 0 ? "匿名" : sessUser) + ")";
                if (openFiles > 0) s3 += " · 正在访问 " + openFiles + " 个文件";
                SetStat(lblStatC, s3, Color.SeaGreen);
            }
            else
            {
                // 历史查询较重,限频:两次查询至少间隔 30 秒
                string hist = "";
                if ((DateTime.Now - lastHistCheck).TotalSeconds >= 30)
                {
                    lastHistCheck = DateTime.Now;
                    hist = Run("powershell.exe", "-NoProfile -Command \"Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object { $_.TimeCreated.ToString('MM-dd HH:mm') + '|' + $_.Properties[8].Value + '|' + $_.Properties[5].Value + '|' + $_.Properties[18].Value }\"");
                    lastHistRaw = hist;
                }
                else
                {
                    hist = lastHistRaw;   // 30 秒内沿用上次查询结果
                }
                string hIp = "", hUser = "", hTime = "";
                foreach (string raw in hist.Split('\n'))
                {
                    string line = StripRunHeader(raw);
                    if (line.Length == 0) continue;
                    string[] parts = line.Split('|');
                    if (parts.Length < 4) continue;
                    if (parts[1].Trim() != "3") continue;               // 只要网络登录
                    string ip = NormalizeClientName(parts[3]);
                    if (ip.Length == 0 || ip == "-" || IsLocalClientName(ip, selfIp)) continue;
                    if (!IsPrivateLanAddress(ip)) continue;
                    hIp = ip;
                    hUser = parts[2].Trim();
                    hTime = parts[0].Trim();
                    break;
                }
                if (hIp.Length > 0)
                    SetStat(lblStatC, "② 对方连接我的共享:最近连接 " + hIp + "(用户 " + hUser + ")· " + hTime, Color.DarkOrange);
                else
                    SetStat(lblStatC, "② 对方连接我的共享:尚无连接记录", Color.Gray);
            }
            curSessIp = sessIp;
            curSessUser = sessUser;
            curOpenFiles = openFiles;
        }

        // ==================== ① SMB 环境配置与一键还原 ====================

        private void SmbSetup()
        {
            if (SmbBusy) { MessageBox.Show("正在处理 SMB 环境,请等待当前操作完成。", "提示"); return; }
            string path, pathError;
            if (!TryNormalizeLocalFolder(smbFolderBox.Text, out path, out pathError))
            {
                MessageBox.Show(pathError, "提示");
                return;
            }
            smbFolderBox.Text = path;

            string shareName = SmbShareNameOf(path);
            smbConfiguring = true;
            SetEnabled(setupBtn, false);
            SetEnabled(stopBtn, false);
            UpdateBanner();   // 顶部横幅立即进入"正在配置"状态并持续显示
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { SmbSetupWorker(path, shareName); }
                catch (Exception ex) { SmbLog("[失败] 配置过程出现异常: " + ex.Message); }
                finally
                {
                    smbConfiguring = false;
                    SetEnabled(setupBtn, true);
                    SetEnabled(stopBtn, true);
                    RefreshStatus();   // 恢复横幅为最终状态
                }
            });
        }

        private void SetEnabled(Control c, bool enabled)
        {
            if (c.IsDisposed) return;
            if (c.InvokeRequired)
            {
                try { c.BeginInvoke(new MethodInvoker(delegate { SetEnabled(c, enabled); })); }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return;
            }
            if (c.IsDisposed) return;
            c.Enabled = enabled;
        }

        private DialogResult AskOnUi(string text, string caption, MessageBoxButtons buttons, MessageBoxDefaultButton defaultButton)
        {
            if (IsDisposed) return DialogResult.Cancel;
            if (InvokeRequired)
            {
                DialogResult result = DialogResult.Cancel;
                try
                {
                    Invoke(new MethodInvoker(delegate
                    {
                        result = MessageBox.Show(this, text, caption, buttons, MessageBoxIcon.Question, defaultButton);
                    }));
                }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return result;
            }
            return MessageBox.Show(this, text, caption, buttons, MessageBoxIcon.Question, defaultButton);
        }

        private void SmbSetupWorker(string path, string shareName)
        {
            // 先做只读预检,确认不会覆盖用户已有的同名共享,再记录撤销所需状态。
            string listing = Run("net.exe", "share");
            if (!RunSucceeded(listing))
            {
                SmbLog("[失败] 无法读取现有共享列表,未修改系统配置。请确认 Server 服务可用后重试。");
                return;
            }
            // net share 会把超过 12 字符的共享名截断,不能用它判断是否存在。
            string shareState = SmbShareState(shareName);
            if (shareState == "UNKNOWN")
            {
                SmbLog("[失败] 无法确认是否已存在同名共享 \"" + shareName + "\",未修改系统配置。请稍后重试。");
                return;
            }
            if (shareState == "MULTIPLE")
            {
                SmbLog("[失败] 系统中存在多条同名共享 \"" + shareName + "\",无法安全判断,未修改系统配置。请手动清理后重试。");
                return;
            }
            bool shareExists = shareState == "FOUND";
            string existingPath = shareExists ? SmbExistingPath(shareName) : "";
            if (shareExists && existingPath.Length == 0)
            {
                SmbLog("[失败] 已存在同名共享\"" + shareName + "\",但无法确认它指向的路径。为避免误删,本次未做任何修改。");
                return;
            }
            if (shareExists && !PathsEqual(existingPath, path))
            {
                SmbLog("[失败] 同名共享\"" + shareName + "\"已指向 " + existingPath + "。");
                SmbLog("为避免覆盖或删除原有共享,请换一个文件夹名,或先在系统中手动移除该同名共享。");
                return;
            }

            string alias = GetPrimaryLanAlias();
            if (alias.Length == 0)
            {
                SmbLog("[失败] 未找到可用的局域网网卡,未修改系统配置。请检查网络连接后重试。");
                return;
            }

            List<string> currentNetLines = CaptureNetworkProfiles(alias);
            if (currentNetLines.Count == 0)
            {
                System.Threading.Thread.Sleep(600);
                currentNetLines = CaptureNetworkProfiles(alias);
            }
            if (currentNetLines.Count == 0)
            {
                SmbLog("[失败] 无法读取当前网络类型,未修改系统配置。请稍后重试。");
                return;
            }

            bool hadState = File.Exists(stateFile);
            Dictionary<string, string> previousState = hadState ? ReadSmbState() : new Dictionary<string, string>();
            if (hadState && !IsUsableSmbState(previousState))
            {
                SmbLog("[失败] 撤销记录文件为空或已损坏,无法安全判断原有配置。本次未修改系统。");
                SmbLog("请先保留并检查: " + stateFile + "。如确认无需还原旧配置,可手动移走后重试。");
                return;
            }

            string ruleState = GetFirewallRuleState();
            if (ruleState == "UNKNOWN")
            {
                SmbLog("[失败] 无法查询防火墙规则状态,未修改系统配置。请确认 Windows 防火墙服务可用后重试。");
                return;
            }
            if (ruleState == "MULTIPLE")
            {
                SmbLog("[失败] 系统中存在多条同名防火墙规则 \"" + FirewallRuleName + "\",无法安全判断归属。");
                SmbLog("请先在 Windows 防火墙中手动清理重名规则,再重新配置。本次未修改系统。");
                SmbLog("清理方法: Win+R → wf.msc → 入站规则 → 按名称找到 \"" + FirewallRuleName + "\" → 删除多余条目。");
                return;
            }
            string previousFwOwnership = hadState ? StateValue(previousState, "fw_created").Trim() : "";
            string previousVersion = hadState ? StateValue(previousState, "version").Trim() : "";
            string previousFwAdopted = hadState ? StateValue(previousState, "fw_adopted").Trim() : "";
            bool previousAdoptionKnown = previousVersion == "2" &&
                (previousFwAdopted == "0" || previousFwAdopted == "1");
            if (hadState && StateValue(previousState, "fw_pending").Trim() == "1")
                previousFwOwnership = "";
            if (hadState && !previousAdoptionKnown)
                previousFwOwnership = "";   // 旧状态或缺少归属字段时不能信任
            string fwOwnership;
            bool fwTakeoverPending = false;
            bool fwAdoptedForRecord = false;
            if (ruleState == "MISSING")
            {
                fwOwnership = "1";   // 当前不存在,配置过程会新建并归本程序管理
                fwAdoptedForRecord = false;   // 即使以前接管过,现在这条也是本程序新建的,还原时应删除
            }
            // 记录说规则归本程序,还要确认磁盘上这条规则确实带着本程序的描述标记。
            // 否则说明用户已经把它删掉并新建了同名规则,此时必须重新询问,不能直接改。
            // previousFwOwnership=="0" 表示规则本来属于用户、本程序从未修改,不需要校验标记。
            else if (previousFwOwnership == "0" ||
                     (previousFwOwnership == "1" && FirewallRuleIsOurs(false)))
            {
                fwOwnership = previousFwOwnership;
                fwAdoptedForRecord = previousFwOwnership == "1" && previousFwAdopted == "1";
            }
            else
            {
                DialogResult takeover = AskOnUi(
                    "发现同名防火墙规则 \"" + FirewallRuleName + "\"," +
                    (previousFwOwnership.Length > 0
                        ? "但它的内容与撤销记录不一致(可能已被删除后重建)。\n\n"
                        : "但无法确认它是否由本程序创建。\n\n") +
                    "是否接管并更新为仅允许专用/域网络、本地子网访问 445 端口的规则?\n" +
                    "选择\"否\"将取消本次配置,不改动任何系统设置。",
                    "防火墙规则归属", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
                if (takeover != DialogResult.Yes)
                {
                    SmbLog("已取消:未接管现有防火墙规则,未修改系统配置。");
                    return;
                }
                fwOwnership = "0";       // 修改成功前不标记为程序所有
                fwTakeoverPending = true;
                fwAdoptedForRecord = true;
            }

            bool legacyNetUnknown = hadState && StateValue(previousState, "net").Trim().Length == 0;
            if (legacyNetUnknown)
                SmbLog("[提示] 旧状态没有网络记录;本次会把当前网络类型作为还原基线,更早的原始类型无法自动恢复。");
            if (!hadState)
            {
                if (!SaveSmbState(shareName, path, currentNetLines, !shareExists, fwOwnership, fwTakeoverPending, fwAdoptedForRecord))
                {
                    SmbLog("[失败] 无法写入撤销记录文件: " + stateFile);
                    SmbLog("为避免留下无法还原的系统修改,本次未做任何配置。请把程序放到可写目录后重试。");
                    return;
                }
                SmbLog("已记录配置前状态(" + currentNetLines.Count + " 个网络配置文件),供\"一键还原\"撤销恢复。");
            }
            else
            {
                if (!AppendSmbShareRecord(shareName, path, !shareExists, currentNetLines, fwOwnership, fwTakeoverPending, fwAdoptedForRecord))
                {
                    SmbLog("[失败] 无法更新撤销记录文件: " + stateFile + ",本次未做任何配置。");
                    return;
                }
                SmbLog("检测到未撤销的先前配置,保留最初网络状态记录。");
            }

            bool allOk = true;
            SmbLog("========== 开始 SMB 配置 ==========");
            string currentCategory = NetworkCategoryOf(currentNetLines, alias);
            SmbLog("1/3 检查当前局域网网卡类型(" + currentCategory + ")…");
            bool netOk = true;
            if (string.Equals(currentCategory, "Public", StringComparison.OrdinalIgnoreCase))
            {
                string netCmd = "-NoProfile -ExecutionPolicy Bypass -Command \"$p = Get-NetConnectionProfile -InterfaceAlias " +
                    PsQuote(alias) + " -ErrorAction SilentlyContinue; if (-not $p) { Write-Error '找不到当前网络配置文件'; exit 1 }; $p | Set-NetConnectionProfile -NetworkCategory Private\"";
                string netOut = Run("powershell.exe", netCmd);
                netOk = RunSucceeded(netOut);
                SmbLog(netOut);
                if (!netOk)
                {
                    allOk = false;
                    SmbLog("[失败] 公共网络未切换为专用。若系统策略禁止修改,请手动把当前网络设为专用。");
                }
                else if (!SetSmbStateNetworkChanged(true))
                {
                    allOk = false;
                    SmbLog("[失败] 网络已切换,但无法记录该修改。为避免还原时漏恢复,本次标记为未完成。");
                }
            }
            else if (string.Equals(currentCategory, "Private", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(currentCategory, "DomainAuthenticated", StringComparison.OrdinalIgnoreCase))
            {
                SmbLog("   当前网络无需切换类型,省略此步。");
            }
            else
            {
                allOk = false;
                SmbLog("[失败] 无法确认当前网络类型。");
            }

            SmbLog("2/3 配置受限的 SMB 防火墙规则(仅专用/域网络、本地子网)…");
            if (fwOwnership == "1" || fwTakeoverPending)
            {
                string fwOut = EnsureFirewallRule(ruleState);
                SmbLog(fwOut);
                if (!RunSucceeded(fwOut))
                {
                    allOk = false;
                    SmbLog("[失败] 防火墙规则创建/更新失败,Mac 可能无法连接 445 端口。");
                }
                else if (fwTakeoverPending)
                {
                    if (!SetSmbStateFirewallOwned(true))
                    {
                        allOk = false;
                        SmbLog("[失败] 防火墙已更新,但无法把规则标记为本程序所有。将保留规则,后续还原不会误删。");
                    }
                    else
                    {
                        fwOwnership = "1";
                        SmbLog("[OK] 防火墙规则接管完成,仅对专用/域网络、本地子网开放 445。");
                    }
                }
            }
            else
            {
                SmbLog("   同名防火墙规则归属用户/其他程序,保留不修改;若 Mac 无法连接,请检查该规则是否已启用并放行 445。");
            }

            SmbLog("3/3 创建 SMB 共享…");
            bool shareOk = true;
            if (shareExists)
            {
                SmbLog("[OK] 该文件夹原本已有同名共享,沿用现有共享;一键还原时不会删除它。");
            }
            else
            {
                string create = Run("net.exe", "share \"" + shareName + "=" + path + "\" /GRANT:Everyone,FULL");
                SmbLog(create);
                shareOk = RunSucceeded(create);
                if (!shareOk)
                {
                    allOk = false;
                    SmbLog("[失败] 共享创建失败。撤销记录已保留,可点\"一键还原\"清理本次已做的修改。");
                }
            }

            if (allOk && shareOk)
            {
                if (!SetSmbStateReady(true, ""))
                {
                    allOk = false;
                    SmbLog("[失败] 配置已完成,但无法更新撤销记录中的完成标记。状态栏会提示未完成。");
                }
                else
                {
                    if (!SetSmbStateNeedsSkip(false))
                        SmbLog("[提示] 无法清除旧的待处理标记,下次还原时可能需要再确认一次。");
                    SmbLog("[OK] SMB 配置完成: 共享名 " + shareName + " → " + path);
                    SmbLog("未修改文件夹的 NTFS 权限;Mac 使用 Windows 账号登录后,按该账号原有权限读写。");
                    SmbLog("Mac 连接: Finder 按 Cmd+K → smb://" + (myIp ?? GetLanIp() ?? "Windows的IP") + " → 用户名 " + Environment.UserName + " + Windows 密码");
                }
            }
            if (!allOk || !shareOk)
            {
                SetSmbStateReady(false, "配置未完成");
                SmbLog("[未完成] SMB 环境未完全配置成功。请查看上方错误;系统修改记录已保留,可重试或点\"一键还原\"。");
            }
            SmbLog("");
        }

        private void SetBanner(string text, Color bg, Color fg)
        {
            if (banner.IsDisposed) return;
            if (banner.InvokeRequired)
            {
                try { banner.BeginInvoke(new MethodInvoker(delegate { SetBanner(text, bg, fg); })); }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return;
            }
            if (banner.IsDisposed) return;
            banner.Text = text;
            banner.BackColor = bg;
            banner.ForeColor = fg;
        }

        private void UpdateBanner()
        {
            if (smbConfiguring)
            {
                SetBanner("正在配置 SMB 共享,请稍候…", Color.FromArgb(219, 234, 254), Color.FromArgb(30, 58, 138));
                return;
            }
            if (smbReverting)
            {
                SetBanner("正在撤销 SMB 环境修改,请稍候…", Color.FromArgb(219, 234, 254), Color.FromArgb(30, 58, 138));
                return;
            }
            if (curShareConfigured && !curShareReady)
            {
                SetBanner("上次配置/还原未完成或记录异常(请查看日志,可重试或一键还原)", Color.FromArgb(254, 226, 226), Color.FromArgb(153, 27, 27));
                return;
            }
            if (curSessIp.Length > 0)
            {
                string usr = curSessUser.Length == 0 ? "匿名" : curSessUser;
                if (usr.Length > 24) usr = usr.Substring(0, 24) + "…";
                string s = "Mac 已连接(来自 " + curSessIp + ",用户 " + usr + ")"
                    + (curOpenFiles > 0 ? " · 正在访问 " + curOpenFiles + " 个文件" : "");
                SetBanner(s, Color.FromArgb(209, 250, 229), Color.FromArgb(6, 95, 70));
                return;
            }
            if (curShareConfigured && curShareOk)
            {
                SetBanner("✓ SMB 共享运行中,等待 Mac 连接(共享名 " + curShareName + ")", Color.FromArgb(209, 250, 229), Color.FromArgb(6, 95, 70));
                return;
            }
            if (curShareConfigured)
            {
                SetBanner("配置记录存在但共享已消失(点\"一键还原 SMB 环境\"清理)", Color.FromArgb(254, 226, 226), Color.FromArgb(153, 27, 27));
                return;
            }
            SetBanner("SMB 共享未开启 —— 点①「一键配置 SMB 共享」开始", Color.FromArgb(229, 231, 235), Color.FromArgb(55, 65, 81));
        }

        private void SmbStop()
        {
            if (SmbBusy) { MessageBox.Show("正在处理 SMB 环境,请等待当前操作完成后再还原。", "提示"); return; }
            if (!File.Exists(stateFile))
            {
                string normalized, pathError;
                if (!TryNormalizeLocalFolder(smbFolderBox.Text, out normalized, out pathError))
                {
                    SmbLog("没有需要撤销的 SMB 配置。");
                    return;
                }
                string shareName = SmbShareNameOf(normalized);
                string shareState = SmbShareState(shareName);
                if (shareState == "FOUND")
                {
                    string existingPath = SmbExistingPath(shareName);
                    if (!PathsEqual(existingPath, normalized))
                    {
                        SmbLog("没有配置记录;检测到同名共享但目标不是当前文件夹,未删除。");
                        return;
                    }
                    if (AskOnUi("未找到配置记录。仅删除共享\"" + shareName + "\"?(其他环境修改不会撤销)",
                        "确认", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
                        SmbLog(Run("net.exe", "share \"" + shareName + "\" /delete /y"));
                }
                else if (shareState == "UNKNOWN" || shareState == "MULTIPLE")
                {
                    SmbLog("没有配置记录;但无法确认共享 \"" + shareName + "\" 的当前状态,为避免误删未做任何修改。");
                }
                else SmbLog("没有需要撤销的 SMB 配置。");
                return;
            }

            Dictionary<string, string> kv = ReadSmbState();
            if (!IsUsableSmbState(kv))
            {
                MessageBox.Show("撤销记录文件为空或已损坏,无法安全判断需要还原哪些内容。\n\n" +
                    stateFile + "\n\n为避免误删共享或权限,本次未做任何修改。", "无法还原", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            bool legacyAcl = !kv.ContainsKey("acl_changed") || StateValue(kv, "acl_changed") != "0";
            bool unknownShares = HasUnknownShareOwnership(kv);
            bool unknownFirewall = HasUnknownFirewallOwnership(kv);
            bool fwPending = StateValue(kv, "fw_pending").Trim() == "1";
            bool fwAdopted = StateValue(kv, "fw_adopted").Trim() == "1";
            string msg = "将撤销本程序做过的 SMB 环境修改:\n" +
                " · 删除共享(" + (kv.ContainsKey("shares") ? kv["shares"].Replace("|", "、") : "") + ")\n" +
                (fwAdopted ? " · 保留接管前已存在的防火墙规则 " + FirewallRuleName + "(当前设置不回退)\n"
                           : " · 移除本程序新建的防火墙规则 " + FirewallRuleName + "\n") +
                (legacyAcl ? " · 旧版 Everyone 权限(下一步单独确认,默认保留)\n" : "") +
                (fwPending ? " · 上次未完成的防火墙接管(下一步单独确认)\n" : "") +
                (StateValue(kv, "net_changed").Trim() == "0" ? " · 网络类型未被本程序修改,无需恢复\n" : " · 恢复网卡网络类型为配置前状态\n") +
                (StateValue(kv, "needs_skip").Trim() == "1" ? " · 上次有未完成项,下一步会再确认\n" : "") +
                "配置前已存在的共享会跳过删除。继续?";
            if (AskOnUi(msg, "确认", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

            bool deleteUnknownShares = false, deleteUnknownFirewall = false;
            bool retryAfterPending = StateValue(kv, "needs_skip").Trim() == "1";
            if (unknownShares || unknownFirewall)
            {
                string legacyMsg = "这是旧版撤销记录,无法确认以下项目是否由本程序创建:\n" +
                    (unknownShares ? " · 同名共享\n" : "") +
                    (unknownFirewall ? " · 防火墙规则 " + FirewallRuleName + "\n" : "") +
                    "\n选择\"是\"=删除这些不确定项目;\"否\"=保留它们,只还原网络等确定项目;\"取消\"=暂不还原。\n" +
                    "注意:选择\"否\"后,保留的项目不会被记录,下次还原也无法再自动处理。";
                DialogResult legacyChoice = AskOnUi(legacyMsg, "旧版记录", MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button2);
                if (legacyChoice == DialogResult.Cancel) return;
                bool deleteUnknown = legacyChoice == DialogResult.Yes;
                deleteUnknownShares = deleteUnknown && unknownShares;
                deleteUnknownFirewall = false;
                if (unknownFirewall && deleteUnknown && unknownShares)
                {
                    DialogResult fwLegacy = AskOnUi(
                        "是否同时删除旧版记录中的同名防火墙规则 \"" + FirewallRuleName + "\"?\n\n" +
                        "无法确认该规则是否由本程序创建,默认保留。",
                        "旧版防火墙规则", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
                    deleteUnknownFirewall = fwLegacy == DialogResult.Yes;
                }
                else if (unknownFirewall && deleteUnknown)
                {
                    // 对话框里只列了防火墙这一项,用户选"是"即为确认删除它。
                    deleteUnknownFirewall = true;
                }
            }

            bool cleanLegacyAcl = false;
            if (legacyAcl)
            {
                DialogResult aclChoice = AskOnUi(
                    "旧版本曾递归给共享文件夹及其子项添加 Everyone 修改权限。\n\n" +
                    "清理会对此记录中的目录执行递归删除:所有 Everyone 权限项都会被移除," +
                    "包括你原本就手动设置的那部分,且无法精确恢复。\n\n" +
                    "是否清理?默认选择\"否\"保留现有权限。若暂不还原,请选\"取消\"。",
                    "旧版权限清理", MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button2);
                if (aclChoice == DialogResult.Cancel) return;
                cleanLegacyAcl = aclChoice == DialogResult.Yes;
            }

            bool deletePendingFirewall = false;
            bool keepPendingFirewall = false;
            if (fwPending)
            {
                DialogResult pendingChoice = AskOnUi(
                    "上次防火墙接管没有完成,当前同名规则可能已被修改。\n\n" +
                    "选择\"是\"=删除当前规则;\"否\"=保留当前规则并结束记录;\"取消\"=暂不还原。",
                    "未完成的防火墙接管", MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button2);
                if (pendingChoice == DialogResult.Cancel) return;
                deletePendingFirewall = pendingChoice == DialogResult.Yes;
                keepPendingFirewall = pendingChoice == DialogResult.No;
            }

            if (StateValue(kv, "needs_skip").Trim() == "1")
            {
                DialogResult skipChoice = AskOnUi(
                    "上次还原没有完成。\n\n" +
                    "选择\"是\"=现在重试;\"否\"=放弃未处理项并清除撤销记录;\"取消\"=暂不处理。\n" +
                    "默认选择\"取消\";只有明确选择\"否\"才会放弃记录。",
                    "上次还原未完成", MessageBoxButtons.YesNoCancel, MessageBoxDefaultButton.Button3);
                if (skipChoice == DialogResult.Cancel) return;
                if (skipChoice == DialogResult.No)
                {
                    DialogResult abandon = AskOnUi(
                        "确认放弃未处理项?\n\n" +
                        "这会删除撤销记录,但不会自动清理尚未处理的共享/防火墙/权限修改。" +
                        "之后只能手动处理。",
                        "放弃未处理项", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
                    if (abandon != DialogResult.Yes) return;
                    lock (stateLock) { try { File.Delete(stateFile); } catch { } }
                    SmbLog("已放弃未处理的还原项并清除撤销记录。");
                    return;
                }
                retryAfterPending = true;
            }

            if (!SetSmbStateReady(false, RestorePendingError))
                SmbLog("[提示] 无法更新撤销记录中的还原状态,将继续尝试还原。");
            if (retryAfterPending)
                SetSmbStateNeedsSkip(false);

            smbReverting = true;
            SetEnabled(setupBtn, false);
            SetEnabled(stopBtn, false);
            UpdateBanner();
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool restored = false;
                try
                {
                    restored = SmbStopWorker(kv, deleteUnknownShares, deleteUnknownFirewall, cleanLegacyAcl,
                        deletePendingFirewall, keepPendingFirewall);
                }
                catch (Exception ex)
                {
                    SmbLog("[失败] 撤销过程出现异常: " + ex.Message);
                }
                finally
                {
                    smbReverting = false;
                    SetEnabled(setupBtn, true);
                    SetEnabled(stopBtn, true);
                    RefreshStatus();
                    if (!restored) OfferAbandonRestore();
                }
            });
        }

        // 还原失败后必须留一个明确的"结束"出口,否则某条永久失败的记录会让用户每次还原都卡在同一步。
        private void OfferAbandonRestore()
        {
            DialogResult abandon = AskOnUi(
                "本次还原未能全部完成,撤销记录会保留,方便你排除问题后重试。\n\n" +
                "是否现在放弃这条撤销记录?\n" +
                "选择\"否\"=保留记录(推荐);\"是\"=删除记录,但不会自动清理尚未撤销的共享/防火墙/权限修改,之后只能手动处理。",
                "还原未完成", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
            if (abandon != DialogResult.Yes) return;

            DialogResult confirm = AskOnUi(
                "确认放弃?这会删除 " + stateFile + ",\n" +
                "之后本程序无法再自动撤销剩余的系统修改。",
                "确认放弃", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            lock (stateLock) { try { File.Delete(stateFile); } catch { } }
            SmbLog("已放弃未完成的撤销记录。请按日志手动检查剩余的系统修改。");
            RefreshStatus();
        }

        private bool SmbStopWorker(Dictionary<string, string> kv, bool deleteUnknownShares, bool deleteUnknownFirewall,
            bool cleanLegacyAcl, bool deletePendingFirewall, bool keepPendingFirewall)
        {
            bool allOk = true;
            bool needsSkip = false;
            SmbLog("========== 撤销 SMB 环境 ==========");

            string[] shares = (kv.ContainsKey("shares") ? kv["shares"] : StateValue(kv, "share")).Split('|');
            string[] paths = (kv.ContainsKey("paths") ? kv["paths"] : StateValue(kv, "path")).Split('|');
            string[] created = StateValue(kv, "created").Split('|');
            for (int i = 0; i < shares.Length; i++)
            {
                string share = shares[i].Trim();
                if (share.Length == 0) continue;
                string savedPath = i < paths.Length ? paths[i].Trim() : "";
                string ownership = i < created.Length ? created[i].Trim() : "";
                bool createdByUs = ownership == "1";
                bool ownershipUnknown = ownership != "0" && !createdByUs;

                if (!createdByUs && !ownershipUnknown)
                {
                    SmbLog("共享 " + share + " 在配置前就已存在,保留不删。");
                    continue;
                }
                if (ownershipUnknown && !deleteUnknownShares)
                {
                    SmbLog("共享 " + share + " 的旧记录无法确认归属,按要求保留。");
                    continue;
                }
                // 必须精确查询:net share 列表会把超过 12 字符的共享名截断,
                // 一旦误判为"已不存在"就会跳过删除并删掉撤销记录,导致共享永久残留。
                string shareState = SmbShareState(share);
                if (shareState == "MISSING")
                {
                    SmbLog("共享 " + share + " 已不存在,跳过。");
                    continue;
                }
                if (shareState != "FOUND")
                {
                    allOk = false;
                    SmbLog("[未完成] 无法确认共享 " + share + " 的当前状态,本次未删除。请稍后重试。");
                    continue;
                }
                string actualPath = SmbExistingPath(share);
                if (actualPath.Length == 0)
                {
                    SmbLog("无法确认共享 " + share + " 当前指向的路径,为安全起见保留该共享。请稍后重试。");
                    allOk = false;
                    continue;
                }
                if (savedPath.Length > 0 && !PathsEqual(actualPath, savedPath))
                {
                    SmbLog("共享 " + share + " 当前指向 " + actualPath + ",与配置记录不一致,为安全起见保留该共享。");
                    allOk = false;
                    continue;
                }
                string del = Run("net.exe", "share \"" + share + "\" /delete /y");
                SmbLog("删除共享 " + share + ": " + del);
                if (!RunSucceeded(del))
                {
                    // 竞态兜底:命令执行前共享刚好被删掉,net 会返回 exit=2;此时重新精确确认即可。
                    if (SmbShareState(share) == "MISSING")
                        SmbLog("共享 " + share + " 已不存在,视为删除成功。");
                    else allOk = false;
                }
            }

            // 旧版本会递归授予 Everyone。新版本不再改 NTFS 权限;只有旧记录才执行一次兼容清理。
            bool legacyAcl = !kv.ContainsKey("acl_changed") || StateValue(kv, "acl_changed") != "0";
            if (legacyAcl && cleanLegacyAcl)
            {
                string[] aclPaths = StateValue(kv, "acl_paths").Length > 0
                    ? StateValue(kv, "acl_paths").Split('|')
                    : paths;
                foreach (string rawPath in aclPaths)
                {
                    string p = rawPath.Trim().TrimEnd('\\');
                    if (p.Length == 0)
                    {
                        SmbLog("旧版权限清理跳过(路径为空)。");
                        continue;
                    }
                    if (!Directory.Exists(p))
                    {
                        string root = "";
                        try { root = Path.GetPathRoot(p); } catch { }
                        if (root.Length > 0 && !Directory.Exists(root))
                        {
                            needsSkip = true;
                            SmbLog("[未完成] 旧权限路径所在磁盘当前未连接: " + p);
                        }
                        else
                        {
                            SmbLog("旧权限路径已不存在,无需清理: " + p);
                        }
                        continue;
                    }
                    if (IsUnsafeAclRoot(p))
                    {
                        // 不递归清理根目录,但必须保留记录:否则用户再也看不到"这里还留着 Everyone"的提示。
                        needsSkip = true;
                        SmbLog("[跳过] 旧记录中的路径是磁盘/系统/用户根目录,出于安全考虑不递归删除 Everyone: " + p);
                        SmbLog("        如确实需要清理,请手动在文件夹属性的\"安全\"页处理该目录的 Everyone 权限。");
                        continue;
                    }
                    string aclOut = Run("icacls.exe", "\"" + p + "\" /remove *S-1-1-0 /T /C /Q", null, 300000);
                    SmbLog("清理旧版本 Everyone 授权: " + aclOut);
                    if (!RunSucceeded(aclOut)) allOk = false;
                }
            }
            else if (legacyAcl)
            {
                SmbLog("旧版 Everyone 权限清理已按你的选择跳过。");
            }
            else
            {
                SmbLog("未修改过文件夹 NTFS 权限,无需恢复 ACL。");
            }

            string fwOwnership = StateValue(kv, "fw_created").Trim();
            bool fwPending = StateValue(kv, "fw_pending").Trim() == "1";
            string fwAdoptedFlag = StateValue(kv, "fw_adopted").Trim();
            bool fwAdoptionKnown = fwAdoptedFlag == "0" || fwAdoptedFlag == "1";
            bool fwCreatedByUs = fwOwnership == "1" && !fwPending && fwAdoptionKnown && fwAdoptedFlag == "0";
            bool fwAdoptedByUs = fwOwnership == "1" && !fwPending && fwAdoptionKnown && fwAdoptedFlag == "1";
            bool fwOwnershipUnknown = !fwPending &&
                (fwOwnership == "?" || fwOwnership.Length == 0 ||
                 (fwOwnership == "1" && !fwAdoptionKnown));
            bool deleteFirewall = fwCreatedByUs || (fwOwnershipUnknown && deleteUnknownFirewall);
            // 旧版规则没有描述标记;用户已在弹窗里明确确认"删除这条不确定的规则"时也要照办。
            bool legacyShapeAllowed = StateValue(kv, "version").Trim() != "2" ||
                (fwOwnershipUnknown && deleteUnknownFirewall);
            if (deleteFirewall)
            {
                string fwState = GetFirewallRuleState();
                if (fwState == "UNKNOWN")
                {
                    allOk = false;
                    SmbLog("[未完成] 无法确认防火墙规则状态,本次未删除。请稍后重试。");
                }
                else if (fwState == "MULTIPLE")
                {
                    allOk = false;
                    SmbLog("[未完成] 发现多条同名防火墙规则,为安全起见未删除。请手动清理。");
                }
                else if (fwState == "MISSING")
                {
                    SmbLog("防火墙规则已不存在,跳过。");
                }
                // 新版状态一定写了描述标记;标记不匹配说明规则已被别人替换,不能再删。
                else if (!FirewallRuleIsOurs(legacyShapeAllowed))
                {
                    allOk = false;
                    SmbLog("[未完成] 同名防火墙规则已不是本程序创建的那条(描述标记或规则形状不匹配),为安全起见不删除。");
                    SmbLog("        请确认该规则是否需要保留;若确认多余,可手动在 Windows 防火墙中删除。");
                }
                else
                {
                    string fwOut = Run("netsh.exe", "advfirewall firewall delete rule name=\"" + FirewallRuleName + "\"", Encoding.UTF8);
                    SmbLog("移除防火墙规则: " + fwOut);
                    if (!RunSucceeded(fwOut)) allOk = false;
                }
            }
            else if (fwPending)
            {
                if (deletePendingFirewall)
                {
                    string fwState = GetFirewallRuleState();
                    if (fwState == "FOUND")
                    {
                        DialogResult confirmDelete = AskOnUi(
                            "确认删除当前防火墙规则 \"" + FirewallRuleName + "\"?\n\n" +
                            "该规则可能是配置前已存在的规则,删除后无法恢复。",
                            "删除防火墙规则", MessageBoxButtons.YesNo, MessageBoxDefaultButton.Button2);
                        if (confirmDelete == DialogResult.Yes)
                        {
                            string fwOut = Run("netsh.exe", "advfirewall firewall delete rule name=\"" + FirewallRuleName + "\"", Encoding.UTF8);
                            SmbLog("删除上次未完成接管的防火墙规则: " + fwOut);
                            if (!RunSucceeded(fwOut)) allOk = false;
                        }
                        else
                        {
                            SmbLog("已按要求保留当前防火墙规则。");
                        }
                    }
                    else if (fwState == "MISSING")
                    {
                        SmbLog("上次接管的防火墙规则已不存在,无需删除。");
                    }
                    else if (fwState == "MULTIPLE")
                    {
                        allOk = false;
                        SmbLog("[未完成] 发现多条同名防火墙规则,未自动删除。");
                    }
                    else
                    {
                        allOk = false;
                        SmbLog("[未完成] 无法确认防火墙规则状态,请稍后重试。");
                    }
                }
                else if (keepPendingFirewall)
                {
                    SmbLog("上次接管的防火墙规则已按要求保留。");
                }
                else
                {
                    allOk = false;
                    SmbLog("[未完成] 未处理上次的防火墙接管记录。");
                }
            }
            else if (fwAdoptedByUs)
            {
                SmbLog("防火墙规则是接管前已存在的规则,保留当前设置,不恢复旧配置。");
            }
            else if (fwOwnershipUnknown)
            {
                SmbLog("防火墙规则旧记录无法确认归属,默认保留。");
            }
            else
            {
                SmbLog("防火墙规则在配置前已存在,保留不删。");
            }

            bool networkRecordMissing = !kv.ContainsKey("net") || kv["net"].Trim().Length == 0;
            bool networkChanged = StateValue(kv, "net_changed").Trim() != "0";
            if (!networkRecordMissing && networkChanged)
            {
                foreach (string n in kv["net"].Split(';'))
                {
                    string item = n.Trim();
                    if (item.Length == 0) continue;
                    int i = item.LastIndexOf('|');
                    if (i < 0) continue;
                    string alias = item.Substring(0, i);
                    string cat = item.Substring(i + 1).Trim();
                    if (!IsNetworkCategory(cat))
                    {
                        SmbLog("跳过无效网络类型记录: " + item);
                        continue;
                    }
                    string restoreCmd = "-NoProfile -Command \"$p = Get-NetConnectionProfile -InterfaceAlias " +
                        PsQuote(alias) + " -ErrorAction SilentlyContinue; if (-not $p) { Write-Output 'PROFILE_NOT_FOUND'; exit 0 }; if ($p.NetworkCategory.ToString() -eq '" + cat + "') { Write-Output 'ALREADY_RESTORED'; exit 0 }; $p | Set-NetConnectionProfile -NetworkCategory " + cat + "\"";
                    string restoreOut = Run("powershell.exe", restoreCmd);
                    SmbLog("恢复网络 " + alias + " → " + cat + ": " + restoreOut);
                    if (restoreOut.IndexOf("PROFILE_NOT_FOUND", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        if (networkChanged && string.Equals(cat, "Public", StringComparison.OrdinalIgnoreCase))
                        {
                            needsSkip = true;
                            SmbLog("[未完成] 公共网络网卡 " + alias + " 当前不存在;撤销记录已保留,网卡恢复后可重试。");
                        }
                        else if (string.Equals(cat, "Public", StringComparison.OrdinalIgnoreCase))
                        {
                            SmbLog("网卡 " + alias + " 已不存在;原类型为 " + cat + ",无需恢复。");
                        }
                        else
                        {
                            SmbLog("网卡 " + alias + " 已不存在;原类型不是公共网络,未修改过,无需恢复。");
                        }
                    }
                    else if (restoreOut.IndexOf("ALREADY_RESTORED", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        SmbLog("网卡 " + alias + " 已是配置前网络类型。");
                    }
                    else if (!RunSucceeded(restoreOut)) allOk = false;
                }
            }
            else if (!networkRecordMissing)
            {
                SmbLog("网络类型未被本程序修改,无需恢复。");
            }
            else SmbLog("[提示] 状态记录中没有网络类型信息,无法自动恢复;请在系统设置中检查当前网络是否为预期类型。");

            if (needsSkip) allOk = false;
            if (allOk)
            {
                lock (stateLock) { try { File.Delete(stateFile); } catch { allOk = false; } }
            }
            else if (needsSkip)
            {
                SetSmbStateNeedsSkip(true);
            }
            if (allOk)
            {
                SmbLog("[OK] 已撤销本程序做的 SMB 环境修改。");
            }
            else
            {
                SmbLog("[未完成] 部分修改未撤销成功。撤销记录已保留,可修正问题后再次点击还原。");
            }
            if (!allOk && needsSkip)
                SmbLog("[提示] 下次点击还原可确认跳过永久缺失的网卡/磁盘项,然后清除记录。");
            SmbLog("");
            return allOk;
        }

        private string SmbShareNameOf(string path)
        {
            string name = Path.GetFileName(path.TrimEnd('\\'));
            StringBuilder sb = new StringBuilder();
            foreach (char c in name)
                if (char.IsLetterOrDigit(c) || c == '_' || c == '-') sb.Append(c);
            if (sb.Length > 80) sb.Length = 80;
            return sb.Length == 0 ? "SMBShare" : sb.ToString();
        }

        // 共享是否存在必须精确查询:net share 的名称列是 %-12.12Fws,超过 12 字符会被截断,
        // 用列表匹配会把长共享名误判为"不存在",进而漏删共享却删除撤销记录。
        // 另外 Get-SmbShare -Name 是按通配符匹配的,共享名含 * ? [ ] 时也会误判,
        // 所以这里枚举全部共享名后在本机做精确比较。
        private string SmbShareState(string name)
        {
            string path;
            return SmbShareInfo(name, out path);
        }

        private string SmbShareInfo(string name, out string path)
        {
            path = "";
            if (string.IsNullOrEmpty(name)) return "MISSING";
            string outp = Run("powershell.exe", BuildSmbShareListCommand());
            if (!RunSucceeded(outp)) return "UNKNOWN";
            int matches = 0;
            bool sawAny = false;
            foreach (string raw in outp.Split('\n'))
            {
                string line = StripRunHeader(raw);
                if (!line.StartsWith("SMBNAME=", StringComparison.Ordinal)) continue;
                sawAny = true;
                string payload = line.Substring(8);
                int sep = payload.IndexOf('\u0001');
                string actualName = sep >= 0 ? payload.Substring(0, sep) : payload;
                if (!string.Equals(actualName, name, StringComparison.OrdinalIgnoreCase)) continue;
                matches++;
                if (sep >= 0) path = payload.Substring(sep + 1).Trim();
            }
            if (!sawAny) return "UNKNOWN";
            if (matches > 1) return "MULTIPLE";
            return matches == 1 ? "FOUND" : "MISSING";
        }

        private string SmbExistingPath(string name)
        {
            string path;
            string state = SmbShareInfo(name, out path);
            return state == "FOUND" ? path : "";
        }

        // 返回 false 表示共享服务不可用/查询失败(状态栏用它区分"未响应"和"未配置")。
        private bool TryListSmbShares(out List<string> names)
        {
            names = new List<string>();
            string outp = Run("powershell.exe", BuildSmbShareListCommand());
            if (!RunSucceeded(outp)) return false;
            foreach (string raw in outp.Split('\n'))
            {
                string line = StripRunHeader(raw);
                if (!line.StartsWith("SMBNAME=", StringComparison.Ordinal)) continue;
                string payload = line.Substring(8);
                int sep = payload.IndexOf('\u0001');
                names.Add(sep >= 0 ? payload.Substring(0, sep) : payload);
            }
            return true;
        }

        private string BuildSmbShareListCommand()
        {
            // 分隔符用 \u0001,避免共享名或路径里出现 '|' 之类字符时解析错位。
            return "-NoProfile -Command \"" +
                "$all = @(); try { $all = @(Get-SmbShare -ErrorAction Stop) } catch { 'ERROR'; exit 0 }; " +
                "$all | ForEach-Object { 'SMBNAME=' + $_.Name + [char]1 + $_.Path }\"";
        }

        private bool SaveSmbState(string share, string path, List<string> netLines, bool shareCreated, string firewallOwnership, bool firewallPending, bool firewallAdopted)
        {
            lock (stateLock)
            {
                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.Append("version=2\n");
                    sb.Append("ready=0\n");
                    sb.Append("last_error=\n");
                    sb.Append("share=" + share + "\n");
                    sb.Append("path=" + path + "\n");
                    sb.Append("shares=" + share + "\n");
                    sb.Append("paths=" + path + "\n");
                    sb.Append("created=" + (shareCreated ? "1" : "0") + "\n");
                    sb.Append("fw=1\n");
                    sb.Append("fw_created=" + firewallOwnership + "\n");
                    sb.Append("fw_pending=" + (firewallPending ? "1" : "0") + "\n");
                    sb.Append("fw_adopted=" + (firewallAdopted ? "1" : "0") + "\n");
                    sb.Append("acl_changed=0\n");
                    sb.Append("net_changed=0\n");
                    sb.Append("net=" + string.Join(";", netLines.ToArray()) + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private bool AppendSmbShareRecord(string share, string path, bool shareCreated, List<string> currentNetLines, string firewallOwnership, bool firewallPending, bool firewallAdopted)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    string shares = StateValue(kv, "shares");
                    string paths = StateValue(kv, "paths");
                    string created = StateValue(kv, "created");
                    if (shares.Length == 0) shares = StateValue(kv, "share");
                    if (paths.Length == 0) paths = StateValue(kv, "path");
                    string[] shareList = shares.Split(new char[] { '|' }, StringSplitOptions.RemoveEmptyEntries);
                    string[] pathList = paths.Split('|');
                    string[] createdList = created.Split('|');
                    List<string> newShares = new List<string>();
                    List<string> newPaths = new List<string>();
                    List<string> newCreated = new List<string>();
                    for (int i = 0; i < shareList.Length; i++)
                    {
                        string itemShare = shareList[i].Trim();
                        if (itemShare.Length == 0) continue;
                        newShares.Add(itemShare);
                        newPaths.Add(i < pathList.Length ? pathList[i].Trim() : "");
                        string createdFlag = i < createdList.Length ? createdList[i].Trim() : "";
                        if (createdFlag != "0" && createdFlag != "1") createdFlag = "?";
                        newCreated.Add(createdFlag);
                    }
                    bool legacyAcl = !kv.ContainsKey("acl_changed") || StateValue(kv, "acl_changed") != "0";
                    if (legacyAcl && StateValue(kv, "acl_paths").Length == 0)
                        kv["acl_paths"] = string.Join("|", newPaths.ToArray());
                    bool found = false;
                    for (int i = 0; i < newShares.Count; i++)
                    {
                        if (string.Equals(newShares[i], share, StringComparison.OrdinalIgnoreCase))
                        {
                            found = true;
                            if (!PathsEqual(newPaths[i], path))
                            {
                                newPaths[i] = path;
                                newCreated[i] = shareCreated ? "1" : "0";
                            }
                            else if (shareCreated)
                            {
                                newCreated[i] = "1";
                            }
                            break;
                        }
                    }
                    if (!found)
                    {
                        newShares.Add(share);
                        newPaths.Add(path);
                        newCreated.Add(shareCreated ? "1" : "0");
                    }
                    List<string> recordedNet = new List<string>();
                    foreach (string item in StateValue(kv, "net").Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string trimmed = item.Trim();
                        if (trimmed.Length > 0) recordedNet.Add(trimmed);
                    }
                    foreach (string current in currentNetLines)
                    {
                        int split = current.LastIndexOf('|');
                        if (split <= 0) continue;
                        string currentAlias = current.Substring(0, split).Trim();
                        bool exists = false;
                        foreach (string item in recordedNet)
                        {
                            int oldSplit = item.LastIndexOf('|');
                            if (oldSplit > 0 && string.Equals(item.Substring(0, oldSplit).Trim(), currentAlias, StringComparison.OrdinalIgnoreCase))
                            {
                                exists = true;
                                break;
                            }
                        }
                        if (!exists) recordedNet.Add(current);
                    }
                    kv["share"] = share;
                    kv["path"] = path;
                    kv["shares"] = string.Join("|", newShares.ToArray());
                    kv["paths"] = string.Join("|", newPaths.ToArray());
                    kv["created"] = string.Join("|", newCreated.ToArray());
                    kv["net"] = string.Join(";", recordedNet.ToArray());
                    kv["version"] = "2";
                    kv["ready"] = "0";
                    kv["last_error"] = "";
                    if (!string.IsNullOrEmpty(firewallOwnership)) kv["fw_created"] = firewallOwnership;
                    else if (!kv.ContainsKey("fw_created")) kv["fw_created"] = "?";
                    kv["fw_pending"] = firewallPending ? "1" : "0";
                    kv["fw_adopted"] = firewallAdopted ? "1" : "0";
                    if (!kv.ContainsKey("acl_changed")) kv["acl_changed"] = "1";
                    if (!kv.ContainsKey("net_changed")) kv["net_changed"] = "1";
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private bool SetSmbStateReady(bool ready, string error)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    if (!IsUsableSmbState(kv)) return false;
                    kv["ready"] = ready ? "1" : "0";
                    kv["last_error"] = ready ? "" : (error ?? "");
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private bool SetSmbStateFirewallOwned(bool adopted)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    if (!IsUsableSmbState(kv)) return false;
                    kv["fw_created"] = "1";
                    kv["fw_pending"] = "0";
                    kv["fw_adopted"] = adopted ? "1" : "0";
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private bool SetSmbStateNeedsSkip(bool needsSkip)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    if (!IsUsableSmbState(kv)) return false;
                    kv["needs_skip"] = needsSkip ? "1" : "0";
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private bool SetSmbStateNetworkChanged(bool changed)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    if (!IsUsableSmbState(kv)) return false;
                    kv["net_changed"] = changed ? "1" : "0";
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    WriteSmbState(sb.ToString());
                    return true;
                }
                catch { return false; }
            }
        }

        private Dictionary<string, string> ReadSmbState()
        {
            lock (stateLock)
            {
                Dictionary<string, string> kv = new Dictionary<string, string>();
                try
                {
                    if (!File.Exists(stateFile)) return kv;
                    foreach (string line in File.ReadAllLines(stateFile))
                    {
                        int i = line.IndexOf('=');
                        if (i > 0) kv[line.Substring(0, i)] = line.Substring(i + 1);
                    }
                }
                catch { }
                return kv;
            }
        }

        private void WriteSmbState(string content)
        {
            string temp = stateFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, content, Encoding.UTF8);
            try
            {
                if (File.Exists(stateFile)) File.Replace(temp, stateFile, null);
                else File.Move(temp, stateFile);
            }
            catch
            {
                try
                {
                    File.Copy(temp, stateFile, true);
                }
                finally
                {
                    try { File.Delete(temp); } catch { }
                }
            }
        }

        private void ParseNetLines(string prof, List<string> netLines)
        {
            netLines.Clear();
            foreach (string raw in prof.Split('\n'))
            {
                string line = StripRunHeader(raw);
                if (line.Length == 0) continue;
                int i = line.LastIndexOf('|');
                if (i <= 0) continue;
                string alias = line.Substring(0, i).Trim();
                string cat = line.Substring(i + 1).Trim();
                if (alias.Length == 0 || !IsNetworkCategory(cat)) continue;
                netLines.Add(alias + "|" + cat);
            }
        }

        private List<string> CaptureNetworkProfiles(string alias)
        {
            List<string> netLines = new List<string>();
            string filter = alias.Length > 0 ? " -InterfaceAlias " + PsQuote(alias) : "";
            string cmd = "-NoProfile -Command \"Get-NetConnectionProfile" + filter +
                " -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceAlias + '|' + $_.NetworkCategory }\"";
            ParseNetLines(Run("powershell.exe", cmd), netLines);
            return netLines;
        }

        private string GetFirewallRuleState()
        {
            // 用 -DisplayName 过滤比枚举全部规则快数倍;规则不存在时 cmdlet 会写非终止错误,不能让它污染结果。
            string cmd = "-NoProfile -Command \"$r = @(Get-NetFirewallRule -DisplayName " +
                PsQuote(FirewallRuleName) + " -ErrorAction SilentlyContinue); " +
                "if ($r.Count -gt 1) { 'MULTIPLE' } elseif ($r.Count -eq 1) { 'FOUND' } else { 'MISSING' }\"";
            string outp = Run("powershell.exe", cmd);
            if (!RunSucceeded(outp)) return "UNKNOWN";
            if (outp.IndexOf("MISSING", StringComparison.OrdinalIgnoreCase) >= 0) return "MISSING";
            if (outp.IndexOf("MULTIPLE", StringComparison.OrdinalIgnoreCase) >= 0) return "MULTIPLE";
            if (outp.IndexOf("FOUND", StringComparison.OrdinalIgnoreCase) >= 0) return "FOUND";
            return "UNKNOWN";
        }

        private string EnsureFirewallRule(string ruleState)
        {
            if (ruleState != "FOUND" && ruleState != "MISSING")
                return "[firewall exit=1] 无法确认现有防火墙规则状态";

            string rule = "name=\"" + FirewallRuleName + "\"";
            string output;
            if (ruleState == "FOUND")
            {
                // netsh set 改不掉旧的地址/程序/服务/接口绑定,会留下过宽或过窄的条件。
                // Set-NetFirewallRule 支持同时设置这些筛选器,一次调用即可。
                // 注意:此路径只在规则确属本程序(新建/接管已确认)时调用,不会删改用户自建规则。
                output = Run("powershell.exe", BuildFirewallResetCommand());
                if (!RunSucceeded(output))
                    return output + "\n[提示] 现有规则可能带有无法自动重置的绑定。可手动删除或改名 \"" +
                        FirewallRuleName + "\" 后重试;本次未删除它。";
            }
            else
            {
                output = Run("netsh.exe", "advfirewall firewall add rule " + rule +
                    " dir=in action=allow protocol=TCP localport=445 profile=domain,private remoteip=LocalSubnet " +
                    "description=" + FirewallRuleMarker, Encoding.UTF8);
                if (!RunSucceeded(output)) return output;
            }

            string verifyError;
            if (!FirewallRuleMatchesScope(out verifyError))
                return "[firewall exit=1] 规则已写入但校验未通过: " + verifyError;
            return output;
        }

        private string BuildFirewallResetCommand()
        {
            return "-NoProfile -Command \"" +
                "$r = @(Get-NetFirewallRule -DisplayName " + PsQuote(FirewallRuleName) + " -ErrorAction SilentlyContinue); " +
                "if ($r.Count -ne 1) { Write-Error '规则数量不是 1'; exit 1 }; " +
                "$r | Set-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -Profile Domain,Private " +
                "-EdgeTraversalPolicy Block -Description " + PsQuote(FirewallRuleMarker) +
                " -Protocol TCP -LocalPort 445 -RemotePort Any -LocalAddress Any -RemoteAddress LocalSubnet " +
                "-Program Any -Service Any -InterfaceAlias Any -InterfaceType Any " +
                "-Authentication NotRequired -Encryption NotRequired -LocalUser Any -RemoteUser Any " +
                "-RemoteMachine Any -OverrideBlockRules $false -ErrorAction Stop\"";
        }

        // 只删除确实由本程序写入的规则:接管场景会保留,标记被替换时也保留,避免误删用户规则。
        // 旧版本创建的规则没有描述标记,但形状(入站/TCP 445/放行)一致时仍视为本程序所有,否则升级后永远删不掉。
        // allowLegacy 仅用于"状态记录明确写着我方新建"的场景:旧版本不写描述,靠形状识别。
        // 接管场景不传 true,避免把用户原有规则当成自己的删掉。
        private bool FirewallRuleIsOurs(bool allowLegacy)
        {
            string outp = Run("powershell.exe", BuildFirewallOwnershipCommand(allowLegacy));
            return RunSucceeded(outp) &&
                (outp.IndexOf("OURS", StringComparison.Ordinal) >= 0 || outp.IndexOf("LEGACY", StringComparison.Ordinal) >= 0);
        }

        private string BuildFirewallOwnershipCommand(bool allowLegacy)
        {
            return "-NoProfile -Command \"$r = @(Get-NetFirewallRule -DisplayName " + PsQuote(FirewallRuleName) +
                " -ErrorAction SilentlyContinue); if ($r.Count -ne 1) { 'MISMATCH'; exit 0 }; " +
                "if ($r[0].Description -eq " + PsQuote(FirewallRuleMarker) + ") { 'OURS'; exit 0 }; " +
                "$p = $r | Get-NetFirewallPortFilter; " +
                "if (" + (allowLegacy ? "1" : "0") + " -eq 1 -and [string]::IsNullOrEmpty($r[0].Description) -and $r[0].Direction -eq 'Inbound' -and " +
                "$r[0].Action -eq 'Allow' -and $p.Protocol -eq 'TCP' -and ($p.LocalPort -join ',') -eq '445') " +
                "{ 'LEGACY' } else { 'MISMATCH' }\"";
        }

        // 配置后回读规则,确认实际生效的范围与预期一致;避免"提示成功但 Mac 仍连不上"。
        private bool FirewallRuleMatchesScope(out string error)
        {
            error = "";
            string cmd = "-NoProfile -Command \"" +
                "$r = @(Get-NetFirewallRule -DisplayName " + PsQuote(FirewallRuleName) + " -ErrorAction SilentlyContinue); " +
                "if ($r.Count -ne 1) { 'COUNT=' + $r.Count; exit 0 }; " +
                "$p = $r | Get-NetFirewallPortFilter; $a = $r | Get-NetFirewallAddressFilter; " +
                "'PROFILE=' + [int]$r.Profile; 'ENABLED=' + $r.Enabled; 'DIR=' + $r.Direction; 'ACTION=' + $r.Action; " +
                "'PROTO=' + $p.Protocol; 'PORT=' + ($p.LocalPort -join ','); 'REMOTE=' + ($a.RemoteAddress -join ',')\"";
            string outp = Run("powershell.exe", cmd);
            if (!RunSucceeded(outp)) { error = "无法读取规则详情"; return false; }
            Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in outp.Split('\n'))
            {
                string line = StripRunHeader(raw);
                int i = line.IndexOf('=');
                if (i > 0) values[line.Substring(0, i).Trim()] = line.Substring(i + 1).Trim();
            }
            if (StateValue(values, "COUNT").Length > 0)
            {
                error = "同名规则数量为 " + StateValue(values, "COUNT");
                return false;
            }
            if (!string.Equals(StateValue(values, "ENABLED"), "True", StringComparison.OrdinalIgnoreCase))
            {
                error = "规则未启用";
                return false;
            }
            if (!string.Equals(StateValue(values, "DIR"), "Inbound", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(StateValue(values, "ACTION"), "Allow", StringComparison.OrdinalIgnoreCase))
            {
                error = "方向或动作不是入站放行";
                return false;
            }
            string profile = StateValue(values, "PROFILE");
            if (profile != "3")
            {
                error = "网络类型范围是 " + profile + "(应为 专用+域 = 3)";
                return false;
            }
            if (!string.Equals(StateValue(values, "PROTO"), "TCP", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(StateValue(values, "PORT"), "445", StringComparison.OrdinalIgnoreCase))
            {
                error = "协议/端口不是 TCP 445";
                return false;
            }
            string remote = StateValue(values, "REMOTE");
            // 系统可能把 LocalSubnet 规范化成具体网段,所以按"是否被限制"判断,而不是比对字面值。
            if (remote.Length == 0 || remote.IndexOf("Any", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                error = "远端地址未被限制(" + remote + ")";
                return false;
            }
            return true;
        }

        private bool TryNormalizeLocalFolder(string input, out string path, out string error)
        {
            path = "";
            error = "";
            string raw = (input ?? "").Trim();
            if (raw.Length < 3 || raw.IndexOf(':') != 1)
            {
                error = "请输入有效的本地路径,例如 D:\\SMB共享";
                return false;
            }
            try
            {
                string full = Path.GetFullPath(raw);
                string root = Path.GetPathRoot(full);
                if (root.Length == 0 || string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                {
                    error = "不能共享磁盘根目录。请选择磁盘中的具体文件夹,例如 D:\\SMB共享";
                    return false;
                }
                path = full.TrimEnd('\\');
            }
            catch (Exception ex)
            {
                error = "路径格式无效:\n" + raw + "\n\n" + ex.Message;
                return false;
            }
            if (!Directory.Exists(path))
            {
                error = "该文件夹不存在:\n" + path + "\n\n请检查路径,或点\"浏览\"选择现有文件夹(不自动新建)。";
                return false;
            }
            return true;
        }

        private bool PathsEqual(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
            try
            {
                a = Path.GetFullPath(a).TrimEnd('\\');
                b = Path.GetFullPath(b).TrimEnd('\\');
            }
            catch
            {
                a = a.TrimEnd('\\');
                b = b.TrimEnd('\\');
            }
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // Path.IsPathRooted 在 .NET Framework 上遇到非法字符会抛异常,状态文件损坏时不能让它把界面带崩。
        private static bool IsSafeRootedPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.IndexOfAny(new char[] { '"', '|', '\r', '\n' }) >= 0) return false;
            try
            {
                return Path.IsPathRooted(path) && path.IndexOf(':') == 1;
            }
            catch
            {
                return false;
            }
        }

        // 旧版会对记录中的目录递归删除 Everyone。磁盘根目录、系统目录、用户配置根目录绝不能这样处理。
        private static bool IsUnsafeAclRoot(string path)
        {
            try
            {
                string full = Path.GetFullPath(path).TrimEnd('\\');
                string root = Path.GetPathRoot(full);
                if (root.Length > 0 && string.Equals(full, root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                    return true;

                string[] protectedDirs = new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
                };
                foreach (string dir in protectedDirs)
                {
                    if (string.IsNullOrEmpty(dir)) continue;
                    string fullDir = Path.GetFullPath(dir).TrimEnd('\\');
                    if (string.Equals(full, fullDir, StringComparison.OrdinalIgnoreCase)) return true;
                    // 用户配置目录的上一级(例如 C:\Users)同样不能递归清理
                    string parent = Path.GetDirectoryName(fullDir);
                    if (!string.IsNullOrEmpty(parent) &&
                        string.Equals(full, parent.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            catch
            {
                return true;   // 无法判断时按危险处理,宁可跳过
            }
        }

        private static string StateValue(Dictionary<string, string> kv, string key)
        {
            string value;
            return kv.TryGetValue(key, out value) ? value : "";
        }

        private static bool IsUsableSmbState(Dictionary<string, string> kv)
        {
            if (kv == null || kv.Count == 0) return false;
            string version = StateValue(kv, "version").Trim();
            if (version.Length > 0 && version != "2") return false;
            if (version == "2" &&
                (!kv.ContainsKey("created") || !kv.ContainsKey("fw_created") ||
                 !kv.ContainsKey("fw_pending") || !kv.ContainsKey("ready") ||
                 !kv.ContainsKey("acl_changed")))
                return false;

            string ready = StateValue(kv, "ready").Trim();
            string aclChanged = StateValue(kv, "acl_changed").Trim();
            string fwCreated = StateValue(kv, "fw_created").Trim();
            string fwPending = StateValue(kv, "fw_pending").Trim();
            string netChanged = StateValue(kv, "net_changed").Trim();
            if (ready.Length > 0 && ready != "0" && ready != "1") return false;
            if (aclChanged.Length > 0 && aclChanged != "0" && aclChanged != "1") return false;
            if (fwCreated.Length > 0 && fwCreated != "0" && fwCreated != "1" && fwCreated != "?") return false;
            if (fwPending.Length > 0 && fwPending != "0" && fwPending != "1") return false;
            if (netChanged.Length > 0 && netChanged != "0" && netChanged != "1") return false;
            if (version == "2" &&
                ((ready != "0" && ready != "1") ||
                 (aclChanged != "0" && aclChanged != "1") ||
                 (fwCreated != "0" && fwCreated != "1" && fwCreated != "?") ||
                 (fwPending != "0" && fwPending != "1")))
                return false;

            string shares = StateValue(kv, "shares");
            string paths = StateValue(kv, "paths");
            if (shares.Length == 0) shares = StateValue(kv, "share");
            if (paths.Length == 0) paths = StateValue(kv, "path");
            string[] shareList = shares.Split('|');
            string[] pathList = paths.Split('|');
            string[] createdList = StateValue(kv, "created").Split('|');
            foreach (string flagValue in createdList)
            {
                string flag = flagValue.Trim();
                if (flag.Length > 0 && flag != "0" && flag != "1" && flag != "?") return false;
                if (version == "2" && flag.Length == 0) return false;
            }
            bool any = false;
            for (int i = 0; i < shareList.Length; i++)
            {
                string share = shareList[i].Trim();
                if (share.Length == 0) continue;
                if (i >= pathList.Length || pathList[i].Trim().Length == 0) return false;
                if (version == "2" && i >= createdList.Length) return false;
                string path = pathList[i].Trim();
                if (share.IndexOfAny(new char[] { '"', '|', '\\', '/', '\r', '\n' }) >= 0) return false;
                if (!IsSafeRootedPath(path)) return false;
                any = true;
            }
            foreach (string rawPath in StateValue(kv, "acl_paths").Split('|'))
            {
                string p = rawPath.Trim();
                if (p.Length == 0) continue;
                if (!IsSafeRootedPath(p)) return false;
            }
            foreach (string item in StateValue(kv, "net").Split(';'))
            {
                string n = item.Trim();
                if (n.Length == 0) continue;
                int split = n.LastIndexOf('|');
                if (split <= 0 || !IsNetworkCategory(n.Substring(split + 1).Trim())) return false;
            }
            return any;
        }

        private static bool HasUnknownShareOwnership(Dictionary<string, string> kv)
        {
            string shares = StateValue(kv, "shares");
            if (shares.Length == 0) shares = StateValue(kv, "share");
            string[] shareList = shares.Split(new char[] { '|' }, StringSplitOptions.RemoveEmptyEntries);
            string[] created = StateValue(kv, "created").Split('|');
            for (int i = 0; i < shareList.Length; i++)
            {
                if (shareList[i].Trim().Length == 0) continue;
                string flag = i < created.Length ? created[i].Trim() : "";
                if (flag != "0" && flag != "1") return true;
            }
            return false;
        }

        private static bool HasUnknownFirewallOwnership(Dictionary<string, string> kv)
        {
            if (StateValue(kv, "fw_pending").Trim() == "1") return false;
            string flag = StateValue(kv, "fw_created").Trim();
            if (flag == "1")
            {
                string adopted = StateValue(kv, "fw_adopted").Trim();
                if (adopted != "0" && adopted != "1") return true;
            }
            return flag != "0" && flag != "1";
        }

        private static string StripRunHeader(string line)
        {
            line = (line ?? "").Trim();
            if (!line.StartsWith("[")) return line;
            int headerEnd = line.IndexOf("] ", StringComparison.Ordinal);
            return headerEnd >= 0 ? line.Substring(headerEnd + 2).Trim() : "";
        }

        private static string NetworkCategoryOf(List<string> netLines, string alias)
        {
            foreach (string item in netLines)
            {
                int split = item.LastIndexOf('|');
                if (split <= 0) continue;
                if (string.Equals(item.Substring(0, split).Trim(), alias, StringComparison.OrdinalIgnoreCase))
                    return item.Substring(split + 1).Trim();
            }
            return "";
        }

        // Get-SmbSession 的 ClientComputerName 可能是 IP,也可能是 "\\计算机名";统一去掉前缀再比较。
        private static string NormalizeClientName(string value)
        {
            string name = (value ?? "").Trim();
            while (name.StartsWith("\\", StringComparison.Ordinal)) name = name.Substring(1).Trim();
            return name;
        }

        private static bool IsLocalClientName(string name, string selfIp)
        {
            if (string.IsNullOrEmpty(name)) return true;
            if (!string.IsNullOrEmpty(selfIp) &&
                string.Equals(name, selfIp, StringComparison.OrdinalIgnoreCase)) return true;
            if (name.StartsWith("127.", StringComparison.Ordinal) ||
                name.StartsWith("::1", StringComparison.Ordinal) ||
                name.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase)) return true;
            try
            {
                if (string.Equals(name, Environment.MachineName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, Dns.GetHostName(), StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }
            return false;
        }

        // 只统计局域网私有地址,避免把 172.0.x/172.32.x 这类公网地址误当成内网。
        private static bool IsPrivateLanAddress(string value)
        {
            IPAddress address;
            if (!IPAddress.TryParse((value ?? "").Trim(), out address)) return false;
            if (address.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = address.GetAddressBytes();
            if (b[0] == 10) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;   // CGNAT / Tailscale
            return false;
        }

        private static string PsQuote(string value)
        {
            return "'" + (value ?? "").Replace("'", "''") + "'";
        }

        private static bool IsNetworkCategory(string category)
        {
            return string.Equals(category, "Private", StringComparison.OrdinalIgnoreCase)
                || string.Equals(category, "Public", StringComparison.OrdinalIgnoreCase)
                || string.Equals(category, "DomainAuthenticated", StringComparison.OrdinalIgnoreCase);
        }

        private static bool RunSucceeded(string output)
        {
            if (string.IsNullOrEmpty(output)) return false;
            int marker = output.IndexOf("exit=", StringComparison.OrdinalIgnoreCase);
            if (marker < 0) return false;
            int valueStart = marker + 5;
            int valueEnd = output.IndexOf(']', valueStart);
            if (valueEnd < 0) return false;
            string code = output.Substring(valueStart, valueEnd - valueStart).Trim();
            return code == "0";
        }

        private void PickFolder()
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                try { if (Directory.Exists(smbFolderBox.Text)) fbd.SelectedPath = smbFolderBox.Text; } catch { }
                if (fbd.ShowDialog() == DialogResult.OK) smbFolderBox.Text = fbd.SelectedPath;
            }
        }

        private string Run(string fileName, string args) { return Run(fileName, args, null, 30000); }

        [DllImport("kernel32.dll")]
        private static extern int GetOEMCP();

        private static Encoding GetNativeOutputEncoding()
        {
            try { return Encoding.GetEncoding(GetOEMCP()); }
            catch { return Encoding.Default; }
        }

        // encoding 传 null 时使用当前 Windows OEM 代码页,兼容中文/英文/日文等系统。
        private string Run(string fileName, string args, Encoding encoding)
        {
            return Run(fileName, args, encoding, 30000);
        }

        private string Run(string fileName, string args, Encoding encoding, int timeoutMs)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = args;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Encoding enc = encoding ?? GetNativeOutputEncoding();
            psi.StandardOutputEncoding = enc;
            psi.StandardErrorEncoding = enc;
            try
            {
                using (Process p = Process.Start(psi))
                {
                    // 异步读取两个管道 + 超时强杀,避免个别命令挂起把后台轮询永久卡死
                    System.Threading.Tasks.Task<string> ot = p.StandardOutput.ReadToEndAsync();
                    System.Threading.Tasks.Task<string> et = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); p.WaitForExit(3000); } catch { } }
                    bool okO = ot.Wait(5000), okE = et.Wait(5000);
                    string output = okO ? ot.Result.Trim() : "(输出读取超时)";
                    string errput = okE ? et.Result.Trim() : "";
                    string text = (output + " " + errput).Trim();
                    int code;
                    try { code = p.ExitCode; } catch { code = -1; }
                    return "[" + fileName + " exit=" + code + "] " + (text.Length == 0 ? "(无输出)" : text.Replace("\n", "\n  "));
                }
            }
            catch (Exception ex)
            {
                return "[" + fileName + " exit=-1] 调用失败: " + ex.Message;
            }
        }

        private string GetLanIp()
        {
            string alias;
            return GetLanIp(out alias);
        }

        private string GetPrimaryLanAlias()
        {
            string alias;
            GetLanIp(out alias);
            return alias ?? "";
        }

        private string GetLanIp(out string alias)
        {
            alias = "";
            string bestIp = null;
            int bestScore = int.MinValue;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    IPInterfaceProperties props;
                    try { props = ni.GetIPProperties(); }
                    catch { continue; }

                    string identity = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                    int interfaceScore = ni.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? 60
                        : ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? 55 : 20;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Ppp) interfaceScore -= 50;
                    string[] virtualWords = new string[] { "virtual", "hyper-v", "vethernet", "vmware", "virtualbox", "vbox", "wsl", "docker", "tap", "tun", "vpn", "tailscale", "zerotier", "wireguard" };
                    foreach (string word in virtualWords)
                    {
                        if (identity.IndexOf(word, StringComparison.Ordinal) >= 0)
                        {
                            interfaceScore -= 120;
                            break;
                        }
                    }

                    bool hasGateway = false;
                    try
                    {
                        foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                        {
                            if (gw.Address != null && gw.Address.AddressFamily == AddressFamily.InterNetwork &&
                                !gw.Address.Equals(IPAddress.Any)) hasGateway = true;
                        }
                    }
                    catch { }
                    if (hasGateway) interfaceScore += 30;

                    foreach (UnicastIPAddressInformation info in props.UnicastAddresses)
                    {
                        if (info.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        byte[] b = info.Address.GetAddressBytes();
                        bool privateNet = (b[0] == 192 && b[1] == 168) || b[0] == 10 ||
                            (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                            (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
                        if (!privateNet) continue;
                        int score = interfaceScore;
                        if (hasGateway) score += 5;
                        try { if (info.IsDnsEligible) score += 2; } catch { }
                        if (score > bestScore)
                        {
                            bestScore = score;
                            bestIp = info.Address.ToString();
                            alias = ni.Name ?? "";
                        }
                    }
                }
            }
            catch { }
            return bestIp;
        }

        private bool CopyToClipboard(string text)
        {
            if (urlLbl.IsDisposed) return false;
            if (urlLbl.InvokeRequired)
            {
                bool ok = false;
                try { urlLbl.Invoke(new MethodInvoker(delegate { ok = CopyToClipboard(text); })); }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return ok;
            }
            try { Clipboard.SetText(text); return true; } catch { return false; }   // 剪贴板可能被其他程序短暂占用
        }

        // 点击绿色连接行 = 静默复制到剪贴板(短暂显示"✓ 已复制"后自动恢复)
        private void CopyUrl()
        {
            string url = lastUrl;
            if (url.Length == 0) url = "smb://" + (myIp ?? GetLanIp() ?? "Windows的IP");
            bool ok = CopyToClipboard(url);
            SetStat(urlLbl, "Mac 连接: " + url + (ok ? "   ✓ 已复制" : "   复制失败,请重试"), Color.FromArgb(0, 100, 0));
            System.Windows.Forms.Timer t = new System.Windows.Forms.Timer();
            t.Interval = 1500;
            t.Tick += delegate { t.Stop(); t.Dispose(); PollStatus(); };
            t.Start();
        }

        private void SmbLog(string text)
        {
            if (smbLog.IsDisposed) return;
            if (smbLog.InvokeRequired)
            {
                try { smbLog.BeginInvoke(new MethodInvoker(delegate { SmbLog(text); })); }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
                return;
            }
            if (smbLog.IsDisposed) return;
            smbLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + text + Environment.NewLine);
        }

        private void FileLog(string text)
        {
            try { File.AppendAllText(logFile, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + text + Environment.NewLine); } catch { }
        }

        [STAThread]
        static void Main()
        {
            bool isAdmin;
            try
            {
                isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { isAdmin = false; }
            if (!isAdmin)
            {
                // 配置共享需要管理员权限:自动弹 UAC 重新启动自己
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    Process.Start(psi);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("需要管理员权限才能配置 SMB 共享。\n\n" + ex.Message, "无法启动", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return;
            }

            bool createdNew;
            Mutex instanceMutex;
            try
            {
                instanceMutex = new Mutex(true, "Global\\PairTransfer.SmbAssistant", out createdNew);
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法创建单实例互斥体,程序将退出。\n\n" + ex.Message, "启动失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            using (instanceMutex)
            {
                if (!createdNew)
                {
                    MessageBox.Show("SMB 双向互访助手已在运行,请使用已打开的窗口。", "提示");
                    return;
                }
                Application.EnableVisualStyles();
                Application.Run(new MainForm());
                GC.KeepAlive(instanceMutex);
            }
        }
    }
}
