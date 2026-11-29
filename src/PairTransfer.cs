// PairTransfer —— SMB 双向互访助手(Mac ↔ Windows)
// ① 一键配置 Windows 共享(一键还原完整撤销)  ② 对方连接检测  ③ 双向状态总览
// 编译:csc /target:winexe /codepage:65001 /r:System.Windows.Forms.dll /r:System.Drawing.dll PairTransfer.cs
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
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
        private string curSessIp = "", curSessUser = "";
        private int curOpenFiles;
        private bool curShareConfigured, curShareOk;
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
            Shown += delegate { RefreshStatus(); };   // 窗体显示后 OLE 就绪,重试首剪贴板写入

            SmbLog("欢迎使用。一键配置把 Windows 共享给 Mac;Mac 端通过 PairTransfer-Mac.app 挂载本机共享,即可双向实时编辑。");
            FileLog("app started (SMB bidirectional)");
            RefreshStatus();

            // 共享状态实时检测:每 5 秒在后台线程刷新一次状态栏(不卡界面、不刷日志)
            statusTimer = new System.Windows.Forms.Timer();
            statusTimer.Interval = 5000;
            statusTimer.Tick += delegate { PollStatus(); };
            statusTimer.Start();
        }

        private void PollStatus()
        {
            if (statusBusy) return;   // 上一次检测未结束时跳过本次,避免重叠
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
                try { lbl.BeginInvoke(new MethodInvoker(delegate { SetStat(lbl, text, color); })); } catch (ObjectDisposedException) { }
                return;
            }
            if (lbl.IsDisposed) return;
            lbl.Text = text;
            lbl.ForeColor = color;
        }

        // ==================== 双向状态总览 ====================

        private void RefreshStatus()
        {
            // 方向①:Windows → Mac(顺带清理状态文件里已不存在的共享记录)
            string listing = Run("net.exe", "share");
            bool listingOk = listing.IndexOf("exit=0]") >= 0;
            PruneSmbState(listing);
            Dictionary<string, string> kv = ReadSmbState();
            if (!listingOk)
            {
                SetStat(lblStatA, "① Windows → Mac:检查失败(共享服务未响应)", Color.DarkOrange);
            }
            else if (kv.ContainsKey("share"))
            {
                if (SmbListed(listing, kv["share"]))
                {
                    SetStat(lblStatA, "① Windows → Mac:✓ 已共享(共享名 " + kv["share"] + " → " + kv["path"] + ")", Color.SeaGreen);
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
            lastUrl = "smb://" + (myIp ?? GetLanIp() ?? "Windows的IP")
                + (kv.ContainsKey("share") && kv["share"].Length > 0 ? "/" + kv["share"] : "");
            SetStat(urlLbl, "Mac 连接: " + lastUrl, Color.FromArgb(0, 100, 0));
            if (lastAutoCopied != lastUrl && CopyToClipboard(lastUrl))
            {
                lastAutoCopied = lastUrl;   // 只有复制成功才标记,失败则下轮轮询自动重试
            }

            // 记录快照供顶部横幅使用(在方法末尾统一执行)

            // 方向②:对方是否连接了我共享出去的文件夹
            // 在线:实时 SMB 会话(Get-SmbSession)+ 正在打开的文件(Get-SmbOpenFile)
            // 历史:安全日志 4624 网络登录事件(本程序以管理员运行,可读)
            string selfIp = myIp ?? "";
            string sess = Run("powershell.exe", "-NoProfile -Command \"$s = @(Get-SmbSession | ForEach-Object { $_.ClientComputerName + '|' + $_.ClientUserName + '|' + $_.NumOpens }); 'FILES=' + @(Get-SmbOpenFile).Count; $s\"");
            string sessIp = "", sessUser = "";
            int openFiles = 0;
            foreach (string raw in sess.Split('\n'))
            {
                string line = raw.Trim();
                if (line.StartsWith("[")) continue;
                if (line.StartsWith("FILES=")) { int.TryParse(line.Substring(6).Trim(), out openFiles); continue; }
                string[] parts = line.Split('|');
                if (parts.Length < 3 || parts[0].Trim().Length == 0) continue;
                string ip = parts[0].Trim();
                if (ip == selfIp || ip.StartsWith("127.") || ip.StartsWith("::") || ip.StartsWith("fe80:")) continue;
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
                    string line = raw.Trim();
                    if (line.StartsWith("[")) continue;
                    string[] parts = line.Split('|');
                    if (parts.Length < 4) continue;
                    if (parts[1].Trim() != "3") continue;               // 只要网络登录
                    string ip = parts[3].Trim();
                    if (ip.Length == 0 || ip == "-" || ip == selfIp || ip.StartsWith("127.")) continue;
                    if (!(ip.StartsWith("192.168.") || ip.StartsWith("10.") || ip.StartsWith("172."))) continue;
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

            // 记录快照供顶部横幅使用
            curSessIp = sessIp;
            curSessUser = sessUser;
            curOpenFiles = openFiles;
            curShareConfigured = kv.ContainsKey("share");
            curShareOk = curShareConfigured && listing.IndexOf("exit=0]") >= 0 && SmbListed(listing, kv["share"]);
            curShareName = kv.ContainsKey("share") ? kv["share"] : "";
            curSharePath = kv.ContainsKey("path") ? kv["path"] : "";
            UpdateBanner();
        }

        // 清理状态文件中已不存在的共享记录(净残);全部失效则删除整个记录文件
        private void PruneSmbState(string listing)
        {
            if (smbConfiguring) return;   // 配置过程中共享可能尚未创建,不做净残清理
            if (listing.IndexOf("exit=0]") < 0) return;   // 查询失败时不清理,防止误删还原记录
            lock (stateLock)
            {
                try
                {
                if (!File.Exists(stateFile)) return;
                Dictionary<string, string> kv = ReadSmbState();
                if (!kv.ContainsKey("share")) return;
                string[] shares = (kv.ContainsKey("shares") ? kv["shares"] : kv["share"]).Split('|');
                string[] paths = (kv.ContainsKey("paths") ? kv["paths"] : kv["path"]).Split('|');
                int orig = 0;
                List<string> ks = new List<string>(), ps = new List<string>();
                for (int i = 0; i < shares.Length; i++)
                {
                    if (shares[i].Length == 0) continue;
                    orig++;
                    if (SmbListed(listing, shares[i]))
                    {
                        ks.Add(shares[i]);
                        ps.Add(i < paths.Length ? paths[i] : "");
                    }
                }
                if (ks.Count == orig) return; // 无可清理

                if (ks.Count == 0)
                {
                    File.Delete(stateFile);
                }
                else
                {
                    StringBuilder sb = new StringBuilder();
                    sb.Append("share=" + ks[0] + "\n");
                    sb.Append("path=" + ps[0] + "\n");
                    sb.Append("shares=" + string.Join("|", ks.ToArray()) + "\n");
                    sb.Append("paths=" + string.Join("|", ps.ToArray()) + "\n");
                    sb.Append("fw=1\n");
                    if (kv.ContainsKey("net")) sb.Append("net=" + kv["net"] + "\n");
                    File.WriteAllText(stateFile, sb.ToString(), Encoding.UTF8);
                }
                }
                catch { }
            }
        }

        // ==================== ① SMB 环境配置与一键还原 ====================

        private void SmbSetup()
        {
            if (smbConfiguring) { MessageBox.Show("正在配置 SMB 共享,请等待当前配置完成。", "提示"); return; }
            string path = smbFolderBox.Text.Trim();
            if (path.Length < 3 || path.IndexOf(':') != 1) { MessageBox.Show("请输入有效的本地路径,例如 D:\\SMB共享", "提示"); return; }
            if (!Directory.Exists(path))
            {
                MessageBox.Show("该文件夹不存在:\n" + path + "\n\n请检查路径,或点\"浏览\"选择现有文件夹(不自动新建)。", "提示");
                return;
            }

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
                try { c.BeginInvoke(new MethodInvoker(delegate { SetEnabled(c, enabled); })); } catch (ObjectDisposedException) { }
                return;
            }
            if (c.IsDisposed) return;
            c.Enabled = enabled;
        }

        private void SmbSetupWorker(string path, string shareName)
        {
            // 记录配置前状态,供"一键还原"完整撤销;已有未撤销记录时保留最初状态、累加共享
            bool hadState = File.Exists(stateFile);
            if (!hadState)
            {
                List<string> netLines = new List<string>();
                string captureCmd = "-NoProfile -Command \"Get-NetConnectionProfile | ForEach-Object { $_.InterfaceAlias + '|' + $_.NetworkCategory }\"";
                string prof = Run("powershell.exe", captureCmd);
                ParseNetLines(prof, netLines);
                if (netLines.Count == 0)
                {
                    System.Threading.Thread.Sleep(600);   // 偶发 PowerShell 慢启动,重试一次
                    prof = Run("powershell.exe", captureCmd);
                    ParseNetLines(prof, netLines);
                }
                SaveSmbState(shareName, path, netLines);
                SmbLog("已记录配置前状态(" + netLines.Count + " 个网络配置文件),供\"一键还原\"撤销恢复。");
                if (netLines.Count == 0)
                    SmbLog("[提示] 未捕获到网络配置信息,\"一键还原\"时将跳过网络类型恢复。");
            }
            else
            {
                AppendSmbShareRecord(shareName, path);
                SmbLog("检测到未撤销的先前配置,保留最初网络状态记录。");
            }

            SmbLog("========== 开始 SMB 配置 ==========");
            SmbLog("1/4 网络设为\"专用\"…");
            SmbLog(Run("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private\""));
            SmbLog("2/4 授予 Everyone 读写权限…");
            SmbLog(Run("icacls.exe", "\"" + path + "\" /grant *S-1-1-0:(OI)(CI)M /T /C /Q"));
            SmbLog("3/4 防火墙放行 SMB 端口 445…");
            string fw = Run("netsh.exe", "advfirewall firewall show rule name=\"SMB-MacShare-445\"", Encoding.UTF8);
            if (fw.IndexOf("exit=0]") >= 0)
            {
                SmbLog("   防火墙规则已存在,跳过。");
            }
            else
            {
                SmbLog(Run("netsh.exe", "advfirewall firewall add rule name=\"SMB-MacShare-445\" dir=in action=allow protocol=TCP localport=445 profile=any", Encoding.UTF8));
            }
            SmbLog("4/4 检查同名共享…");
            string listing = Run("net.exe", "share");
            if (listing.IndexOf("exit=0]") >= 0 && SmbListed(listing, shareName))
            {
                string existingPath = SmbExistingPath(shareName);
                bool sameFolder = existingPath.Length > 0 &&
                    string.Equals(existingPath.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                if (sameFolder)
                {
                    SmbLog("[OK] 该文件夹已在共享中(共享名 " + shareName + "),无需重复配置。");
                    SmbLog("Mac 连接: Finder 按 Cmd+K → smb://" + (myIp ?? GetLanIp() ?? "Windows的IP") + " → 用户名 " + Environment.UserName + " + Windows 密码");
                    RefreshStatus();
                    SmbLog("");
                    return;
                }
                string msg = "同名共享\"" + shareName + "\"当前指向:\n  " + (existingPath.Length == 0 ? "(未知)" : existingPath) +
                             "\n\n要改指向新文件夹:\n  " + path + " 吗?";
                if (MessageBox.Show(msg, "注意", MessageBoxButtons.YesNo) == DialogResult.Yes)
                {
                    SmbLog(Run("net.exe", "share " + shareName + " /delete /y"));
                }
                else
                {
                    SmbLog("已取消,未修改共享。");
                    RefreshStatus();
                    return;
                }
            }
            string create = Run("net.exe", "share \"" + shareName + "=" + path + "\" /GRANT:Everyone,FULL");
            SmbLog(create);
            if (create.IndexOf("exit=0]") >= 0)
            {
                SmbLog("[OK] SMB 共享完成: 共享名 " + shareName + " → " + path);
                SmbLog("Mac 连接: Finder 按 Cmd+K → smb://" + (myIp ?? GetLanIp() ?? "Windows的IP") + " → 用户名 " + Environment.UserName + " + Windows 密码");
            }
            else
            {
                SmbLog("[失败] 请查看上方错误信息。");
            }
            SmbLog("");
        }

        private void SetBanner(string text, Color bg, Color fg)
        {
            if (banner.IsDisposed) return;
            if (banner.InvokeRequired)
            {
                try { banner.BeginInvoke(new MethodInvoker(delegate { SetBanner(text, bg, fg); })); } catch (ObjectDisposedException) { }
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

        private void SmbStop() { SmbStop(true); }

        private void SmbStop(bool ask)
        {
            if (smbConfiguring) { if (ask) MessageBox.Show("正在配置 SMB 共享,请等待当前配置完成后再还原。", "提示"); return; }
            if (!File.Exists(stateFile))
            {
                string shareName = SmbShareNameOf(smbFolderBox.Text.Trim());
                string listing = Run("net.exe", "share");
                if (listing.IndexOf("exit=0]") >= 0 && SmbListed(listing, shareName))
                {
                    if (!ask || MessageBox.Show("未找到配置记录。仅删除共享\"" + shareName + "\"?(其他环境修改不会撤销)", "确认", MessageBoxButtons.YesNo) == DialogResult.Yes)
                        SmbLog(Run("net.exe", "share " + shareName + " /delete /y"));
                }
                else SmbLog("没有需要撤销的 SMB 配置。");
                return;
            }

            Dictionary<string, string> kv = ReadSmbState();
            string msg = "将撤销全部 SMB 环境修改:\n" +
                " · 删除共享(" + (kv.ContainsKey("shares") ? kv["shares"].Replace("|", "、") : "") + ")\n" +
                " · 移除防火墙规则 SMB-MacShare-445\n" +
                " · 恢复文件夹权限(移除 Everyone 授权)\n" +
                " · 恢复网络类型为配置前状态\n\n继续?";
            if (ask && MessageBox.Show(msg, "确认", MessageBoxButtons.YesNo) != DialogResult.Yes) return;

            SmbLog("========== 撤销 SMB 环境 ==========");
            if (kv.ContainsKey("shares"))
            {
                foreach (string s in kv["shares"].Split('|'))
                {
                    if (s.Length == 0) continue;
                    string listing = Run("net.exe", "share");
                    if (listing.IndexOf("exit=0]") >= 0 && SmbListed(listing, s))
                        SmbLog("删除共享 " + s + ": " + Run("net.exe", "share " + s + " /delete /y"));
                    else SmbLog("共享 " + s + " 已不存在,跳过。");
                }
            }
            if (kv.ContainsKey("paths"))
            {
                foreach (string p in kv["paths"].Split('|'))
                {
                    if (p.Length == 0 || !Directory.Exists(p)) { SmbLog("权限恢复跳过(文件夹不存在): " + p); continue; }
                    SmbLog("恢复文件夹权限: " + Run("icacls.exe", "\"" + p + "\" /remove *S-1-1-0 /T /C /Q"));
                }
            }
            SmbLog("移除防火墙规则: " + Run("netsh.exe", "advfirewall firewall delete rule name=\"SMB-MacShare-445\"", Encoding.UTF8));
            if (kv.ContainsKey("net") && kv["net"].Trim().Length > 0)
            {
                foreach (string n in kv["net"].Split(';'))
                {
                    string item = n.Trim();
                    if (item.Length == 0) continue;
                    int i = item.LastIndexOf('|');
                    if (i < 0) continue;
                    string alias = item.Substring(0, i);
                    string cat = item.Substring(i + 1);
                    SmbLog("恢复网络 " + alias + " → " + cat + ": " + Run("powershell.exe", "-NoProfile -Command \"Set-NetConnectionProfile -InterfaceAlias '" + alias + "' -NetworkCategory " + cat + "\""));
                }
            }
            else SmbLog("状态记录中无网络类型信息,跳过网络类型恢复。");
            SmbLog("[OK] 已撤销全部 SMB 环境修改,恢复到开启前状态。");
            SmbLog("");
            lock (stateLock) { try { File.Delete(stateFile); } catch { } }
        }

        private string SmbShareNameOf(string path)
        {
            string name = Path.GetFileName(path.TrimEnd('\\'));
            StringBuilder sb = new StringBuilder();
            foreach (char c in name)
                if (char.IsLetterOrDigit(c) || c == '_' || c == '-') sb.Append(c);
            return sb.Length == 0 ? "Exchange" : sb.ToString();
        }

        private bool SmbListed(string listing, string name)
        {
            foreach (string raw in listing.Split('\n'))
            {
                string line = raw.Trim();
                if (line.StartsWith(name) && (line.Length == name.Length || char.IsWhiteSpace(line[name.Length]))) return true;
            }
            return false;
        }

        private string SmbExistingPath(string name)
        {
            string outp = Run("powershell.exe", "-NoProfile -Command \"(Get-SmbShare -Name '" + name + "').Path\"");
            if (outp.IndexOf("exit=0]") < 0) return "";
            int i = outp.IndexOf(']');
            string p = outp.Substring(i + 1).Trim();
            try { if (p.Length > 0 && Directory.Exists(p)) return p; } catch { }
            return "";
        }

        private void SaveSmbState(string share, string path, List<string> netLines)
        {
            lock (stateLock)
            {
                try
                {
                    StringBuilder sb = new StringBuilder();
                    sb.Append("share=" + share + "\n");
                    sb.Append("path=" + path + "\n");
                    sb.Append("shares=" + share + "\n");
                    sb.Append("paths=" + path + "\n");
                    sb.Append("fw=1\n");
                    sb.Append("net=" + string.Join(";", netLines.ToArray()) + "\n");
                    File.WriteAllText(stateFile, sb.ToString(), Encoding.UTF8);
                }
                catch { }
            }
        }

        private void AppendSmbShareRecord(string share, string path)
        {
            lock (stateLock)
            {
                try
                {
                    Dictionary<string, string> kv = ReadSmbState();
                    string shares = kv.ContainsKey("shares") ? kv["shares"] : "";
                    string paths = kv.ContainsKey("paths") ? kv["paths"] : "";
                    if (!ListHas(shares, share)) shares = shares.Length == 0 ? share : shares + "|" + share;
                    if (!ListHas(paths, path)) paths = paths.Length == 0 ? path : paths + "|" + path;
                    kv["share"] = share;
                    kv["path"] = path;
                    kv["shares"] = shares;
                    kv["paths"] = paths;
                    StringBuilder sb = new StringBuilder();
                    foreach (KeyValuePair<string, string> e in kv) sb.Append(e.Key + "=" + e.Value + "\n");
                    File.WriteAllText(stateFile, sb.ToString(), Encoding.UTF8);
                }
                catch { }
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

        private bool ListHas(string list, string v)
        {
            foreach (string s in list.Split('|')) if (s == v) return true;
            return false;
        }

        private void ParseNetLines(string prof, List<string> netLines)
        {
            foreach (string raw in prof.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("[") || !line.Contains("|")) continue;
                netLines.Add(line);
            }
        }

        private void PickFolder()
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                try { if (Directory.Exists(smbFolderBox.Text)) fbd.SelectedPath = smbFolderBox.Text; } catch { }
                if (fbd.ShowDialog() == DialogResult.OK) smbFolderBox.Text = fbd.SelectedPath;
            }
        }

        private string Run(string fileName, string args) { return Run(fileName, args, null); }

        // encoding 传 null 时用 GBK(936):net/icacls/powershell 重定向输出为 GBK;
        // netsh(Win11)重定向输出为 UTF-8,调用时需显式传 Encoding.UTF8
        private string Run(string fileName, string args, Encoding encoding)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = args;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Encoding enc = encoding ?? Encoding.GetEncoding(936);
            psi.StandardOutputEncoding = enc;
            psi.StandardErrorEncoding = enc;
            try
            {
                using (Process p = Process.Start(psi))
                {
                    // 异步读取两个管道 + 30 秒超时强杀,避免个别命令挂起把后台轮询永久卡死
                    System.Threading.Tasks.Task<string> ot = p.StandardOutput.ReadToEndAsync();
                    System.Threading.Tasks.Task<string> et = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(30000)) { try { p.Kill(); p.WaitForExit(3000); } catch { } }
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
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (UnicastIPAddressInformation info in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (info.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            byte[] b = info.Address.GetAddressBytes();
                            bool privateNet = (b[0] == 192 && b[1] == 168) || b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31);
                            if (privateNet) return info.Address.ToString();
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        private bool CopyToClipboard(string text)
        {
            if (urlLbl.IsDisposed) return false;
            if (urlLbl.InvokeRequired)
            {
                bool ok = false;
                try { urlLbl.Invoke(new MethodInvoker(delegate { ok = CopyToClipboard(text); })); } catch (ObjectDisposedException) { }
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
            t.Tick += delegate { t.Stop(); t.Dispose(); RefreshStatus(); };
            t.Start();
        }

        private void SmbLog(string text)
        {
            if (smbLog.IsDisposed) return;
            if (smbLog.InvokeRequired)
            {
                try { smbLog.BeginInvoke(new MethodInvoker(delegate { SmbLog(text); })); } catch (ObjectDisposedException) { }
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
                // 配置共享/挂载/写凭据都需要管理员权限:自动弹 UAC 重新启动自己
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    Process.Start(psi);
                }
                catch { }
                return;
            }

            // 单实例保护:防止多开导致状态文件并发写入(按进程名检测,简单可靠)
            if (Process.GetProcessesByName(Path.GetFileNameWithoutExtension(Application.ExecutablePath)).Length > 1)
            {
                MessageBox.Show("SMB 双向互访助手已在运行,请使用已打开的窗口。", "提示");
                return;
            }

            Application.EnableVisualStyles();
            Application.Run(new MainForm());
        }
    }
}
