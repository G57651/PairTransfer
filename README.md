# SMB 双向互访助手(PairTransfer)

一款让 **Mac 与 Windows 在局域网内同时双向读取、编辑对方文件** 的 SMB 小工具。零第三方依赖,双击即用。

## 功能一览

**Windows 版(PairTransfer.exe,单文件,双击运行)**
- 一键配置 SMB 共享:网络类型 / 文件夹权限 / 防火墙 / 创建共享,全自动
- 一键还原:完整撤销上述全部修改,恢复配置前状态
- 实时状态栏:共享状态、对方连接检测(在线用户与正在访问的文件)
- 顶部横幅:配置中 / 对方已连接 / 运行中,常驻显示
- `smb://` 连接地址点击即复制,启动时自动进剪贴板

**Mac 版(PairTransfer.app,双击运行,需系统自带 python3)**
- 一键配置 Mac 文件共享(共享点 / 服务 / 权限,弹一次管理员密码)
- 一键还原:完整撤销
- 一键挂载 Windows 共享到 /Volumes,像本地磁盘一样直接编辑 Windows 文件
- 同款实时状态栏与横幅(本地 Web 界面,浏览器打开,无 tkinter 黑屏问题)

## 双向同时编辑

两边各自挂载对方的共享后,像本地磁盘一样直接编辑对方文件,保存即生效,重启电脑自动恢复,无需任何操作。

## 下载

在 [Releases](../../releases) 页面下载:

- `PairTransfer.exe` — Windows 版(单文件)
- `PairTransfer-Mac.tar.gz` — Mac 版(解压出 PairTransfer.app)

## 快速上手

1. **Windows**:双击 exe(弹 UAC 提权)→ 点①「一键配置 SMB 共享」
2. **Mac**:双击 PairTransfer.app → 点①「一键配置 SMB 共享」(弹一次管理员密码框)
3. **Windows 资源管理器**输入 Mac 显示的 UNC 地址 → 输入 Mac 账号密码 → 挂载
4. **Mac Finder** 按 `Cmd+K` 输入 Windows 显示的 smb:// 地址 → 输入 Windows 账号密码 → 挂载
5. 两边各输一次账号密码(系统凭据管理器 / 钥匙串会记住),之后永久免输、实时编辑

## 源码与编译

- Windows 源码:`src/PairTransfer.cs`(系统自带 csc 即可编译,完整命令见文件头注释)
- Mac 源码:`src/pairtransfer.py`(纯 Python 标准库,无需安装任何第三方包)
