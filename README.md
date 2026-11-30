# SMB 双向互访助手（PairTransfer）

让 Mac 与 Windows 通过 SMB 同时双向读写、编辑对方文件，提供一键配置、一键还原和连接状态检测。

## 平台支持

- Windows 原生版：`PairTransfer.exe`，零第三方依赖。
- macOS 原生版 1.0.0：Swift + AppKit + WebKit，通用架构 `arm64 + x86_64`，需 macOS 13 或更高版本。

## Windows 功能

- 一键配置 SMB 共享：网络类型 / 防火墙 / 创建共享全自动
- 不递归修改文件夹 NTFS 权限；客户端使用 Windows 账号登录，按该账号原有权限读写
- 防火墙规则仅对专用/域网络、本地子网开放 445 端口
- 一键还原：撤销本程序创建的共享、防火墙规则和网络类型修改
- 不会覆盖已有同名共享；发现重名会停止配置并提示
- 防火墙规则写入后回读校验，还原失败时可重试或明确放弃
- 实时状态栏、顶部横幅和连接地址点击复制

## macOS 功能与修复

- 一键把 Mac 文件夹共享给 Windows
- 使用系统实际 SMB 共享名，不再把记录名和 SMB 名混用
- 一键还原共享点、SMB、来宾和只读选项
- 将 Windows 共享挂载到 `/Volumes`，支持测试连接和断开挂载
- 共享列表读取失败时不再误判为共享丢失
- 新增“刷新共享状态”授权读取与本地缓存，避免反复弹窗
- 配置失败或授权取消时安全回退状态记录，避免留下不可还原配置
- 状态文件改为 JSON，避免特殊路径与共享名导致错配
- 不再修改共享文件夹 POSIX 权限
- 修复新版 macOS `/bin/ps` 路径、局域网 IP 选择和域名账号挂载
- 应用内确认弹窗、可调整窗口和更清晰的错误提示
- 通用架构 App，支持 Apple Silicon 与 Intel Mac

> macOS 首次运行若提示共享状态或连接检测受限，请点“刷新共享状态”授权读取；连接检测需要时可在“系统设置 → 隐私与安全性 → 完全磁盘访问权限”中允许本应用，再退出并重新打开。

## 下载

在 [Releases](../../releases) 页面下载：

- `PairTransfer.exe`：Windows 版
- `PairTransfer-Mac-v1.0.0.dmg`：macOS 1.0.0 安装包（推荐）

## 快速上手（Windows）

1. 双击 `PairTransfer.exe`，按提示允许管理员权限。
2. 选择要共享的文件夹，点「一键配置 SMB 共享」。
3. 在 Mac 使用 Finder 连接显示的 `smb://IP/共享名` 地址。
4. 使用 Windows 账号和密码登录；需要撤销时点「一键还原 SMB 环境」。

## 快速上手（macOS）

1. 从 DMG 打开 `PairTransfer.app`，拖入“应用程序”文件夹。
2. 选择要共享给 Windows 的文件夹，点「一键配置 SMB 共享」。
3. 如需访问 Windows 共享，填写 Windows 地址、共享名和可选账号，点「挂载到 /Volumes」。
4. 系统登录框出现时输入 Windows 密码；需要撤销时使用「一键还原 SMB 环境」或「断开挂载」。

## 源码与编译

### Windows

- 源码：`src/PairTransfer.cs`
- 使用系统自带的 .NET Framework `csc`：

```bat
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /optimize+ /codepage:65001 /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:PairTransfer.exe src\PairTransfer.cs
```

### macOS

- 源码：`mac-app-src/`
- 在 `mac-app-src` 目录执行：

```bash
bash build.sh
```

默认输出到 `../mac-app/PairTransfer.app`。可指定架构或输出目录：

```bash
PAIRTRANSFER_ARCH=x86_64 PAIRTRANSFER_APP_PATH=/tmp/PairTransfer.app bash build.sh
```

macOS 构建需要 Xcode Command Line Tools，目标最低版本为 macOS 13.0。

## 从旧版本升级

- Windows：先用新版执行一次“一键还原”，再重新配置。
- macOS：直接替换 App；旧版状态记录会在首次配置时按当前共享选项修复，执行还原前建议先点“刷新共享状态”确认。
