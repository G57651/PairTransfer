# PairTransfer macOS 3.2

macOS 原生版源码（Swift + C），与 Windows 版配合实现 SMB 双向互访。

## 功能
- 一键把 Mac 文件夹共享给 Windows，使用系统实际 SMB 共享名
- 一键还原共享点、SMB、来宾和只读选项
- 将 Windows 共享挂载到 /Volumes，并支持断开挂载
- 共享状态、活动连接检测和诊断日志

## 构建
在 `mac-app-src` 目录执行：

```bash
./build.sh
```

默认输出到 `../mac-app/PairTransfer.app`。可指定架构或输出目录：

```bash
PAIRTRANSFER_ARCH=x86_64 PAIRTRANSFER_APP_PATH=/tmp/PairTransfer.app ./build.sh
```

## 安装包
请到 Releases 下载 `PairTransfer-Mac-v3.2.dmg`。
