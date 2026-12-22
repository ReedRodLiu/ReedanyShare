# ReedanyShare

[English](README.md) | **简体中文**

独立的 AnyShare 文件同步引擎，以及面向 macOS（File Provider）与 Windows（Cloud Files API）的原生按需挂载原型。

> **免责声明：** ReedanyShare 为非官方独立项目，与爱数（AISHU）无隶属、背书或赞助关系。本仓库不包含任何官方客户端二进制文件、部署证书、凭据或真实服务器地址。

## 项目组成

| 目录 | 说明 |
| --- | --- |
| [`anyshare_bidir_sync/`](anyshare_bidir_sync/) | 独立的双向与版本化同步 CLI（支持 `direct` 与 `versioned` 模式）、严格 TLS 校验与可选叶证书固定、持久化 SQLite 远端写入意图日志，以及 Windows Credential Manager 凭据支持。 |
| [`anyshare_sync_probe/`](anyshare_sync_probe/) | `anyshare_bidir_sync` 复用的 AnyShare Web REST 客户端与小文件传输原语。 |
| [`macOS/AnyShareNativeMac/`](macOS/AnyShareNativeMac/) | 基于 Apple `NSFileProviderReplicatedExtension` 的 macOS 原生按需挂载原型，支持按需下载、“始终保留下载 / 停止保留下载”操作、驱逐测试及版本化目录桥接。 |
| [`windows/AnyShareNativeWindows/`](windows/AnyShareNativeWindows/) | 基于 Microsoft Cloud Files API（`cfapi`）的 Windows 原生按需挂载原型，支持资源管理器占位符水合/脱水、包身份校验及版本化目录桥接。 |
| [`packaging/`](packaging/) | PyInstaller `onedir` 打包配置、PowerShell 构建脚本与脱敏示例配置 `config.example.json`。 |
| [`tests/`](tests/) | 使用合成夹具与临时密钥/证书的离线单元测试与跨语言桥接测试。 |

## 核心设计特点

- **独立会话：** 使用普通用户凭据通过 `eac-user` 或 `web-oauth` 模式建立独立 HTTPS 会话，不复用官方桌面客户端的 token、Cookie 或后台进程。
- **默认严格 TLS：** 默认使用 CA 证书链校验，支持显式 `--ca-bundle` 或经独立核验的叶证书固定（证书文件 + SHA-256 + `--connect-to-host`）。`anyshare_bidir_sync` 不提供关闭 TLS 校验的开关。
- **不内置部署私钥/公钥/证书：** 请通过环境变量 `ANYSHARE_SIGNIN_PUBLIC_KEY` 指定你的部署所用的登录 RSA 公钥（或在本地放入 `anyshare_bidir_sync/assets/signin-public.pem`、`signin-web-public.pem`）。
- **崩溃安全的直写日志：** 在 `direct` 模式下，每次远端写入前先记录到 `.remote-intents.sqlite3`；中断后若状态不明，会停止并提示通过 `pending-writes` 人工核查，避免盲目重放。
- **模式隔离：** 每次同步前校验远端根目录结构，防止 `direct` 与 `versioned` 模式混用。

## 快速开始

### 1. 安装 Python 依赖

需要 Python 3.9+（Windows 打包推荐 64 位 CPython 3.12）：

```bash
python3 -m pip install -r requirements.txt
```

### 2. 运行离线测试

```bash
python3 -m unittest discover -s tests -v
```

### 3. 配置与运行 `anyshare_bidir_sync`

通过环境变量传入你部署环境的登录 RSA 公钥（或将其本地放置在 `anyshare_bidir_sync/assets/`）：

```bash
export ANYSHARE_SIGNIN_PUBLIC_KEY='/path/to/your-signin-public.pem'
```

查看命令帮助：

```bash
python3 -m anyshare_bidir_sync --help
```

复制 [`packaging/config.example.json`](packaging/config.example.json)，填写你自己的服务器源地址、用户名与本地同步目录后运行：

```bash
python3 -m anyshare_bidir_sync --config /path/to/config.json doctor
python3 -m anyshare_bidir_sync --config /path/to/config.json login-test
python3 -m anyshare_bidir_sync --config /path/to/config.json sync --once
```

Windows 独立 EXE 打包与 Credential Manager 用法见 [`docs/windows-build-and-launch.md`](docs/windows-build-and-launch.md)。

## 原生按需挂载原型

- **macOS（File Provider）：** 构建与测试说明见 [`macOS/AnyShareNativeMac/README.md`](macOS/AnyShareNativeMac/README.md)。
- **Windows（Cloud Files API）：** 构建、注册与测试说明见 [`windows/AnyShareNativeWindows/README.md`](windows/AnyShareNativeWindows/README.md)。

## 安全说明

部署前或报告安全问题请先阅读 [`SECURITY.md`](SECURITY.md)。

## 许可证

本项目采用 **MIT + NO CLAUDE License (MITNC-1.0)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`），完整条款见 [`LICENSE`](LICENSE)。

说明：由于 MITNC-1.0 排除了 Anthropic, PBC 及其关联方（包括 Claude），它属于定制的 *source-available* 许可协议，而非 OSI 认证的标准开源协议。
