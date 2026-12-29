# Rust 主线打包与发布（S7）

本目录是 Rust 主线（`anyshare-core` + Tauri GUI `anyshare-gui` + 原生壳）的发布打包工具链。每个平台交付**一个单一安装包**，共享同一语义版本（当前 `0.1.0`）。发布产物中**不包含任何 Python 运行时**；这里的 Python 脚本仅用于构建/验收平面的版本校验与 feed 生成（stdlib only）。

本目录为自包含的公开打包入口；内部决策与本机验收记录不随公开仓库分发。

## 目录

```
packaging/rust/
  verify_versions.py                 # 版本一致性验收（所有组件/模板/锁文件）
  updater/make_latest_json.py        # 生成 Tauri latest.json（darwin-aarch64 + darwin-x86_64）
  macos/
    build_unified_app.sh             # 构建并组装统一 ReedAnyshare.app + DMG（可选签名交接）
    create_updater_archive.sh        # 从组装/签名后的最终统一 app 生成并签名 Tauri 更新包
    sign_notarize_dmg.sh             # Developer ID 由内向外签名 + notarize + staple + DMG
    create_dmg.sh                    # hdiutil UDZO DMG + /Applications 符号链接
    com.reedrodliu.anyshare.core.plist.template  # SMAppService LaunchAgent
    register_login_item.swift        # SMAppService.agent(plistName:) 注册/注销 helper
    entitlements/app.entitlements.in
    entitlements/appex.entitlements.in
    entitlements/core.entitlements.in
  windows/
    AppxManifest.xml.template        # 生产 MSIX manifest（非合成测试 manifest）
    appinstaller.xml.template        # .appinstaller 自动更新模板
    build_msix.ps1                   # Windows 主机：构建 + MakeAppx + SignTool + .appinstaller
  build/                             # 构建输出（已 gitignore）
```

## 版本一致性

```bash
python3 packaging/rust/verify_versions.py --root . --expected 0.1.0
```

校验：`core/Cargo.toml`、`gui/src-tauri/Cargo.toml`、`Cargo.lock`（`anyshare-core`/`anyshare-gui`）、`gui/package.json`、`gui/package-lock.json`、`gui/src-tauri/tauri.conf.json`、`packaging/rust/windows/AppxManifest.xml.template`（`Identity Version`，`x.y.z.0`）、`packaging/rust/windows/appinstaller.xml.template`（`AppInstaller` 与 `MainBundle`）。任一漂移退出非零。升级版本时同步修改这些源文件（模板中第四段固定为 0）。

## 产物布局（artifact layout）

macOS（`packaging/rust/build/macos/`）：

```
ReedAnyshare.app/
  Contents/
    Info.plist                       # CFBundleShortVersionString/CFBundleVersion = <version>, LSMinimumSystemVersion=13.0
    MacOS/
      anyshare-gui                   # Tauri GUI 主程序（CFBundleExecutable=anyshare-gui；以 Tauri 产物为准）
      anyshare-core                  # core daemon，与 GUI 可执行文件同目录（GUI 自动拉起查找 sibling）
      anyshare-login-item            # SMAppService agent 注册 helper
    PlugIns/
      AnyShareNativeMacFileProvider.appex/   # 内嵌 File Provider 扩展
    Resources/
      signin-public.pem                      # EAC 登录公钥（若目标环境使用 EAC）
      signin-web-public.pem                  # web-oauth 登录公钥（真实登录必需）
    Library/LaunchAgents/
      com.reedrodliu.anyshare.core.plist      # ProgramArguments = <install>/Contents/MacOS/anyshare-core daemon, RunAtLoad
  ...
ReedAnyshare-<version>-<arch>.app.zip          # 仅签名/公证流程生成
ReedAnyshare-<version>-<arch>.dmg              # UDZO，内含 ReedAnyshare.app + Applications -> /Applications
  updater/                                 # 当设置 TAURI_SIGNING_PRIVATE_KEY 或 TAURI_SIGNING_PRIVATE_KEY_PATH 时
    ReedAnyshare-<version>-<arch>.app.tar.gz
    ReedAnyshare-<version>-<arch>.app.tar.gz.sig
  build-info.json                          # 机器可读摘要（signed/notarized/version/arch）
  sign-entitlements/                       # 签名流程渲染后的 entitlements
  notary-*.json / notary-*.stderr.log      # notarytool 原始结果
```

Windows（`packaging\rust\build\windows\`）：

```
ReedAnyshare-<version>-<arch>.msix       # ReedAnyshare.exe + anyshare-core.exe + AnyShareNativeWindows.exe + Assets + AppxManifest.xml
ReedAnyshare-<version>-<arch>.msix.sha256
ReedAnyshare.appinstaller                # 自动更新入口（Uri + MainBundle.Uri 指向 HTTPS feed）
stage\                               # MSIX 暂存目录
provider-build\                      # provider CMake/Ninja 构建目录
```

更新 feed（静态 HTTPS，host-agnostic）：

```
<base>/<channel>/
  latest.json                        # macOS Tauri updater（version/notes/pub_date/platforms darwin-aarch64 & darwin-x86_64）
  ReedAnyshare-<version>-<arch>.app.tar.gz  (+ .sig)
  ReedAnyshare.appinstaller              # Windows App Installer feed
  ReedAnyshare-<version>-<arch>.msix
```

## 必需密钥 / 证书 / 主机

| 项目 | 用途 | 存放位置 | 是否入库 |
|---|---|---|---|
| Developer ID Application 证书+私钥 | macOS appex/core/app/DMG 签名 | 登录钥匙串 | 否 |
| Apple 公证凭据 | `notarytool`（app zip + DMG） | Keychain profile 或 `APPLE_ID`/`APPLE_TEAM_ID`/`APPLE_APP_PASSWORD` env | 否 |
| macOS provisioning profiles（通常需要） | app-group + File Provider entitlement 的 Developer ID 分发 | `--core-provision` / `--appex-provision`（即 `--app-provision` / `--appex-provision`） | 否 |
| Tauri minisign 私钥 | 签名 `.app.tar.gz` 更新包 | `.secrets/` 或 CI secret `TAURI_SIGNING_PRIVATE_KEY_PATH`（推荐，局部文件）或 `TAURI_SIGNING_PRIVATE_KEY`（内联内容），+ 可选 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | 否（`.gitignore` 已忽略 `.secrets/`、`*.key`、`*.pem`） |
| Tauri minisign 公钥 | 内嵌 `tauri.conf.json` `plugins.updater.pubkey` | 源文件 | 是（公钥可公开） |
| ReedAnyshare 登录公钥（公开资产，非私钥） | web-oauth/EAC 登录时 RSA 加密密码 | `anyshare_bidir_sync/assets/signin-public.pem`、`signin-web-public.pem`（构建时复制到 `Contents/Resources/`） | 是（公开公钥；须与目标 AnyShare 环境一致） |
| Windows 代码签名证书 | MSIX `SignTool` | PFX 文件（`-CertificatePath`）或本机证书存储（`-CertificateThumbprint`） | 否 |
| 构建主机 | macOS 13+ 带 Xcode / Rust / Node；Windows 10/11 带 VS C++、CMake/Ninja、Windows SDK、Rust、Node | — | — |

**当前仓库内嵌的 `plugins.updater.pubkey` 是开发密钥公钥，不是生产密钥。** 生产发布前必须由发布负责人生成并替换（见下文）。

## macOS 命令

未签名本地验证（本机可跑，不代表可分发）：

```bash
export PATH="$HOME/.cargo/bin:$PATH"
packaging/rust/macos/build_unified_app.sh --arch arm64
# 产物：
#   packaging/rust/build/macos/ReedAnyshare.app
#   packaging/rust/build/macos/ReedAnyshare-0.1.0-arm64.dmg
#   packaging/rust/build/macos/build-info.json
```

说明：`build_unified_app.sh` 会运行 `verify_versions.py`、`cargo build --release -p anyshare-core`、`xcodebuild`（未签名 appex，`CODE_SIGNING_ALLOWED=NO`）、`npm ci`、`npx tauri build --bundles app --config <createUpdaterArtifacts=false>`（**始终**关闭 Tauri 构建期 updater 产物：Tauri 在组装统一 app 之前运行，其预组装归档只有 GUI，不能作为更新包）、组装 app、把 `anyshare_bidir_sync/assets/` 下的两个**公开登录公钥** `signin-public.pem` / `signin-web-public.pem` 复制到 `Contents/Resources/`（缺少任一文件会构建失败；不会复制任何 Python 代码）、`swiftc` 编译 `anyshare-login-item`、渲染并 `plutil -lint` LaunchAgent plist、写 `Info.plist` 版本、`create_dmg.sh` 制作 DMG。若设置了签名密钥，则在最终组装（以及签名路径下的签名/公证/staple）之后调用 `create_updater_archive.sh`，从最终统一 `ReedAnyshare.app` 制作并签名 updater 归档。跨架构需 `rustup target add` 对应 target；Intel 需在 x86_64 主机或交叉构建。

签名 + 公证 + DMG（需人工持有的 Apple 凭据）：

```bash
export APPLE_ID="release@example.com"
export APPLE_TEAM_ID="ABCDE12345"
export APPLE_APP_PASSWORD="xxxx-xxxx-xxxx-xxxx"    # app-specific password；或改用 keychain profile
# 或者一次性：
# xcrun notarytool store-credentials anyshare-notary --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APP_APP_PASSWORD"
# export NOTARY_KEYCHAIN_PROFILE=anyshare-notary

packaging/rust/macos/build_unified_app.sh \
  --arch arm64 \
  --sign-identity "Developer ID Application: Your Name (ABCDE12345)" \
  --team-id ABCDE12345 \
  --core-provision /path/to/ReedAnyshare.provisionprofile \
  --appex-provision /path/to/ReedAnyshareFileProvider.provisionprofile
```

也可对已组装 app 单独执行：

```bash
APPLE_ID=... APPLE_TEAM_ID=... APPLE_APP_PASSWORD=... \
packaging/rust/macos/sign_notarize_dmg.sh \
  --app packaging/rust/build/macos/ReedAnyshare.app \
  --version 0.1.0 --arch arm64 \
  --sign-identity "Developer ID Application: Your Name (ABCDE12345)" \
  --team-id ABCDE12345 \
  --output-dmg packaging/rust/build/macos/ReedAnyshare-0.1.0-arm64.dmg
```

脚本顺序：**只读预检**（必需工具、app/appex bundle、`--sign-identity` 必须为 `Developer ID Application:` 前缀否则 exit 3、钥匙串身份、公证凭据；预检失败不修改 app、不创建 build/输出目录）→ 规范化并创建 build/输出目录 → 渲染 entitlements（`@@TEAM_ID@@` 替换为 Team ID；core entitlements 仅保留 `com.apple.security.application-groups`，不授予 sandbox/app-id）→ 将 app group `<TEAM_ID>.com.reedrodliu.anyshare.native-macos` 写入 appex Info.plist `NSExtension:NSExtensionFileProviderDocumentGroup` 与 app Info.plist `AnyShareAppGroupIdentifier` 并回读校验 → 嵌入可选 provisioning profile（缺省显式 WARN）→ 由内向外签名 appex → core（带 `core.entitlements`）→ login helper → app（均 `--options runtime --timestamp`）→ 校验导出的签名 entitlements 含 app/core app group → `codesign --verify --deep --strict` + hardened runtime 检查 → ditto 压缩 app zip → `notarytool submit --wait` → `stapler staple/validate` app → `create_dmg.sh` → `codesign` DMG → `notarytool` DMG → `stapler` DMG → `spctl --assess` app 与 DMG → 若设置了签名密钥则调用 `create_updater_archive.sh` 从已签名/公证/staple 的最终统一 app 生成并签名 updater 归档 → 更新 `build-info.json`（主程序名取自 Info.plist `CFBundleExecutable`）。

签名请求必须指定 `--sign-identity` 与 `--team-id`；未提供时只走未签名路径。`ANYSHARE_APP_PROVISION` / `ANYSHARE_APPEX_PROVISION` 环境变量作用同 `--app-provision` / `--appex-provision`（`build_unified_app.sh` 传给签名脚本并嵌入）。注意：Apple Development 或其他非 Developer ID 身份会被预检直接拒绝（exit 3），不会进入签名阶段。

### macOS App Group 与 core token 路径

- 签名流程把 app group `<TEAM_ID>.com.reedrodliu.anyshare.native-macos` 同时写入 appex（File Provider 扩展实际使用的 `NSExtensionFileProviderDocumentGroup`）与 app（`AnyShareAppGroupIdentifier`）；core 只带 `application-groups` entitlement，保留 hardened runtime。
- macOS 运行期解析顺序（见 `core/src/daemon.rs::resolve_token_path`）：`ANYSHARE_CORE_TOKEN_FILE` 覆盖 → `ANYSHARE_CORE_DATA_DIR` 覆盖下的 `core-token` → GUI 可执行文件相邻 bundle 的 `AnyShareAppGroupIdentifier`（或同 bundle 内 appex 的 `NSExtensionFileProviderDocumentGroup`）声明的合法 app group → `~/Library/Group Containers/<group>/core-token` → 数据目录 `~/.anyshare-bidir-sync/core-token`。
- 不再扫描 `~/Library/Group Containers/*` 猜 team 前缀，也不迁移旧位置 token；未签名组装（没有 `AnyShareAppGroupIdentifier`）会按设计回退到数据目录。`core-port` 仍位于数据目录，不在 app group 容器。
- Swift File Provider 核心（`NativeCoreClient.swift`）使用同一套 bundle group id 解析；仅在 bundle 声明合法 group 时优先 `containerURL(forSecurityApplicationGroupIdentifier:)`（无 container 时回退拼接 `~/Library/Group Containers/<group>`），否则回退数据目录，环境变量覆盖保持最高优先级。

### SMAppService core 自启动

helper 在 app 内：

```bash
/Applications/ReedAnyshare.app/Contents/MacOS/anyshare-login-item status
/Applications/ReedAnyshare.app/Contents/MacOS/anyshare-login-item register
/Applications/ReedAnyshare.app/Contents/MacOS/anyshare-login-item open-settings
/Applications/ReedAnyshare.app/Contents/MacOS/anyshare-login-item unregister
```

`register` 调用 `SMAppService.agent(plistName: "com.reedrodliu.anyshare.core.plist").register()`；状态可能为 `requires_approval`，需用户在 系统设置 → 通用 → 登录项与扩展 中批准。plist 的 `ProgramArguments` 指向构建时 `--install-path`（默认 `/Applications/ReedAnyshare.app`），因此自启动要求安装到 `/Applications`。

### Tauri 更新器密钥与 feed

生成生产 minisign 密钥对（`npx tauri signer generate`；私钥写 `.secrets/` 且绝不提交）：

```bash
mkdir -p .secrets
npx --prefix gui tauri signer generate -w .secrets/anyshare-updater-prod.key
# 输出 public key 写入 gui/src-tauri/tauri.conf.json -> plugins.updater.pubkey
# 替换 gui/src-tauri/tauri.conf.json -> plugins.updater.endpoints 为真实 feed URL
```

Tauri `bundle.createUpdaterArtifacts` 在 `tauri.conf.json` 中固定为 `false`。统一 app 的更新包必须在组装（以及签名/公证/staple）**之后**由 `create_updater_archive.sh` 生成：它只把最终的 `ReedAnyshare.app/` 作为唯一顶层目录打包（避免 AppleDouble `._` 文件，Tauri updater 解包时会剥离顶层目录），校验其中包含 `anyshare-core`、appex 与 LaunchAgent plist，然后调用 `npx --no-install tauri signer sign --app-version <version> <archive>` 生成 `.sig`。

构建带签名更新产物（私钥可用 `TAURI_SIGNING_PRIVATE_KEY_PATH` 指向文件，或用 `TAURI_SIGNING_PRIVATE_KEY` 传内联内容；后者避免出现在命令行，推荐前者）：

```bash
export TAURI_SIGNING_PRIVATE_KEY_PATH="$PWD/.secrets/anyshare-updater-prod.key"
export TAURI_SIGNING_PRIVATE_KEY_PASSWORD="..."   # 若密钥有密码（可选）
packaging/rust/macos/build_unified_app.sh --arch arm64 --sign-identity ... --team-id ...
# 产出 packaging/rust/build/macos/updater/ReedAnyshare-0.1.0-arm64.app.tar.gz (+ .sig)
```

未签名本地验证同样可在设置 `TAURI_SIGNING_PRIVATE_KEY_PATH=$PWD/.secrets/anyshare-updater-dev.key` 后实跑，产出 `updater/ReedAnyshare-0.1.0-arm64.app.tar.gz` 与 `.sig`。x86_64 产物文件名为 `ReedAnyshare-<version>-x86_64.app.tar.gz`（需在 x86_64 主机/交叉构建中生成），压缩包内部顶层目录仍为 `ReedAnyshare.app/`。

生成 `latest.json`（两个平台目标必填；URL 必须 HTTPS；`--pub-date` 显式传入保证可复现；参数格式为 `TARGET=PATH_OR_SIG_PATH`；`--signature` 省略时默认取 `<artifact>.sig`）：

```bash
python3 packaging/rust/updater/make_latest_json.py \
  --version 0.1.0 \
  --notes "ReedAnyshare 0.1.0" \
  --pub-date "2026-12-26T00:00:00Z" \
  --base-url "https://downloads.example.com/anyshare/stable" \
  --artifact "darwin-aarch64=packaging/rust/build/macos/updater/ReedAnyshare-0.1.0-arm64.app.tar.gz" \
  --signature "darwin-aarch64=packaging/rust/build/macos/updater/ReedAnyshare-0.1.0-arm64.app.tar.gz.sig" \
  --artifact "darwin-x86_64=packaging/rust/build/macos/updater/ReedAnyshare-0.1.0-x86_64.app.tar.gz" \
  --signature "darwin-x86_64=packaging/rust/build/macos/updater/ReedAnyshare-0.1.0-x86_64.app.tar.gz.sig" \
  --output packaging/rust/build/macos/updater/latest.json
```

将 `latest.json` 与签名 `.app.tar.gz` 上传到同一静态 HTTPS base URL 下（URL 取 `--base-url` + 归档文件名）。**密钥轮换**：新版本携带新 `pubkey` 发布并切换 feed 为新私钥签名；旧客户端只能验证旧公钥，需过渡版本保留兼容或提示手动升级。泄露即撤销 feed 并轮换。

## Windows 命令（仅 Windows 主机）

前置：Visual Studio（Desktop development with C++）、CMake/Ninja（VS 自带即可）、Windows SDK（MakeAppx/SignTool）、Rust/cargo、Node/npm、Python 3.9+；在普通 PowerShell 中运行（provider 构建脚本自行引导 VS 开发环境）。GUI 更新检查走 `.appinstaller`，不依赖 Tauri updater 私钥。

```powershell
# 准备证书（PFX）或把证书装入 CurrentUser\My 并取 SHA-1 thumbprint
# 例：
pwsh packaging\rust\windows\build_msix.ps1 `
  -Arch x64 `
  -Publisher "CN=ReedRod Lau" `
  -PublisherDisplayName "ReedRod Lau" `
  -FeedBaseUrl "https://downloads.example.com/anyshare/windows/stable" `
  -CertificatePath "C:\secure\anyshare-code-signing.pfx" `
  -CertificatePassword $env:ANYSHARE_CERT_PASSWORD

# 未签名 staging（验证 stage/构建流程；MSIX 不可在常规主机安装）：
pwsh packaging\rust\windows\build_msix.ps1 -Arch x64 -SkipSign -SkipAppInstaller

# 仅重打包已构建产物：
pwsh packaging\rust\windows\build_msix.ps1 -Arch x64 -SkipBuild -CertificateThumbprint <40-hex> `
  -FeedBaseUrl "https://downloads.example.com/anyshare/windows/stable"
```

脚本行为：`verify_versions.py --root <repo>` → `cargo build --release -p anyshare-core` → `gui/` 内 `npm ci` + `npx tauri build --no-bundle --config <关闭 createUpdaterArtifacts>` → `windows\AnyShareNativeWindows\scripts\build.ps1 -BuildDirectory <out>\provider-build`（MSVC/CMake/Ninja，输出 `AnyShareNativeWindows.exe`）→ 定位 `target\release\ReedAnyshare.exe` 或 `anyshare-gui.exe` 并 stage 为 `ReedAnyshare.exe`、core 为 `anyshare-core.exe`、provider、`Assets\*.png`、展开后的 `AppxManifest.xml` → MakeAppx `/d stage /p ReedAnyshare-<ver>-<arch>.msix /o` → SignTool `/fd SHA256` 签名（PFX 路径或 thumbprint；时间戳 `-TimestampUrl`，可置空离线）→ SignTool `verify /pa /v` → 渲染 `ReedAnyshare.appinstaller`（要求 `-FeedBaseUrl` 为 HTTPS；`-SkipAppInstaller` 跳过）→ 写 `.sha256`。`-SkipSign` 时必须同时显式接受未签名告警；生成 `.appinstaller` 需要 `-FeedBaseUrl`。使用 `-CertificatePath`/`-CertificatePassword` 时，脚本日志中 SignTool 的 `/p <password>` 会脱敏为 `/p <redacted>`；生产发布推荐用 `-CertificateThumbprint`（配合本机证书存储）以避免 PFX 密码出现在进程命令行或日志。

发布时把 `ReedAnyshare.appinstaller` 与 `ReedAnyshare-<ver>-<arch>.msix` 上传到 `-FeedBaseUrl` 同一路径下；App Installer 按 `OnLaunch HoursBetweenUpdateChecks="0"` + `AutomaticBackgroundTask` 自动检查同名 `.appinstaller` 并更新。

## HITL 验收清单（必须由持证/持主机的人执行并记录证据）

### macOS

1. **签名/公证**：钥匙串安装 Developer ID Application 证书与私钥，准备 app/appex provisioning profiles；设置 `APPLE_ID`/`APPLE_TEAM_ID`/`APPLE_APP_PASSWORD` 或 `xcrun notarytool store-credentials`；运行带 `--sign-identity/--team-id` 的 `build_unified_app.sh`；记录 `notarytool` 两份 `status=Accepted`、`stapler validate` app/DMG、`spctl --assess` 输出、`codesign --display --verbose=4` 中 `runtime` 标志与 entitlements（app group `<TEAM_ID>.com.reedrodliu.anyshare.native-macos`、appex `com.apple.application-identifier`/`app-sandbox`）。
2. **DMG 安装**：在干净的 macOS 13+（最好另测 14/15）机器挂载 DMG，拖入 `/Applications`，首次启动通过 Gatekeeper（无“未验证开发者”阻断），确认菜单栏/主窗口显示版本 `0.1.0`。
3. **File Provider appex**：`pluginkit -m -A -D -i com.reedrodliu.anyshare.native-macos.fileprovider` 列出扩展；在系统设置 → 登录项与扩展（或 Finder 位置）启用/挂载 File Provider 域并确认已签名扩展可工作（功能语义见 S4/S5 验证文档）。
4. **SMAppService 自启动**：`anyshare-login-item register` → `status` 为 `enabled` 或 `requires_approval`（批准后 enabled）；退出 GUI 与 core（`POST /shutdown` 或退出登录），重启/重新登录后 `launchctl print gui/$(id -u)/com.reedrodliu.anyshare.core` 存在且 `curl --fail http://127.0.0.1:18743/health` 健康；再启动 GUI 应直接连接既有 core（不出现重复 core 进程或端口冲突）；`unregister` 后重启不再自启。
5. **Tauri 更新**：用生产密钥签名 `.app.tar.gz` 并生成 `latest.json` 上传 HTTPS feed；安装旧版本（如 0.0.9）→ 概览/设置点击“检查更新”显示可用新版本 → 安装：观察 GUI 调用 `/shutdown`、core 进程退出/端口文件删除 → 更新安装 → app 重启显示新版本 → 新 core 自动拉起/重连、状态恢复；再验证每日自动检查（修改 `localStorage.anyshare.update.lastCheckAt` 为 >24h 前，点击/等待触发）、离线或端点不可达时显示错误但不崩溃、签名不匹配时拒绝安装。
6. **卸载**：退出 app、`anyshare-login-item unregister`、删除 `/Applications/ReedAnyshare.app`，确认 LaunchAgent 不再加载、登录项移除；按产品决策处理 `~/.anyshare-bidir-sync` 用户数据。

### Windows

1. **MSIX 构建/签名**：在 Windows 10 2004+ (19041+) / Windows 11 x64 主机按上文运行 `build_msix.ps1`（真实代码签名证书；`-Publisher` 与证书 Subject 完全一致）；检查 MakeAppx 成功、SignTool verify 成功、`.sha256` 与 `.appinstaller` 内容版本/URL/Publisher 正确。
2. **安装**：将证书链安装到“受信任的根/受信任人”或使用受信商业证书；双击 `.appinstaller` 或 `.msix` 安装（或 `Add-AppxPackage -Path ...`）；`Get-AppxPackage ReedRodLiu.ReedAnyshare` 显示版本 `0.1.0.0`、Publisher；开始菜单显示 ReedAnyshare、无独立 provider 入口。
3. **组件与 StartupTask**：确认安装目录含 `ReedAnyshare.exe`、`anyshare-core.exe`、`AnyShareNativeWindows.exe`、`Assets`；启动 GUI 后 core 与之通信；`Get-StartApps`/任务管理器启动页显示并在登录后通过 StartupTask 启动 `ReedAnyshareCore`（`anyshare-core.exe`），重启登录后 core 自动运行、GUI 幂等重连不重复拉起。
4. **CfAPI provider**：确认包身份下 `AnyShareNativeWindows.exe` 通过 `desktop3:windows.cloudFiles` 注册（`windows.cloudFiles` 扩展可见）并可执行 provider 注册/挂载流程（功能验收见 S5 Windows 文档）。
5. **自动更新**：发布一个更高版本（同时提升共享版本、manifest/appinstaller 版本）到同一 HTTPS feed；安装旧版后启动/后台等待 App Installer 更新，确认版本升级且旧进程替换、数据保留、重启后正常；离线不崩溃。
6. **卸载**：`Get-AppxPackage ReedRodLiu.ReedAnyshare | Remove-AppxPackage`（或设置卸载），确认 StartupTask/包文件/COM/CfAPI 注册清理（provider 卸载脚本语义），用户数据按产品决策保留/清理。

## 明确未验证（当前仓库状态）

- 所有需要 Apple Developer ID 证书、公证账号、provisioning profiles 的 macOS 签名/公证/stapling/Gatekeeper 首启流程：**未在本机执行**（`sign_notarize_dmg.sh` 在缺少证书/凭据时会拒绝运行）。
- `SMAppService` 注册/批准/重启自启的真实系统行为：**未在本机执行**（helper 已编译并通过 `--help`/`status`-less 检查或编译校验，见 S7 验证文档；需安装到 `/Applications` 且签名）。
- 真实 Tauri 更新（签名 feed、旧版→新版安装、重启重连、每日自动检查的真实计时）：**未在本机执行**（单测已覆盖状态机/失败恢复与等待 core 退出逻辑）。
- 所有 Windows 构建/MakeAppx/SignTool/MSIX 安装/StartupTask/`.appinstaller` 更新/卸载：**未在 Windows 主机执行**（本机无 Windows 工具链；PowerShell 脚本按静态审查 + 模板渲染测试覆盖）。
- 生产 minisign 密钥对与真实 feed URL 未配置：仓库内是开发公钥与 `.invalid` 占位 endpoint，发布前必须替换。
