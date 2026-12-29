# 核心对外契约 v1（core-contract-v1）

状态：已批准（2026-12-25）。本文件是核心对外契约的**语义与目录**单一叙述源；**字段级类型以 `core/` 内 serde 定义及 `anyshare-core contract export` 导出的 JSON Schema 为准**。

## 0. 角色与范围

- **核心（Sync Core）**：`anyshare-core daemon` 启动的单一常驻 headless 进程，实现全部领域逻辑（传输/认证/状态/版本引擎）。
- **客户端**（四邻，皆 IPC 客户端，见 ADR-0010）：GUI（Tauri）、macOS File Provider 扩展与宿主 app、Windows C++ provider、CLI 面（同一二进制的子命令）。

## 1. 通道与安全

- 通道：`http://127.0.0.1:18743`（默认端口，保留既有卸载预检兼容；可配置）。仅监听 loopback。
- 鉴权：每安装随机 bearer token，`Authorization: Bearer <token>`。
  - macOS：app group 容器内 `core-token`（0600，app-group ACL）。
  - Windows：`%LOCALAPPDATA%\<PackageFamilyName>\LocalState\core-token`（包 SID ACL）。
  - token 文件丢失/损坏 → daemon 重新生成；客户端每次连接前重读文件；token 失效的客户端按「核心缺席」降级。
  - token 值永不写日志；`doctor` 只打印路径不打印值。
- 例外：`GET /health` 免 token（无敏感信息，供安装/卸载预检与降级探测）。

## 2. 版本协商与兼容规则

- 请求头 `X-Contract-Version: 1`（缺省视为 1）；响应头 `X-Contract-Version: 1.x`。
- 请求主版本不受支持 → `406`，body 列出支持的主版本。
- **1.x 内只做增量**：新增可选字段、新增事件类型、新增端点。客户端**必须**忽略未知字段与未知事件类型。
- 破坏性变更（删字段、改语义、改类型）→ 主版本 bump，新文档 `core-contract-v2.md`，旧版按需保留一个过渡版本。

## 3. 命令面端点目录

| 端点 | 语义 | 主要错误 |
|---|---|---|
| `GET /health` | `{status: starting\|ok\|degraded, core_version, contract_version}`；免 token | — |
| `GET /account` | 登录态 + 账户信息（未登录显式返回） | 401 |
| `POST /login` | `{username, password}`；服务端执行 EAC 登录流并持久化会话 | 401 凭证错；502 endpoint_unreachable |
| `POST /logout` | 结束会话 | 401 |
| `GET /catalog` | `{entries[], conflicts[]}`；对等 Python `build_version_catalog` 与既有桥；entries 含六态、大小、record_id、pin 状态、mtime | 401；503 daemon_starting |
| `GET /blob/{record_id}` | 字节流；**服务端先做 SHA-256 校验再返回** | 404；500 blob_hash_mismatch |
| `POST /publish` | `{path, blob}`；同父非快进冲突 → **409 fail-closed**（对齐既有高层语义；双头只在冲突处置流产生） | 409 conflict_same_parent；4xx 校验错 |
| `POST /conflicts/{path}/resolve` | `{choice: keep_local\|keep_remote\|keep_both}`；keep_both 产生改名双副本（语义对齐 Python） | 404；409 |
| `GET /diagnostics` | TLS pin 状态、端点连通、桥对等检查项——`doctor` 的机器可读版 | 401 |
| `GET /settings` / `PUT /settings` | `{sync_root, autostart, catalog_refresh_secs(默认30)}` | 401；4xx |
| `POST /sync/pause` / `POST /sync/resume` | 全局暂停/恢复（托盘与总览共用） | 401 |
| `POST /transfers/{id}/cancel` | 取消进行中的上传/下载（pause/resume 为 1.x 候选，不进 v1） | 404 |
| `POST /shutdown`（1.x 增量） | 协作式优雅停机：返回 `202` + `{shutting_down: true, contract_version}`；停止接受新请求、唤醒/等待在途同步周期完成（已落盘的 intents 不丢）、关闭 SSE 流、移除端口文件后以 0 退出。用于安装/更新前由 GUI 停止核心；版本号不参与安装判定。`SIGTERM`/`SIGINT`（Windows `Ctrl-C`）触发同一停机路径 | 401 |

### `/shutdown` 语义（1.x 增量）

- 鉴权：普通受保护端点，需 `Authorization: Bearer <token>`；未鉴权 `401 unauthorized`，核心继续运行。
- 响应：`202 Accepted`，`Content-Type: application/json`，body 为 `ShutdownResponse`（`{"shutting_down": true, "contract_version": "1.0"}`）；字段级定义见 `core/src/contract.rs` 与 `contract export` 的 `ShutdownResponse`。
- 语义：请求被接受后**不再开始新的同步周期**；正在执行的同步周期持有版本锁，核心等待其完整结束（在途周期内产生的 publish intents 已持久化），同时让活跃 HTTP 连接（含 202 响应自身与 SSE 流）冲刷/关闭，随后移除 `core-port` 文件并以退出码 `0` 退出。重复调用幂等；核心停机后客户端按「核心缺席」降级，GUI 在更新完成后重新拉起核心并按 snapshot-first 幂等重连。
- 兼容性：纯增量端点（1.x 规则允许），不改变既有端点或错误码；旧核心无此端点时客户端收到 `404`，仍可回退到进程信号/重启路径。

## 4. 状态面

### 快照

`GET /state/snapshot` → 单次全量状态：

```
{ last_event_id, connection: online|offline|degraded, account, sync_root, paused,
  entries: [{path, state(六态,见 spec.md), size, record_id, pinned, mtime}],
  conflicts: [...], transfers: [{id, path, direction: upload|download, bytes_done, bytes_total, state}],
  recent_errors[] }
```

### 事件流

`GET /state/events`（`text/event-stream`）：

- 帧格式：`id: <u64>` / `event: <type>` / `data: <json>`。
- **事件 id 单调递增、持久化于状态库**（重启不归零）；`?since=<id>` 从持久环缓冲重放。
- 订阅协议（snapshot-first）：先取快照（得 `last_event_id`）→ 开 `?since=last_event_id` 的事件流 → 不重不漏。
- `?scope=`：`gui`（全量）| `catalog`（catalog.updated、entry.state_changed、conflict.* —— 壳用）。
- 兼容读兜底：30 秒轮询快照语义等价，供 SSE 不可用/断连场景。

**事件目录（14 类）**：`connection.changed`、`account.changed`、`catalog.updated`、`entry.state_changed`、`conflict.detected`、`conflict.resolved`、`transfer.started`、`transfer.progress`、`transfer.completed`、`transfer.failed`、`sync.paused`、`sync.resumed`、`settings.changed`、`error.raised`。

## 5. CLI 面

同一二进制 `anyshare-core` 的子命令：`daemon` / `doctor` / `login` / `login-test` / `version-list` / `version-fetch` / `version-publish` / `contract export`。CLI 子命令**直连 daemon**（读同一 token 文件）；daemon 缺席时自动拉起并等待 `/health`（超时 30s 报错）——不再每次调用新起进程。

子命令 ↔ 端点映射：`doctor`→`/diagnostics`；`login`/`login-test`→`/login`+`/account`；`version-list`→`/catalog`；`version-fetch`→`/blob/{record_id}`；`version-publish`→`/publish`。

## 6. 错误模型

```
{"error": {"code": "<machine-readable>", "message": "<human>", "retryable": true|false}}
```

错误码目录（初始集）：`unauthorized`、`endpoint_unreachable`、`tls_pin_failed`、`conflict_same_parent`、`blob_hash_mismatch`、`daemon_starting`、`not_found`、`validation_failed`、`paused`。新增错误码属于 1.x 增量。

## 7. 壳降级（缓存契约）

核心缺席 / token 失效 / 长期断连：壳呈现**缓存 catalog**（壳侧持久化的最后已知目录）并以「上次同步时间」水印标注，永不因缺席中止或自删同步根。CFAPI 占位读失败 fail-closed（返回 IO 错误，不回退旧内容）。恢复 = 核心进程回归 + 壳幂等重连（重读 token、重走 snapshot-first）。

## 8. 差分验收的契约地位

对照期内，Python 参照实现的 CLI 输出与 Rust 核心 CLI 输出在同一命令、同一环境下的规范化 JSON 必须零差异（差分 harness 见 #52）。契约即冻结基线：任何语义漂移按缺陷处理，不按「改进」处理。

### Onboarding / TLS / sync root lifecycle（ADR-0012 T4）

- `GET /onboarding/state`：聚合 onboarding 状态（notice、server、TLS pin、auth、remote root、pin_changed_error）。
- `POST /onboarding/notice/ack`：`{version}` 记录用户已接受的 onboarding notice 版本。
- `POST /server/probe`：`{server_url}` → TLS 探测，区分 `trusted_by_system` / `tofu_required`。
- `POST /server/trust`：`{server_url, expected_sha256, update_existing?}` → TOFU pin 落盘，更新配置。
- `GET /server/certificate`：返回当前 pinned 证书摘要（或 `pinned:false`）。
- `GET /onboarding/libraries`（alias `/libraries`）：列出远端库。
- `GET /onboarding/children?docid=...`（alias `/folders?parent_docid=...`）：列出子文件夹。
- `POST /onboarding/root/probe` / `bind-by-docid` / `create`（aliases `/sync-root/*`）：dedicated sync root 生命周期。
