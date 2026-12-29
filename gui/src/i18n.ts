// Localization for the ReedAnyshare GUI shell. English source strings are the
// canonical message keys so the fallback is always the original copy; zh-CN
// translations live in one table below.

export type LanguageChoice = 'auto' | 'en' | 'zh-CN';
export type Language = 'en' | 'zh-CN';

export const LANGUAGE_PREFERENCE_KEY = 'reedanyshare.language';
/** Default to Simplified Chinese for a fresh install. */
export const DEFAULT_LANGUAGE_CHOICE: LanguageChoice = 'zh-CN';

export interface LanguageOption {
  value: LanguageChoice;
  label: string;
}

let active: Language = 'en';

function safeLocalStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function readLanguageChoice(): LanguageChoice {
  const raw = safeLocalStorage()?.getItem(LANGUAGE_PREFERENCE_KEY);
  if (raw === 'auto' || raw === 'en' || raw === 'zh-CN') return raw;
  return DEFAULT_LANGUAGE_CHOICE;
}

export function saveLanguageChoice(choice: LanguageChoice): void {
  try {
    safeLocalStorage()?.setItem(LANGUAGE_PREFERENCE_KEY, choice);
  } catch {
    // Storage may be unavailable; the in-memory selection still applies.
  }
}

function systemLanguages(): string[] {
  try {
    const nav = typeof navigator !== 'undefined' ? navigator : undefined;
    const list = nav?.languages && nav.languages.length > 0 ? [...nav.languages] : [];
    if (nav?.language) list.push(nav.language);
    return list;
  } catch {
    return [];
  }
}

export function resolveLanguage(
  choice: LanguageChoice = readLanguageChoice(),
  languages: readonly string[] = systemLanguages(),
): Language {
  if (choice === 'en' || choice === 'zh-CN') return choice;
  const first = languages.find((tag) => typeof tag === 'string' && tag.trim() !== '');
  return first && /^zh([-_]|$)/i.test(first) ? 'zh-CN' : 'en';
}

export function setActiveLanguage(language: Language): void {
  active = language;
  if (typeof document !== 'undefined') {
    document.documentElement.lang = language === 'zh-CN' ? 'zh-CN' : 'en';
  }
}

export function activeLanguage(): Language {
  return active;
}

export function languageOptions(): readonly LanguageOption[] {
  return [
    { value: 'auto', label: t('Auto') },
    { value: 'en', label: 'English' },
    { value: 'zh-CN', label: '简体中文' },
  ];
}

export type TranslateVars = Record<string, string | number>;

function interpolate(template: string, vars?: TranslateVars): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(vars, key) ? String(vars[key]) : match,
  );
}

/** Translate a canonical English message key into the active UI language. */
export function t(key: string, vars?: TranslateVars): string {
  const translated = active === 'zh-CN' ? ZH_CN[key] : undefined;
  return interpolate(translated ?? key, vars);
}

const ZH_CN: Record<string, string> = {
  // Navigation & shell
  Files: '文件',
  Activity: '动态',
  Conflicts: '冲突',
  Settings: '设置',
  Sections: '导航分区',
  Reconnect: '重新连接',
  Refresh: '刷新',
  'Pause sync': '暂停同步',
  'Resume sync': '恢复同步',
  'Dismiss error': '关闭错误提示',
  'Account & settings': '账号与设置',
  Auto: '自动',
  Language: '语言',
  Connected: '已连接',
  Degraded: '已断开',
  Connecting: '连接中',
  'Snapshot polling': '周期刷新',

  // Status dock
  'Connecting…': '正在连接…',
  'Waiting for sync service': '等待同步服务就绪',
  'Offline · Cached': '离线 · 已缓存',
  Offline: '离线',
  'Synced {time}': '同步于 {time}',
  'Read-only': '只读浏览',
  'Reconnecting…': '正在重连…',
  'Sync paused': '同步已暂停',
  'Resume to continue syncing': '恢复后继续同步',
  'Syncing 1 item…': '正在同步 1 项…',
  'Syncing {count} items…': '正在同步 {count} 项…',
  '{percent}% complete': '已完成 {percent}%',
  '1 conflict': '1 个冲突',
  '{count} conflicts': '{count} 个冲突',
  'Needs your decision': '需要你选择保留版本',
  '1 sync issue': '1 项同步异常',
  '{count} sync issues': '{count} 项同步异常',
  'Check Activity for details': '前往「动态」查看详情',
  'Periodic refresh': '周期刷新中',
  'Up to date': '已是最新',
  Ready: '就绪',
  'Catalog synced': '目录已同步',
  '1 file up to date': '共 1 个文件已同步',
  '{count} files up to date': '共 {count} 个文件已同步',
  '共 {count} 个文件已同步': '共 {count} 个文件已同步',

  // Auth / Login
  'Sign in to ReedAnyshare': '登录 ReedAnyshare',
  'Switch ReedAnyshare account': '切换 ReedAnyshare 账号',
  'Sign in with your ReedAnyshare account to sync files on this device.':
    '使用你的 ReedAnyshare 账号登录，以在此设备上同步文件。',
  Username: '用户名',
  Password: '密码',
  'Verify the sync root after signing in': '登录后校验本地同步文件夹',
  'Signing in…': '登录中…',
  'Sign in': '登录',
  Cancel: '取消',
  'Signed in as {username}.{probe}': '已登录为 {username}。{probe}',
  ' Sync root verified: {folders} folders, {files} files.':
    ' 已校验同步目录：{folders} 个文件夹，{files} 个文件。',
  'Sign-in failed: {message}': '登录失败：{message}',
  Close: '关闭',
  'Waiting for sync service to connect…': '正在等待同步核心连接…',
  'Web OAuth': '网页授权登录',
  'Account sign-in': '账号密码登录',
  'Local mode': '本地模式',

  // Actionable vs resolved errors & OS folder errors
  Authentication: '身份验证',
  Connection: '网络连接',
  Certificate: '证书安全',
  Integrity: '文件校验',
  'Service starting': '服务启动中',
  'Not found': '未找到',
  'Invalid request': '请求无效',
  Timeout: '请求超时',
  'Action needed': '需要处理',
  Dismiss: '忽略',
  'Dismiss all': '全部忽略',
  'Resolved history ({count})': '已恢复的历史记录（{count}）',
  'Cleared previous errors.': '已忽略当前异常提示。',
  'Sign-in credentials were rejected. Check your username and password.':
    '账号或密码被服务器拒绝，请核对后重试。',
  'Session expired. Please sign in again.': '登录状态已过期，请重新登录。',
  'Sync service configuration is not ready yet.': '同步服务配置尚未就绪。',
  'Remote sync folder is not configured yet.': '尚未配置远端同步目录。',
  'Could not reach the server. Check your network or VPN connection.':
    '无法连接到服务器，请检查网络或 VPN 连接。',
  'The server took too long to respond. Sync will retry automatically.':
    '服务器响应超时，同步将自动重试。',
  'Server TLS certificate verification failed. Check your connection security.':
    '服务器 TLS 证书校验未通过，请检查网络连接安全性。',
  'File integrity check failed while downloading. Try refreshing.':
    '下载文件完整性校验失败，请尝试刷新重试。',
  'A file version conflict occurred. Open Conflicts to choose which version to keep.':
    '发生文件版本冲突，请前往「冲突」页面选择要保留的版本。',
  'Sync root is not configured yet.': '尚未配置本地同步文件夹。',
  'Sync folder could not be found on this device.': '本机上找不到配置的同步文件夹。',
  'Configured sync root path is not a directory.': '配置的同步路径不是有效的文件夹。',
  'File path cannot be empty.': '文件路径不能为空。',
  'File path must be relative to the sync folder.': '文件路径必须位于同步文件夹内。',
  'File path cannot traverse outside the sync folder.': '文件路径不能越出同步文件夹。',
  'File path cannot leave the sync folder.': '文件路径不能离开同步文件夹。',
  'Refusing to open a path outside the sync folder.': '已拒绝打开同步文件夹以外的路径。',
  'Refusing to open a folder outside the sync folder.': '已拒绝打开同步文件夹以外的目录。',

  // Files & Inspector
  'Search files': '搜索文件',
  'Search files…': '搜索文件…',
  'Clear search': '清除搜索',
  'Open local sync folder': '打开本地同步文件夹',
  'Open folder': '打开文件夹',
  'Filter by sync state': '按同步状态筛选',
  Sort: '排序',
  'Name A–Z': '名称 A–Z',
  'Size (largest first)': '大小（从大到小）',
  'Sync state': '同步状态',
  Name: '名称',
  Status: '状态',
  Modified: '修改时间',
  Size: '大小',
  'File details': '文件详情',
  'Sync is paused. Local changes will wait until you resume.':
    '同步已暂停，本地变更将在恢复后继续上传。',
  'Live updates are temporarily unavailable; refreshing periodically.':
    '实时通知暂不可用，正在按周期刷新目录。',
  '1 file has a sync conflict and needs a decision.':
    '有 1 个文件存在同步冲突，需要你决定保留方式。',
  '{count} files have sync conflicts and need a decision.':
    '有 {count} 个文件存在同步冲突，需要你决定保留方式。',
  'Review conflicts': '处理冲突',
  '1 transfer in progress.': '正在传输 1 个文件。',
  '{count} transfers in progress.': '正在传输 {count} 个文件。',
  'View activity': '查看动态',
  'Filtered by: {state}': '已按状态筛选：{state}',
  'Search results for “{query}”': '“{query}” 的搜索结果',
  Reset: '重置',
  'Go up (Backspace)': '返回上级 (Backspace)',
  'Go up': '返回上级',
  'Folder path': '文件夹路径',
  All: '全部',
  'Root folder': '同步根目录',
  'Close details': '关闭详情',
  'Close (Esc)': '关闭 (Esc)',
  'Reveal in folder': '在文件夹中显示',
  'Reveal {name} in folder': '在文件夹中显示 {name}',
  'Copy path': '复制路径',
  Path: '路径',
  'Offline pin': '离线策略',
  'Pinned on this device': '已固定在本机离线可用',
  'Managed automatically': '按需自动管理',
  'Technical details': '技术详情',
  'Record ID': '记录 ID',
  'Record name': '记录名称',
  'Content name': '内容名称',
  'Local path': '本地路径',
  'Loading your files…': '正在加载文件…',
  'Waiting for the sync service to finish loading your catalog.':
    '正在等待同步服务加载文件目录。',
  'No files in the last synced catalog': '上次同步的目录中没有文件',
  'Reconnect to refresh your file list. Your local folder is never modified while offline.':
    '重新连接以刷新文件列表；离线期间绝不会修改本地文件夹。',
  'No files synced yet': '暂无同步文件',
  'Files added to your ReedAnyshare folder will appear here automatically.':
    '放入 ReedAnyshare 同步文件夹的文件会自动显示在这里。',
  'No matching files': '没有匹配的文件',
  'Try another search term or clear the active filter.': '请尝试其他关键词或清除筛选条件。',
  'Clear filters': '清除筛选',
  'This folder is empty': '此文件夹为空',
  'There are no files directly in this folder.': '此文件夹内暂无直接文件。',
  'Pinned offline': '已固定离线可用',
  'State: {label}': '状态：{label}',
  '0 files': '0 个文件',
  '1 file': '1 个文件',
  '{count} files': '{count} 个文件',
  '共匹配 {shown} / {total} 个文件': '共匹配 {shown} / {total} 个文件',
  '{folders} 个文件夹 · {files} 个文件': '{folders} 个文件夹 · {files} 个文件',
  '1 subfolder': '1 个子文件夹',
  '{count} subfolders': '{count} 个子文件夹',
  '{count} files beneath this folder': '此文件夹下共有 {count} 个文件',
  'File is online only — opened its local folder.':
    '该文件仅存于云端，已为你打开其所在的本地文件夹。',
  'Files and status refreshed.': '文件列表与同步状态已刷新。',
  'Copied to clipboard.': '已复制到剪贴板。',
  'Could not copy to clipboard.': '无法写入剪贴板。',

  // Activity
  '1 active': '1 项进行中',
  '{count} active': '{count} 项进行中',
  'All caught up — no active transfers.': '已全部同步完成，当前没有进行中的传输。',
  'Cancel transfer for {path}': '取消 {path} 的传输',
  'Transfer cancelled.': '已取消传输。',
  'Recent errors': '近期异常',
  'Run diagnostics': '运行诊断',
  'No recent activity yet': '暂无近期动态',
  'Sync activity will appear here as files change.': '当文件发生同步或状态变更时，动态会记录在这里。',
  Transfers: '正在传输',
  'Recent activity': '近期动态',
  'Catalog updated': '目录已更新',
  'File state changed': '文件状态变更',
  'Conflict detected': '发现同步冲突',
  'Conflict resolved': '冲突已解决',
  'Transfer started': '开始传输',
  'Transfer progressing': '传输进行中',
  'Transfer completed': '传输完成',
  'Transfer failed': '传输失败',
  'Sync resumed': '同步已恢复',
  'Connection updated': '连接状态变更',
  'Account updated': '账号状态变更',
  'Settings updated': '设置已更新',
  'Sync error': '同步异常',

  // Conflicts
  '1 open': '1 项待处理',
  '{count} open': '{count} 项待处理',
  'Reconnect before resolving conflicts. Decisions are not queued while offline.':
    '请先重新连接再处理冲突；离线期间不会排队保存操作。',
  'No conflicts': '没有冲突',
  'Every file has a single resolved version. New conflicts appear here automatically if two edits collide.':
    '所有文件版本均已一致。若发生多端编辑冲突，会第一时间出现在这里。',
  'Version identifiers ({count})': '冲突版本标识（{count}）',
  'Conflicting remote heads': '冲突的远端版本',
  'Version {index} · {id}': '版本 {index} · {id}',
  Conflict: '冲突',
  'Choose which version to keep for this file:': '请选择此文件要保留的版本：',
  'Resolving…': '处理中…',
  'Resolve conflict': '确认解决',
  'Resolved {path} — {choice}{copies}.': '已解决 {path} —— {choice}{copies}。',
  ' ({count} conflict copy saved)': '（已保留 {count} 份冲突副本）',
  ' ({count} conflict copies saved)': '（已保留 {count} 份冲突副本）',

  // Settings
  'Sync & Storage': '同步与存储',
  'Sync settings unavailable': '暂无法读取同步设置',
  'Waiting for the sync service…': '正在等待同步服务连接…',
  'Reconnect to the sync service to edit folder and refresh preferences.':
    '请先连接同步服务以修改文件夹路径与刷新频率。',
  'Sync folder': '本地同步文件夹',
  'Local folder kept in sync with ReedAnyshare. Changing this path updates the sync service configuration without deleting local files.':
    '与 ReedAnyshare 保持同步的本机目录路径。修改路径仅更新配置，不会删除已有本地文件。',
  'Catalog refresh interval (seconds)': '目录扫描间隔（秒）',
  'Background check frequency in whole seconds (1–86400).':
    '后台自动检查远端变更的频率（整数秒，1–86400）。',
  'Start ReedAnyshare automatically': '登录系统时自动启动 ReedAnyshare',
  'Launch background sync automatically when you sign in to this computer.':
    '开机登录后自动在后台保持文件同步。',
  'Saving…': '保存中…',
  'Save settings': '保存更改',
  'Settings saved.': '设置已保存。',
  'Account & Server': '账号与服务器',
  'Connected server': '已连接服务器',
  'Switch account': '切换账号',
  'Sign out': '退出登录',
  Preferences: '外观与语言',
  'Applies immediately to the interface and tray menu. Auto follows your system language.':
    '立即应用于当前界面与系统托盘菜单；自动模式跟随操作系统语言。',
  Updates: '软件更新',
  'Release status': '版本状态',
  'Latest version': '最新版本',
  'Checks once a day in the background and restarts ReedAnyshare after safely pausing sync.':
    '后台每天自动检查一次更新，安装前会安全等待当前同步周期结束再重启。',
  'Preparing update and safely pausing sync…': '正在安全暂停同步并准备安装更新…',
  'Diagnostics & Core': '诊断与核心状态',
  'Event #{id} · Retries: {retries}': '事件序号 #{id} · 重试次数：{retries}',
  'Running…': '诊断中…',
  OK: '通过',
  Fail: '异常',
  check: '检查项',

  // Updates & Diagnostics messages
  Idle: '空闲',
  'Checking…': '检查中…',
  'Update available': '有新版本可用',
  'Downloading…': '下载中…',
  Installing: '正在安装',
  'Restarting…': '正在重启…',
  'Managed by Windows': '由 Windows 管理',
  Unavailable: '暂不可用',
  Error: '检查失败',
  'Unsupported platform': '不支持的平台',
  'Desktop shell': '桌面客户端',
  'Update capability is not available from the connected shell.': '当前运行环境不支持应用内更新。',
  'No status yet.': '暂无更新状态。',
  update: '新版本',
  'Last checked {time}': '上次检查 {time}',
  'Not checked yet': '尚未检查',
  'Check for updates': '检查更新',
  'Check for a newer signed ReedAnyshare release.': '检查是否有新的 ReedAnyshare 签名版本。',
  'Installing update…': '正在安装更新…',
  'Install update & restart': '安装更新并重启',
  'Windows installs updates through the signed MSIX package and its .appinstaller feed.':
    'Windows 通过已签名的 MSIX 安装包及其 .appinstaller 源自动管理更新。',
  'Signed updates are not available for this build.': '当前构建未启用应用内签名更新。',
  'ReedAnyshare {version} is up to date.': 'ReedAnyshare {version} 已是最新版本。',
  'ReedAnyshare {version} is available.': 'ReedAnyshare {version} 可供安装。',
  'Update check unavailable.': '暂时无法检查更新。',
  'Update installed. ReedAnyshare is restarting…': '更新已安装，ReedAnyshare 正在重启…',

  // Presentation logic (state.ts)
  'Online only': '仅云端',
  'Always keep': '始终保留',
  Downloaded: '已同步',
  Downloading: '下载中',
  'Pending upload': '等待上传',
  'Unknown state': '未知状态',
  'State reported by the core is not recognized by this GUI build.':
    '当前界面版本暂不识别核心上报的此状态。',
  'Stored in ReedAnyshare only; downloads on access.': '仅保存在云端，访问时按需下载。',
  'Pinned on this device: kept available offline on demand.':
    '已固定在本机，离线时也可随时打开。',
  'Local copy is in sync with ReedAnyshare.': '本地文件已与云端保持一致。',
  'Download from ReedAnyshare in progress.': '正在从云端下载到本地。',
  'Local changes are queued to upload.': '本地修改已排队，准备上传到云端。',
  'Multiple versions need a decision.': '存在多个版本，需要决定如何保留。',
  Empty: '空文件夹',
  'Partially local': '部分在本地',
  Synced: '已同步',
  'unknown time': '未知时间',
  'just now': '刚刚',
  '{n}s ago': '{n} 秒前',
  '{n}m ago': '{n} 分钟前',
  '{n}h ago': '{n} 小时前',
  '{n}d ago': '{n} 天前',
  'Never synced': '尚未同步',
  'Last synced {relative} ({absolute})': '上次同步 {relative}（{absolute}）',
  'Last synced {relative} (cached catalog · {absolute})':
    '上次同步 {relative}（离线缓存 · {absolute}）',
  'Snapshot polling active — live event stream unavailable': '实时流暂不可用 —— 正在周期刷新',
  'Refreshing the catalog periodically. Live updates resume automatically.':
    '正在定期刷新文件目录，恢复后将自动切回实时同步通知。',
  'Connected to ReedAnyshare core': '已连接到同步核心服务',
  'Live sync updates are active.': '实时同步状态已开启。',
  'Core unavailable — showing last synced catalog': '同步服务暂不可用 —— 仅展示上次缓存目录',
  'Core unavailable — waiting to connect': '同步服务暂不可用 —— 正在等待连接',
  'The core daemon did not answer.': '本地同步核心服务未响应。',
  'Retrying in {seconds}s (attempt {attempt}).': '{seconds} 秒后重试（第 {attempt} 次）。',
  'Retrying automatically.': '正在自动重连。',
  ' Read-only until the core reconnects; the sync root is never modified.':
    ' 重连前保持只读，不会改动本地同步文件夹。',
  'Connecting to ReedAnyshare core…': '正在连接同步核心服务…',
  'Showing cached catalog while reconnecting.': '重连期间展示上次缓存目录。',
  'Showing last known catalog while reconnecting.': '重连期间展示上次已知目录。',
  'Waiting for the first state snapshot from the core daemon.': '正在等待同步核心返回初始状态。',
  'Not configured': '未配置',
  'Not signed in': '未登录',
  'Signed in': '已登录',
  Uploading: '上传中',
  '{direction} {done} of {total} ({percent}%)': '{direction} {done} / {total}（{percent}%）',
  '{direction} {done}': '{direction} {done}',
  'Keep local': '保留本地版本',
  'Keep this device’s version and replace the remote heads with it.':
    '使用本机当前文件覆盖云端冲突版本。',
  'Keep remote': '保留云端版本',
  'Take the ReedAnyshare version; the local conflicting edit is discarded.':
    '采用云端版本，放弃本机的冲突修改。',
  'Keep both': '两者都保留',
  'Adopt the ReedAnyshare version and save the local edit as a conflict copy.':
    '下载云端版本，同时把本机修改另存为带标记的冲突副本。',
  'Multiple versions reported': '检测到多个版本',
  '{count} remote head in conflict': '{count} 个远端版本存在冲突',
  '{count} remote heads in conflict': '{count} 个远端版本存在冲突',
  'Enter your ReedAnyshare username.': '请输入 ReedAnyshare 用户名。',
  'Enter your password.': '请输入登录密码。',
  'Sync root cannot be empty.': '同步文件夹路径不能为空。',
  'Sync root cannot contain NUL characters.': '路径中不能包含 NUL 字符。',
  'Enter a whole number of seconds between 1 and 86400.':
    '请输入 1 到 86400 之间的整数秒。',
  'core {version}': '核心 {version}',
  core: '核心',
  ' · contract {version}': ' · 协议 {version}',
  ' · no checks reported': ' · 未返回检查项',
  ' · {passed}/{total} checks passing': ' · {passed}/{total} 项通过',
  'ReedAnyshare credentials were rejected': 'ReedAnyshare 账号或密码有误',
  'AnyShare credentials were rejected': 'ReedAnyshare 账号或密码有误',

  // Onboarding / TOFU / Notice / Dedicated sync root wizard
  'Setup steps': '配置步骤',
  Notice: '使用说明',
  Server: '服务器',
  'Dedicated sync root': '专用同步目录',
  'Please review how data is stored and transferred before use': '使用前请了解数据存放与传输说明',
  'Read and understand the notice below before continuing.': '继续前请阅读并确认以下说明。',
  'Dedicated sync root isolated from the official AnyShare client.': '独立专用同步根目录，与官方 AnyShare 客户端隔离。',
  'HTTPS with TLS certificate fingerprint pinning (Pin).': 'HTTPS 与 TLS 证书指纹校验（Pin）。',
  'Passwords are encrypted with the server public key and never logged.': '登录密码经服务端公钥加密且不写入日志。',
  'Cloud file objects are stored in plaintext without application-layer end-to-end encryption.':
    '云端文件对象明文存储、不做应用层端到端加密。',
  'A local SQLite database records versions and operation intent.': '本机 SQLite 数据库记录版本与操作意图。',
  'No remote garbage collection in phase one (append-only).': '阶段一不做远端历史对象自动清理（仅追加）。',
  'I have read and understood the above notice': '我已阅读并了解上述说明',
  Continue: '继续',
  'Connect to your AnyShare server': '连接到 AnyShare 服务器',
  'Enter your server address with port. ReedAnyshare verifies and pins its TLS certificate fingerprint.':
    '请输入包含端口的服务器地址，ReedAnyshare 将校验并固定其 TLS 证书指纹。',
  'Server address (with port)': '服务器地址（含端口）',
  'Probe server': '探测服务器',
  'Change server': '更换服务器',
  'Back to sign in': '返回登录',
  'Trust this server certificate?': '是否信任此服务器证书？',
  'Verify the certificate fingerprint with your server administrator before trusting.':
    '信任前请与管理员或已知安全记录核对以下证书指纹。',
  'Connection address': '连接地址',
  'Certificate address (SAN)': '证书地址 (SAN)',
  'SHA-256 fingerprint': 'SHA-256 指纹',
  Validity: '有效期',
  'Copy fingerprint': '复制指纹',
  Copied: '已复制',
  'Trust and continue': '信任并继续',
  'Trusting…': '正在信任…',
  'Server certificate changed': '服务器证书已变更',
  'The pinned certificate no longer matches. Keep disconnected unless you have verified the new fingerprint.':
    '已固定的证书与当前服务器不匹配。除非已核对新指纹，否则请保持断开。',
  'Old fingerprint': '旧指纹',
  'New fingerprint': '新指纹',
  'Fetch current certificate fingerprint': '获取当前服务器证书指纹',
  'Keep disconnected (safe)': '保持断开（安全）',
  'Verified, update trust': '核对无误，更新信任',
  'Updating…': '正在更新…',
  'Server certificate fingerprint': '服务器证书指纹',
  'Compare this SHA-256 fingerprint character-by-character when setting up another device.':
    '在第二台设备上首次连接时，可打开此窗口逐字符核对 SHA-256 指纹。',
  'Inspect the pinned SHA-256 fingerprint and SAN entries used to verify this server.':
    '查看用于校验当前服务器的已固定 SHA-256 指纹与 SAN 域名/地址。',
  'View server certificate fingerprint': '查看服务器证书指纹',
  SAN: 'SAN',
  'No pinned server certificate is configured yet.': '尚未配置已固定的服务器证书。',
  'Data storage and transfer notice': '数据存放与传输说明',
  'Summary of how ReedAnyshare isolates and stores local and cloud sync data.':
    '说明 ReedAnyshare 如何隔离并存放本地与云端同步数据。',
  'Review how local metadata, TLS pinning, and remote sync folders are handled.':
    '查看本地元数据、TLS 证书固定及远端专用同步目录的说明。',
  'View data storage and transfer notice': '查看数据存放与传输说明',
  'Save password to system keychain / credential manager (keep syncing after restart)':
    '将密码保存到系统钥匙串 / 凭据管理器（重启后自动保持同步）',
  'Reuse the web login flow; the password is stored only in the OS credential store when checked.':
    '复用网页版登录流程；仅在勾选时将密码保存到操作系统凭据存储。',
  'Dedicated sync root setup': '专用同步根设置',
  'Choose where to create the dedicated sync root': '选择专用同步根的创建位置',
  'Select a parent location, enter a folder name, then probe the location to continue.':
    '选择父目录、输入文件夹名称并探测状态，确认后即可开始同步。',
  'Personal document libraries': '个人文档库',
  'No parent selected yet.': '尚未选择父位置。',
  'Current parent': '当前父位置',
  'Folder name': '文件夹名称',
  'Default name; you can change it.': '默认名称，可按需修改。',
  'Browse into': '进入',
  Selected: '已选中',
  'No folders found.': '此目录下暂无子文件夹。',
  'Loading…': '加载中…',
  'Probe this location': '探测此位置',
  'Advanced: paste an exact gns:// docid': '高级：粘贴精确的 gns:// docid',
  'Exact folder docid (gns://)': '精确文件夹 docid (gns://)',
  'Advanced probing is unavailable.': '高级探测不可用。',
  'Select a parent folder first.': '请先选择父文件夹。',
  'Probe a location first.': '请先探测目标位置。',
  'This location does not contain a ReedAnyshare sync root yet.':
    '此位置尚不存在 ReedAnyshare 同步根目录。',
  'ReedAnyshare will create the dedicated sync root and write REEDANYSHARE-NOTICE.txt and REEDANYSHARE-MANIFEST.json.':
    'ReedAnyshare 将新建专用同步根目录，并写入 REEDANYSHARE-NOTICE.txt 与 REEDANYSHARE-MANIFEST.json。',
  'Creating…': '正在创建…',
  'Binding…': '正在绑定…',
  'Create and start syncing': '创建并开始同步',
  'This directory is empty or contains only ReedAnyshare whitelist files.':
    '此目录为空，或仅包含 ReedAnyshare 白名单说明文件。',
  'ReedAnyshare can use this directory as the dedicated sync root.':
    'ReedAnyshare 可将此目录作为专用同步根目录使用。',
  'Use this directory': '使用此目录',
  'Existing ReedAnyshare sync data detected in this folder':
    '检测到已有 ReedAnyshare 同步数据目录',
  Created: '创建时间',
  Version: '格式版本',
  'Record count': '记录数',
  'Reuse existing data (recommended)': '复用已有数据（推荐）',
  'Create {name} alongside': '另建「{name}」并列使用',
  'This directory cannot be used as a ReedAnyshare sync root.':
    '此目录不可作为 ReedAnyshare 同步根目录。',
  'It contains non-ReedAnyshare files, or its manifest root_docid does not match.':
    '该目录包含非 ReedAnyshare 文件，或 manifest 的 root_docid 不匹配。',
  'Back to edit': '返回重新选择',
  'Trusted server certificate.': '已信任服务器证书。',
  'Server certificate trust updated.': '已更新服务器证书信任。',
  'Copied certificate fingerprint.': '已复制证书指纹。',
};
