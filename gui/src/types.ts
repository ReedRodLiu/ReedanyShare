// Contract v1 wire types as serialized by `anyshare-core` (serde snake_case
// field names; field truth: core/src/contract.rs + `anyshare-core contract
// export`). The GUI projection keeps the same spelling end-to-end.

export type EntryState =
  | 'online_only'
  | 'downloading'
  | 'downloaded'
  | 'always_keep'
  | 'pending_upload'
  | 'conflict';

export const ENTRY_STATES: readonly EntryState[] = [
  'online_only',
  'downloading',
  'downloaded',
  'always_keep',
  'pending_upload',
  'conflict',
];

export interface CatalogEntry {
  path: string;
  relative_path: string;
  state: EntryState;
  size: number;
  record_id: string;
  pinned: boolean;
  mtime: number;
  parent_record_id: string | null;
  sha256: string;
  record_name: string;
  content_name: string;
}

export interface CatalogConflict {
  relative_path: string;
  head_record_ids: string[];
}

export interface Transfer {
  id: string;
  path: string;
  direction: 'upload' | 'download';
  bytes_done: number;
  bytes_total: number;
  state: string;
}

export interface RecentError {
  code: string;
  message: string;
  timestamp: number;
}

export interface RecentEvent {
  id: number;
  event_type: string;
  timestamp: number;
  summary: string;
}

export interface RevealResult {
  path: string;
  fallback_to_parent: boolean;
}

export interface Account {
  authenticated: boolean;
  configured: boolean;
  username: string | null;
  account: string | null;
  server_url: string | null;
  auth_mode: string | null;
}

export interface Settings {
  sync_root: string;
  autostart: boolean;
  catalog_refresh_secs: number;
}

export interface SettingsUpdate {
  sync_root?: string;
  autostart?: boolean;
  catalog_refresh_secs?: number;
}

export type LinkPhase = 'connecting' | 'online' | 'degraded';

export interface LinkInfo {
  phase: LinkPhase;
  reason: string | null;
  code: string | null;
  retry_attempt: number;
  next_retry_in_ms: number | null;
  cached: boolean;
  polling_fallback: boolean;
  last_synced_at: number | null;
}

export interface GuiState {
  link: LinkInfo;
  account: Account;
  sync_root: string;
  paused: boolean;
  cached: boolean;
  last_synced_at: number | null;
  cache_saved_at: number | null;
  last_event_id: number;
  entries: CatalogEntry[];
  conflicts: CatalogConflict[];
  transfers: Transfer[];
  recent_errors: RecentError[];
  recent_events: RecentEvent[];
  settings: Settings | null;
}

export type ResolveChoice = 'keep_local' | 'keep_remote' | 'keep_both';

export interface CommandError {
  code: string;
  message: string;
  status?: number | null;
  unauthorized?: boolean;
}

export interface LoginResult {
  authenticated: boolean;
  root_docid?: string | null;
  folder_count?: number | null;
  file_count?: number | null;
  username?: string | null;
}

export interface ResolveResult {
  path: string;
  choice: ResolveChoice;
  selected_record_id: string;
  copies: string[];
  resolved: boolean;
}

export interface DiagnosticsCheck {
  name?: string;
  ok?: boolean;
  detail?: string;
  [key: string]: unknown;
}

export interface Diagnostics {
  core_version?: string;
  contract_version?: string;
  checks?: DiagnosticsCheck[];
  [key: string]: unknown;
}

export type UpdatePhase =
  | 'idle'
  | 'checking'
  | 'up_to_date'
  | 'available'
  | 'downloading'
  | 'installing'
  | 'restarting'
  | 'platform_managed'
  | 'unavailable'
  | 'error';

/** Signed-update status reported by the Tauri shell (`gui_update_*` commands). */
export interface UpdateStatus {
  current_version: string;
  latest_version: string | null;
  platform: string;
  platform_managed: boolean;
  phase: UpdatePhase;
  can_install: boolean;
  message: string;
  error: string | null;
  checked_at: number | null;
}

export interface OnboardingPinChangedError {
  code: string;
  message: string;
}

export interface OnboardingState {
  notice_accepted_version: number;
  current_notice_version: number;
  server_url: string;
  connect_to_host?: string | null;
  server_configured: boolean;
  tls_pinned: boolean;
  tls_fingerprint_sha256: string | null;
  tls_san_entries: string[];
  auth_mode: string;
  authenticated: boolean;
  username: string;
  remote_root_configured: boolean;
  remote_root_docid: string | null;
  pin_changed_error: OnboardingPinChangedError | null;
}

export interface ServerProbeResult {
  status: 'trusted_by_system' | 'tofu_required';
  connect_url?: string;
  connect_host?: string;
  connect_to_host?: string;
  sha256_fingerprint: string;
  san_entries: string[];
  not_before?: string;
  not_after?: string;
  leaf_pem?: string;
}

export interface ServerCertificateInfo {
  pinned: boolean;
  server_url?: string;
  connect_to_host?: string | null;
  sha256_fingerprint?: string;
  san_entries?: string[];
  not_before?: string;
  not_after?: string;
}

export interface RemoteFolderEntry {
  name: string;
  docid: string;
}

export interface SyncRootManifestSummary {
  created_at?: string;
  schema_version?: string | number;
  min_client_version?: string;
  root_docid?: string;
  [key: string]: unknown;
}

export interface SyncRootProbeResult {
  status: 'missing' | 'empty_or_whitelisted' | 'existing_cache' | 'invalid_non_empty';
  docid?: string;
  name?: string;
  suggested_name?: string;
  suggested_alternate_name?: string;
  has_notice?: boolean;
  has_manifest?: boolean;
  record_count?: number;
  manifest?: SyncRootManifestSummary | null;
  reason?: string;
}
