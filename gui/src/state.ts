// Pure presentation logic for the GUI: state normalization, six-state mapping,
// virtualized file windowing, degradation/watermark wording, settings and
// login validation. No DOM and no business transitions live here: every value
// is either core truth (GuiState) or ephemeral user input.

import type {
  Account,
  CatalogConflict,
  CatalogEntry,
  CommandError,
  EntryState,
  GuiState,
  LinkInfo,
  LinkPhase,
  OnboardingState,
  RecentError,
  RecentEvent,
  ResolveChoice,
  Settings,
  SettingsUpdate,
  Transfer,
} from './types';
import { ENTRY_STATES } from './types';
import type { IconName } from './icons';
import { t } from './i18n';

export type Tone = 'good' | 'info' | 'warn' | 'danger' | 'neutral' | 'progress';

export interface EntryStateMeta {
  label: string;
  description: string;
  tone: Tone;
  glyph: string;
}

const ENTRY_STATE_META: Record<EntryState, EntryStateMeta> = {
  online_only: {
    label: 'Online only',
    description: 'Stored in ReedAnyshare only; downloads on access.',
    tone: 'info',
    glyph: '☁',
  },
  always_keep: {
    label: 'Always keep',
    description: 'Pinned on this device: kept available offline on demand.',
    tone: 'good',
    glyph: '📌',
  },
  downloaded: {
    label: 'Downloaded',
    description: 'Local copy is in sync with ReedAnyshare.',
    tone: 'good',
    glyph: '✓',
  },
  downloading: {
    label: 'Downloading',
    description: 'Download from ReedAnyshare in progress.',
    tone: 'progress',
    glyph: '↓',
  },
  pending_upload: {
    label: 'Pending upload',
    description: 'Local changes are queued to upload.',
    tone: 'warn',
    glyph: '↑',
  },
  conflict: {
    label: 'Conflict',
    description: 'Multiple versions need a decision.',
    tone: 'danger',
    glyph: '!',
  },
};

/** Accessible badge metadata for any state string reported by the core. */
export function entryStateMeta(state: string): EntryStateMeta {
  const known = (ENTRY_STATE_META as Record<string, EntryStateMeta>)[state];
  if (known) {
    return { ...known, label: t(known.label), description: t(known.description) };
  }
  return {
    label: state && state.length > 0 ? state : t('Unknown state'),
    description: t('State reported by the core is not recognized by this GUI build.'),
    tone: 'neutral',
    glyph: '?',
  };
}

export function isEntryState(value: unknown): value is EntryState {
  return typeof value === 'string' && (ENTRY_STATES as readonly string[]).includes(value);
}

export function countEntryStates(entries: readonly CatalogEntry[]): Record<EntryState, number> {
  const counts: Record<EntryState, number> = {
    online_only: 0,
    downloading: 0,
    downloaded: 0,
    always_keep: 0,
    pending_upload: 0,
    conflict: 0,
  };
  for (const entry of entries) {
    if (isEntryState(entry.state)) counts[entry.state] += 1;
  }
  return counts;
}

// ---------------------------------------------------------------------------
// Normalization (defensive against version skew; core remains the source).

function record(value: unknown): Record<string, any> {
  return value && typeof value === 'object' ? (value as Record<string, any>) : {};
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function normalizeEntry(raw: unknown, index: number): CatalogEntry {
  const value = record(raw);
  const path = typeof value.path === 'string' ? value.path : '';
  const relative_path =
    typeof value.relative_path === 'string' && value.relative_path.length > 0
      ? value.relative_path
      : `item-${index + 1}`;
  return {
    path: path || relative_path,
    relative_path,
    state: (typeof value.state === 'string' ? value.state : 'online_only') as EntryState,
    size: numberOrNull(value.size) ?? 0,
    record_id: typeof value.record_id === 'string' ? value.record_id : '',
    pinned: value.pinned === true,
    mtime: numberOrNull(value.mtime) ?? 0,
    parent_record_id: stringOrNull(value.parent_record_id),
    sha256: typeof value.sha256 === 'string' ? value.sha256 : '',
    record_name: typeof value.record_name === 'string' ? value.record_name : '',
    content_name: typeof value.content_name === 'string' ? value.content_name : '',
  };
}

function normalizeConflict(raw: unknown): CatalogConflict | null {
  const value = record(raw);
  if (typeof value.relative_path !== 'string' || value.relative_path.length === 0) return null;
  const heads = Array.isArray(value.head_record_ids)
    ? value.head_record_ids.filter((id: unknown): id is string => typeof id === 'string')
    : [];
  return { relative_path: value.relative_path, head_record_ids: heads };
}

function normalizeTransfer(raw: unknown): Transfer | null {
  const value = record(raw);
  if (typeof value.id !== 'string' || value.id.length === 0) return null;
  const path = typeof value.path === 'string' ? value.path : '';
  return {
    id: value.id,
    path,
    direction: value.direction === 'upload' ? 'upload' : 'download',
    bytes_done: numberOrNull(value.bytes_done) ?? 0,
    bytes_total: numberOrNull(value.bytes_total) ?? 0,
    state: typeof value.state === 'string' ? value.state : 'unknown',
  };
}

function normalizeRecentError(raw: unknown): RecentError | null {
  const value = record(raw);
  if (typeof value.message !== 'string') return null;
  return {
    code: typeof value.code === 'string' ? value.code : 'error',
    message: value.message,
    timestamp: numberOrNull(value.timestamp) ?? 0,
  };
}

function normalizeRecentEvent(raw: unknown): RecentEvent | null {
  const value = record(raw);
  if (typeof value.event_type !== 'string' || value.event_type.length === 0) return null;
  return {
    id: numberOrNull(value.id) ?? 0,
    event_type: value.event_type,
    timestamp: numberOrNull(value.timestamp) ?? 0,
    summary: typeof value.summary === 'string' ? value.summary : '',
  };
}

function normalizeAccount(raw: unknown): Account {
  const value = record(raw);
  return {
    authenticated: value.authenticated === true,
    configured: value.configured !== false,
    username: stringOrNull(value.username),
    account: stringOrNull(value.account),
    server_url: stringOrNull(value.server_url),
    auth_mode: stringOrNull(value.auth_mode),
  };
}

function normalizeLink(raw: unknown): LinkInfo {
  const value = record(raw);
  const phase: LinkPhase =
    value.phase === 'online' || value.phase === 'degraded' ? value.phase : 'connecting';
  return {
    phase,
    reason: stringOrNull(value.reason),
    code: stringOrNull(value.code),
    retry_attempt: numberOrNull(value.retry_attempt) ?? 0,
    next_retry_in_ms: numberOrNull(value.next_retry_in_ms),
    cached: value.cached === true,
    polling_fallback: value.polling_fallback === true,
    last_synced_at: numberOrNull(value.last_synced_at),
  };
}

function normalizeSettings(raw: unknown): Settings | null {
  if (!raw || typeof raw !== 'object') return null;
  const value = record(raw);
  if (typeof value.sync_root !== 'string') return null;
  return {
    sync_root: value.sync_root,
    autostart: value.autostart === true,
    catalog_refresh_secs: numberOrNull(value.catalog_refresh_secs) ?? 30,
  };
}

/** Coerces an arbitrary payload into a complete GuiState shape. */
export function normalizeState(raw: unknown): GuiState {
  const value = record(raw);
  const entries = Array.isArray(value.entries)
    ? value.entries.map(normalizeEntry)
    : [];
  const conflicts = Array.isArray(value.conflicts)
    ? value.conflicts
        .map(normalizeConflict)
        .filter((item: CatalogConflict | null): item is CatalogConflict => item !== null)
    : [];
  const transfers = Array.isArray(value.transfers)
    ? value.transfers
        .map(normalizeTransfer)
        .filter((item: Transfer | null): item is Transfer => item !== null)
    : [];
  const recent_errors = Array.isArray(value.recent_errors)
    ? value.recent_errors
        .map(normalizeRecentError)
        .filter((item: RecentError | null): item is RecentError => item !== null)
    : [];
  const recent_events = Array.isArray(value.recent_events)
    ? value.recent_events
        .map(normalizeRecentEvent)
        .filter((item: RecentEvent | null): item is RecentEvent => item !== null)
    : [];
  return {
    link: normalizeLink(value.link),
    account: normalizeAccount(value.account),
    sync_root: typeof value.sync_root === 'string' ? value.sync_root : '',
    paused: value.paused === true,
    cached: value.cached === true,
    last_synced_at: numberOrNull(value.last_synced_at),
    cache_saved_at: numberOrNull(value.cache_saved_at),
    last_event_id: numberOrNull(value.last_event_id) ?? 0,
    entries,
    conflicts,
    transfers,
    recent_errors,
    recent_events,
    settings: normalizeSettings(value.settings),
  };
}

// ---------------------------------------------------------------------------
// File list filtering/sorting and virtualization.

export type FileSort = 'path' | 'size' | 'state';

export interface FileFilters {
  query: string;
  state: EntryState | 'all';
  sort: FileSort;
}

export const DEFAULT_FILE_FILTERS: FileFilters = { query: '', state: 'all', sort: 'path' };

export function filterEntries(
  entries: readonly CatalogEntry[],
  filters: FileFilters,
): CatalogEntry[] {
  const query = filters.query.trim().toLowerCase();
  const filtered = entries.filter((entry) => {
    if (filters.state !== 'all' && entry.state !== filters.state) return false;
    if (query !== '' && !entry.relative_path.toLowerCase().includes(query)) return false;
    return true;
  });
  const sorted = [...filtered];
  if (filters.sort === 'size') {
    sorted.sort((a, b) => b.size - a.size || a.relative_path.localeCompare(b.relative_path));
  } else if (filters.sort === 'state') {
    sorted.sort(
      (a, b) =>
        ENTRY_STATES.indexOf(a.state) - ENTRY_STATES.indexOf(b.state) ||
        a.relative_path.localeCompare(b.relative_path),
    );
  } else {
    sorted.sort((a, b) => a.relative_path.localeCompare(b.relative_path));
  }
  return sorted;
}

// ---------------------------------------------------------------------------
// Directory tree projection (browse mode). The core catalog is a flat list of
// file entries; the GUI derives folders on the fly and aggregates child states
// per folder. No folder state is persisted or invented beyond the files.

export interface FolderAggregate {
  tone: Tone;
  label: string;
  glyph: string;
}

export interface FolderListingRow {
  kind: 'folder';
  path: string;
  name: string;
  /** Recursive number of catalog files beneath this folder. */
  fileCount: number;
  /** Recursive number of subfolders beneath this folder. */
  folderCount: number;
  /** Direct child folder count, shown in the folder subline. */
  subfolderCount: number;
  states: Record<EntryState, number>;
  aggregate: FolderAggregate;
}

export interface DirectoryListing {
  path: string;
  folders: FolderListingRow[];
  files: CatalogEntry[];
  recursiveFileCount: number;
}

interface DirectoryAggregate {
  fileCount: number;
  folderCount: number;
  subfolders: Set<string>;
  states: Record<EntryState, number>;
}

function zeroStates(): Record<EntryState, number> {
  return {
    online_only: 0,
    downloading: 0,
    downloaded: 0,
    always_keep: 0,
    pending_upload: 0,
    conflict: 0,
  };
}

export function pathSegments(relativePath: string): string[] {
  return relativePath.split('/').filter((segment) => segment.length > 0);
}

export function normalizeDirectoryPath(path: string): string {
  return pathSegments(path).join('/');
}

/** True when a directory has at least one descendant catalog entry. */
export function directoryExists(entries: readonly CatalogEntry[], rawPath: string): boolean {
  const path = normalizeDirectoryPath(rawPath);
  if (path === '') return true;
  const prefix = `${path}/`;
  return entries.some((entry) => entry.relative_path.startsWith(prefix));
}

export function folderAggregate(
  states: Record<EntryState, number>,
  total: number,
): FolderAggregate {
  if (total <= 0) return { tone: 'neutral', label: t('Empty'), glyph: '·' };
  if (states.conflict > 0) return { tone: 'danger', label: t('Conflict'), glyph: '!' };
  if (states.downloading > 0) return { tone: 'progress', label: t('Downloading'), glyph: '↓' };
  if (states.pending_upload > 0) return { tone: 'warn', label: t('Pending upload'), glyph: '↑' };
  if (states.online_only === total) return { tone: 'info', label: t('Online only'), glyph: '☁' };
  if (states.online_only > 0) return { tone: 'info', label: t('Partially local'), glyph: '◐' };
  return { tone: 'good', label: t('Synced'), glyph: '✓' };
}

function collectDirectories(entries: readonly CatalogEntry[]): Map<string, DirectoryAggregate> {
  const directories = new Map<string, DirectoryAggregate>();
  const ensure = (path: string): DirectoryAggregate => {
    let node = directories.get(path);
    if (!node) {
      node = { fileCount: 0, folderCount: 0, subfolders: new Set<string>(), states: zeroStates() };
      directories.set(path, node);
    }
    return node;
  };

  // Pass 1: materialize every directory implied by file paths.
  for (const entry of entries) {
    const segments = pathSegments(entry.relative_path);
    if (segments.length < 2) continue;
    for (let i = 1; i < segments.length; i += 1) {
      ensure(segments.slice(0, i).join('/'));
    }
  }

  // Pass 2: wire parent/child folder links and count descendant folders.
  for (const path of directories.keys()) {
    const segments = pathSegments(path);
    const parent = segments.slice(0, -1).join('/');
    if (parent !== '') ensure(parent).subfolders.add(segments[segments.length - 1]);
    for (let i = 1; i < segments.length; i += 1) {
      directories.get(segments.slice(0, i).join('/'))!.folderCount += 1;
    }
  }

  // Pass 3: aggregate direct and recursive file counts/state counts.
  for (const entry of entries) {
    const segments = pathSegments(entry.relative_path);
    if (segments.length < 2) continue;
    for (let i = 1; i < segments.length; i += 1) {
      const node = directories.get(segments.slice(0, i).join('/'))!;
      node.fileCount += 1;
      if (isEntryState(entry.state)) node.states[entry.state] += 1;
    }
  }
  return directories;
}

function sortDirectoryFiles(files: CatalogEntry[], sort: FileSort): CatalogEntry[] {
  const sorted = [...files];
  if (sort === 'size') {
    sorted.sort((a, b) => b.size - a.size || a.relative_path.localeCompare(b.relative_path));
  } else if (sort === 'state') {
    sorted.sort(
      (a, b) =>
        ENTRY_STATES.indexOf(a.state) - ENTRY_STATES.indexOf(b.state) ||
        a.relative_path.localeCompare(b.relative_path),
    );
  } else {
    sorted.sort((a, b) => a.relative_path.localeCompare(b.relative_path));
  }
  return sorted;
}

/**
 * Lists one directory level: direct child folders (with recursive aggregate
 * states) and direct files. `rawPath` must exist; callers fall back to '' when
 * a catalog refresh removes the current folder.
 */
export function listDirectory(
  entries: readonly CatalogEntry[],
  rawPath: string,
  sort: FileSort = 'path',
): DirectoryListing {
  const path = normalizeDirectoryPath(rawPath);
  const directories = collectDirectories(entries);
  const node = path === '' ? undefined : directories.get(path);
  const folderNames =
    path === '' ? [...directories.keys()].filter((key) => !key.includes('/')) : [...(node?.subfolders ?? [])];
  folderNames.sort((a, b) => a.localeCompare(b));

  const folders: FolderListingRow[] = folderNames.map((name) => {
    const folderPath = path === '' ? name : `${path}/${name}`;
    const child = directories.get(folderPath)!;
    return {
      kind: 'folder',
      path: folderPath,
      name,
      fileCount: child.fileCount,
      folderCount: child.folderCount,
      subfolderCount: child.subfolders.size,
      states: child.states,
      aggregate: folderAggregate(child.states, child.fileCount),
    };
  });

  const segments = pathSegments(path);
  const directFiles = entries.filter((entry) => {
    const entrySegments = pathSegments(entry.relative_path);
    if (entrySegments.length !== segments.length + 1) return false;
    for (let i = 0; i < segments.length; i += 1) {
      if (entrySegments[i] !== segments[i]) return false;
    }
    return true;
  });

  return {
    path,
    folders,
    files: sortDirectoryFiles(directFiles, sort),
    recursiveFileCount: path === '' ? entries.length : (node?.fileCount ?? 0),
  };
}

export const FILE_ROW_HEIGHT = 44;
export const FILE_OVERSCAN = 6;

export interface VirtualWindow {
  start: number;
  end: number;
  offsetTop: number;
  totalHeight: number;
  count: number;
}

/** Computes the visible slice for a fixed-row-height virtualized list. */
export function virtualWindow(
  total: number,
  scrollTop: number,
  viewportHeight: number,
  rowHeight: number = FILE_ROW_HEIGHT,
  overscan: number = FILE_OVERSCAN,
): VirtualWindow {
  const count = Math.max(0, Math.floor(total));
  const row = Math.max(1, rowHeight);
  if (count === 0) {
    return { start: 0, end: 0, offsetTop: 0, totalHeight: 0, count: 0 };
  }
  const scroll = Math.max(0, scrollTop);
  const first = Math.floor(scroll / row);
  const visibleCount = Math.max(1, Math.ceil(Math.max(0, viewportHeight) / row));
  const start = Math.min(Math.max(0, first - overscan), count);
  const end = Math.min(count, Math.max(start, first + visibleCount + overscan));
  return {
    start,
    end,
    offsetTop: start * row,
    totalHeight: count * row,
    count,
  };
}

// ---------------------------------------------------------------------------
// Formatting helpers.

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const fixed = unit === 0 ? String(Math.round(value)) : value >= 10 ? value.toFixed(0) : value.toFixed(1);
  return `${fixed} ${units[unit]}`;
}

export function formatRelative(secs: number, nowSecs: number): string {
  if (!Number.isFinite(secs)) return t('unknown time');
  const delta = Math.max(0, Math.floor(nowSecs - secs));
  if (delta < 5) return t('just now');
  if (delta < 60) return t('{n}s ago', { n: delta });
  if (delta < 3600) return t('{n}m ago', { n: Math.floor(delta / 60) });
  if (delta < 86400) return t('{n}h ago', { n: Math.floor(delta / 3600) });
  return t('{n}d ago', { n: Math.floor(delta / 86400) });
}

export function formatAbsolute(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return t('unknown time');
  try {
    const iso = new Date(secs * 1000).toISOString();
    return `${iso.slice(0, 19).replace('T', ' ')} UTC`;
  } catch {
    return t('unknown time');
  }
}

/** "Last synced" watermark shown whenever data may be stale. */
export function watermarkText(state: Pick<GuiState, 'cached' | 'last_synced_at'>, nowSecs: number): string {
  if (state.last_synced_at === null) return t('Never synced');
  const relative = formatRelative(state.last_synced_at, nowSecs);
  const absolute = formatAbsolute(state.last_synced_at);
  if (state.cached) {
    return t('Last synced {relative} (cached catalog · {absolute})', { relative, absolute });
  }
  return t('Last synced {relative} ({absolute})', { relative, absolute });
}

export interface LinkBanner {
  tone: Tone;
  phaseLabel: string;
  title: string;
  detail: string;
  watermark: string;
  canReconnect: boolean;
}

/** Maps link health + cached-catalog fallback to banner/badge copy. */
export function describeLink(state: GuiState, nowSecs: number): LinkBanner {
  const link = state.link;
  const watermark = watermarkText(state, nowSecs);
  if (link.phase === 'online') {
    if (link.polling_fallback) {
      return {
        tone: 'warn',
        phaseLabel: t('Snapshot polling'),
        title: t('Snapshot polling active — live event stream unavailable'),
        detail:
          link.reason ??
          t('Refreshing the catalog periodically. Live updates resume automatically.'),
        watermark,
        canReconnect: true,
      };
    }
    return {
      tone: 'good',
      phaseLabel: t('Connected'),
      title: t('Connected to ReedAnyshare core'),
      detail: t('Live sync updates are active.'),
      watermark,
      canReconnect: true,
    };
  }
  if (link.phase === 'degraded') {
    const hasCatalog = state.cached || state.last_synced_at !== null;
    const title = hasCatalog
      ? t('Core unavailable — showing last synced catalog')
      : t('Core unavailable — waiting to connect');
    const reason = link.reason ?? t('The core daemon did not answer.');
    const retry =
      link.next_retry_in_ms !== null
        ? t('Retrying in {seconds}s (attempt {attempt}).', {
            seconds: Math.max(1, Math.ceil(link.next_retry_in_ms / 1000)),
            attempt: link.retry_attempt + 1,
          })
        : t('Retrying automatically.');
    const readOnly =
      state.cached || state.last_synced_at !== null
        ? t(' Read-only until the core reconnects; the sync root is never modified.')
        : '';
    return {
      tone: 'danger',
      phaseLabel: t('Degraded'),
      title,
      detail: `${reason} ${retry}${readOnly}`,
      watermark,
      canReconnect: true,
    };
  }
  return {
    tone: 'info',
    phaseLabel: t('Connecting'),
    title: t('Connecting to ReedAnyshare core…'),
    detail:
      state.last_synced_at !== null
        ? state.cached
          ? t('Showing cached catalog while reconnecting.')
          : t('Showing last known catalog while reconnecting.')
        : t('Waiting for the first state snapshot from the core daemon.'),
    watermark,
    canReconnect: false,
  };
}

export function accountLabel(account: Account): string {
  if (!account.configured) return t('Not configured');
  if (!account.authenticated) return t('Not signed in');
  return account.username ?? account.account ?? t('Signed in');
}

// ---------------------------------------------------------------------------
// Transfers and conflicts.

export interface TransferProgress {
  percent: number;
  label: string;
  ratio: number;
}

export function transferProgress(transfer: Transfer): TransferProgress {
  const total = transfer.bytes_total;
  const done = Math.max(0, transfer.bytes_done);
  const ratio = total > 0 ? Math.min(1, done / total) : 0;
  const percent = Math.round(ratio * 100);
  const direction = transfer.direction === 'upload' ? t('Uploading') : t('Downloading');
  const label =
    total > 0
      ? t('{direction} {done} of {total} ({percent}%)', {
          direction,
          done: formatBytes(done),
          total: formatBytes(total),
          percent,
        })
      : t('{direction} {done}', { direction, done: formatBytes(done) });
  return { percent, label, ratio };
}

export interface ResolveChoiceOption {
  value: ResolveChoice;
  label: string;
  description: string;
}

export const RESOLVE_CHOICES: readonly ResolveChoiceOption[] = [
  {
    value: 'keep_local',
    label: 'Keep local',
    description: 'Keep this device’s version and replace the remote heads with it.',
  },
  {
    value: 'keep_remote',
    label: 'Keep remote',
    description: 'Take the ReedAnyshare version; the local conflicting edit is discarded.',
  },
  {
    value: 'keep_both',
    label: 'Keep both',
    description: 'Adopt the ReedAnyshare version and save the local edit as a conflict copy.',
  },
];

export function resolveChoices(): ResolveChoiceOption[] {
  return RESOLVE_CHOICES.map((option) => ({
    ...option,
    label: t(option.label),
    description: t(option.description),
  }));
}

export function resolveChoiceLabel(choice: string): string {
  const option = RESOLVE_CHOICES.find((item) => item.value === choice);
  return option ? t(option.label) : choice;
}

export function conflictSummary(conflict: CatalogConflict): string {
  const count = conflict.head_record_ids.length;
  if (count === 0) return t('Multiple versions reported');
  return count === 1
    ? t('{count} remote head in conflict', { count })
    : t('{count} remote heads in conflict', { count });
}

// ---------------------------------------------------------------------------
// Login and settings validation (request shaping mirrors the backend).

export function loginValidation(username: string, password: string): string | null {
  if (username.trim() === '') return t('Enter your ReedAnyshare username.');
  if (password === '') return t('Enter your password.');
  return null;
}

export interface SettingsDraft {
  sync_root: string;
  autostart: boolean;
  catalog_refresh_secs: string;
}

export function settingsDraftFrom(settings: Settings): SettingsDraft {
  return {
    sync_root: settings.sync_root,
    autostart: settings.autostart,
    catalog_refresh_secs: String(settings.catalog_refresh_secs),
  };
}

export type SettingsField = keyof SettingsDraft;

export interface SettingsValidation {
  ok: boolean;
  dirty: boolean;
  update: SettingsUpdate;
  errors: Partial<Record<SettingsField, string>>;
}

/**
 * Validates the settings draft and builds a partial PUT /settings body that
 * carries only the fields that actually changed.
 */
export function buildSettingsUpdate(original: Settings, draft: SettingsDraft): SettingsValidation {
  const errors: Partial<Record<SettingsField, string>> = {};
  const update: SettingsUpdate = {};
  let dirty = false;

  const sync_root = draft.sync_root.trim();
  if (sync_root !== original.sync_root) {
    dirty = true;
    if (sync_root === '') {
      errors.sync_root = t('Sync root cannot be empty.');
    } else if (sync_root.includes('\u0000')) {
      errors.sync_root = t('Sync root cannot contain NUL characters.');
    } else {
      update.sync_root = sync_root;
    }
  }

  if (draft.autostart !== original.autostart) {
    dirty = true;
    update.autostart = draft.autostart;
  }

  const secsText = draft.catalog_refresh_secs.trim();
  if (secsText !== String(original.catalog_refresh_secs)) {
    dirty = true;
    const secs = Number(secsText);
    if (!/^\d+$/.test(secsText) || !Number.isInteger(secs) || secs < 1 || secs > 86400) {
      errors.catalog_refresh_secs = t('Enter a whole number of seconds between 1 and 86400.');
    } else {
      update.catalog_refresh_secs = secs;
    }
  }

  return { ok: Object.keys(errors).length === 0, dirty, update, errors };
}

export function describeError(error: CommandError): string {
  const code = error.code && error.code !== 'error' ? ` (${error.code})` : '';
  return `${t(error.message)}${code}`;
}

export function diagnosticsSummary(diagnostics: unknown): string {
  const value = record(diagnostics);
  const checks = Array.isArray(value.checks) ? value.checks : [];
  const failed = checks.filter((check: unknown) => record(check).ok === false).length;
  const version =
    typeof value.core_version === 'string'
      ? t('core {version}', { version: value.core_version })
      : t('core');
  const contract =
    typeof value.contract_version === 'string'
      ? t(' · contract {version}', { version: value.contract_version })
      : '';
  if (checks.length === 0) return `${version}${contract}${t(' · no checks reported')}`;
  return `${version}${contract}${t(' · {passed}/{total} checks passing', {
    passed: checks.length - failed,
    total: checks.length,
  })}`;
}

// ---------------------------------------------------------------------------
// Human-first status summary, activity event mapping, and host formatting.

export interface SyncStatusSummary {
  tone: Tone;
  label: string;
  sublabel: string;
  syncing: boolean;
}

export function compactStatusSummary(
  state: GuiState,
  nowSecs: number,
  dismissedErrorKeys?: ReadonlySet<string>,
): SyncStatusSummary {
  const phase = state.link.phase;
  if (phase === 'connecting') {
    return {
      tone: 'info',
      label: t('Connecting…'),
      sublabel: t('Waiting for sync service'),
      syncing: true,
    };
  }
  if (phase === 'degraded') {
    const hasCache = state.cached || state.last_synced_at !== null;
    const syncedAt =
      state.last_synced_at !== null
        ? t('Synced {time}', { time: formatRelative(state.last_synced_at, nowSecs) })
        : t('Read-only');
    return {
      tone: 'danger',
      label: hasCache ? t('Offline · Cached') : t('Offline'),
      sublabel: hasCache ? syncedAt : t('Reconnecting…'),
      syncing: false,
    };
  }
  if (state.paused) {
    return {
      tone: 'warn',
      label: t('Sync paused'),
      sublabel: t('Resume to continue syncing'),
      syncing: false,
    };
  }
  if (state.transfers.length > 0) {
    const count = state.transfers.length;
    const label =
      count === 1
        ? t('Syncing 1 item…')
        : t('Syncing {count} items…', { count });
    const first = transferProgress(state.transfers[0]);
    return {
      tone: 'progress',
      label,
      sublabel:
        state.transfers[0].bytes_total > 0
          ? t('{percent}% complete', { percent: first.percent })
          : first.label,
      syncing: true,
    };
  }
  if (state.conflicts.length > 0) {
    const count = state.conflicts.length;
    return {
      tone: 'danger',
      label:
        count === 1 ? t('1 conflict') : t('{count} conflicts', { count }),
      sublabel: t('Needs your decision'),
      syncing: false,
    };
  }
  const { actionable } = classifyRecentErrors(state, dismissedErrorKeys);
  if (actionable.length > 0) {
    const count = actionable.length;
    return {
      tone: 'danger',
      label: count === 1 ? t('1 sync issue') : t('{count} sync issues', { count }),
      sublabel: t('Check Activity for details'),
      syncing: false,
    };
  }
  if (state.link.polling_fallback) {
    return {
      tone: 'warn',
      label: t('Periodic refresh'),
      sublabel:
        state.last_synced_at !== null
          ? t('Synced {time}', { time: formatRelative(state.last_synced_at, nowSecs) })
          : t('Connected'),
      syncing: false,
    };
  }
  return {
    tone: 'good',
    label: t('Up to date'),
    sublabel:
      state.last_synced_at !== null
        ? t('Synced {time}', { time: formatRelative(state.last_synced_at, nowSecs) })
        : t('Ready'),
    syncing: false,
  };
}

export interface FormattedEvent {
  title: string;
  detail: string;
  tone: Tone;
  icon: IconName;
}

const EVENT_COPY: Record<string, { title: string; tone: Tone; icon: IconName }> = {
  'catalog.updated': { title: 'Catalog updated', tone: 'good', icon: 'refresh' },
  'entry.state_changed': { title: 'File state changed', tone: 'info', icon: 'file' },
  'conflict.detected': { title: 'Conflict detected', tone: 'danger', icon: 'alert-triangle' },
  'conflict.resolved': { title: 'Conflict resolved', tone: 'good', icon: 'check-circle' },
  'transfer.started': { title: 'Transfer started', tone: 'progress', icon: 'download' },
  'transfer.progress': { title: 'Transfer progressing', tone: 'progress', icon: 'download' },
  'transfer.completed': { title: 'Transfer completed', tone: 'good', icon: 'check-circle' },
  'transfer.failed': { title: 'Transfer failed', tone: 'danger', icon: 'alert-circle' },
  'sync.paused': { title: 'Sync paused', tone: 'warn', icon: 'pause' },
  'sync.resumed': { title: 'Sync resumed', tone: 'good', icon: 'play' },
  'connection.changed': { title: 'Connection updated', tone: 'info', icon: 'activity' },
  'account.changed': { title: 'Account updated', tone: 'info', icon: 'user' },
  'settings.changed': { title: 'Settings updated', tone: 'neutral', icon: 'settings' },
  'error.raised': { title: 'Sync error', tone: 'danger', icon: 'alert-circle' },
};

export function describeRecentEvent(event: RecentEvent): FormattedEvent {
  const known = EVENT_COPY[event.event_type];
  return {
    title: known ? t(known.title) : event.event_type,
    detail: event.summary,
    tone: known ? known.tone : 'neutral',
    icon: known ? known.icon : 'info',
  };
}

export function serverHostLabel(serverUrl: string | null): string {
  if (!serverUrl) return '';
  try {
    const parsed = new URL(serverUrl);
    return parsed.host || serverUrl;
  } catch {
    return serverUrl.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  }
}

export function displayServerUrl(
  onboarding: Pick<OnboardingState, 'server_url' | 'connect_to_host'> | null,
  fallbackUrl: string | null,
): string | null {
  const dialHost = onboarding?.connect_to_host?.trim();
  const baseUrl = onboarding?.server_url?.trim() || fallbackUrl?.trim() || '';
  if (dialHost) {
    let port = '';
    if (baseUrl) {
      try {
        port = new URL(baseUrl).port;
      } catch {
        port = '';
      }
    }
    const bare = dialHost.replace(/^\[|\]$/g, '');
    const formatted = bare.includes(':') ? `[${bare}]` : bare;
    return port && port !== '443' ? `https://${formatted}:${port}` : `https://${formatted}`;
  }
  return baseUrl || null;
}

export function formatAuthMode(authMode: string | null): string {
  switch (authMode) {
    case 'web_oauth':
      return t('Web OAuth');
    case 'eac':
      return t('Account sign-in');
    case 'local':
      return t('Local mode');
    default:
      return authMode ?? '';
  }
}

// ---------------------------------------------------------------------------
// Error classification (actionable vs resolved) & localized human-first copy.

export function errorKey(error: RecentError): string {
  return `${error.code}|${error.timestamp}|${error.message}`;
}

function isConnectionError(error: RecentError): boolean {
  return (
    error.code === 'endpoint_unreachable' ||
    error.code === 'timeout' ||
    error.code === 'tls_pin_failed' ||
    /ConnectionError|error sending request|request failed|unreachable/i.test(error.message)
  );
}

function isErrorResolved(state: GuiState, error: RecentError): boolean {
  if (error.code === 'unauthorized' && state.account.authenticated) {
    return true;
  }
  if (error.code === 'conflict_same_parent') {
    return true;
  }
  if (error.code === 'paused' && !state.paused) {
    return true;
  }
  if (isConnectionError(error)) {
    // `last_synced_at` also advances on local-only catalog refreshes while the
    // remote server is unreachable. Only a newer successful remote interaction
    // proves that connectivity has recovered.
    const recovered = state.recent_events.some(
      (event) =>
        (event.event_type === 'catalog.updated' || event.event_type === 'transfer.completed') &&
        event.timestamp > error.timestamp,
    );
    return recovered && state.link.phase === 'online' && state.account.authenticated;
  }
  if (
    state.link.phase === 'online' &&
    state.account.authenticated &&
    state.last_synced_at !== null &&
    error.timestamp > 0 &&
    error.timestamp <= state.last_synced_at
  ) {
    return true;
  }
  return false;
}

export interface ClassifiedErrors {
  actionable: RecentError[];
  resolved: RecentError[];
}

/**
 * Separates recent errors into those still needing user attention and those
 * already superseded by a newer successful state (e.g. failed sign-in before a
 * successful sign-in, or transient network blips before a newer sync).
 */
export function classifyRecentErrors(
  state: GuiState,
  dismissedKeys?: ReadonlySet<string>,
): ClassifiedErrors {
  const actionable: RecentError[] = [];
  const resolved: RecentError[] = [];
  const seen = new Set<string>();
  for (let i = state.recent_errors.length - 1; i >= 0; i -= 1) {
    const err = state.recent_errors[i];
    const key = errorKey(err);
    if (seen.has(key) || dismissedKeys?.has(key)) continue;
    seen.add(key);
    if (isErrorResolved(state, err)) {
      resolved.push(err);
    } else {
      actionable.push(err);
    }
  }
  return { actionable, resolved };
}

const ERROR_CODE_LABELS: Record<string, string> = {
  unauthorized: 'Authentication',
  endpoint_unreachable: 'Connection',
  tls_pin_failed: 'Certificate',
  conflict_same_parent: 'Conflict',
  blob_hash_mismatch: 'Integrity',
  daemon_starting: 'Service starting',
  not_found: 'Not found',
  validation_failed: 'Invalid request',
  paused: 'Sync paused',
  transfer_failed: 'Transfer failed',
  timeout: 'Timeout',
};

export function localizeErrorMessage(raw: string, code: string): string {
  const direct = t(raw);
  if (direct !== raw) return direct;

  if (/credentials were rejected|invalid password|wrong password|authentication failed/i.test(raw)) {
    return t('Sign-in credentials were rejected. Check your username and password.');
  }
  if (/not authenticated|run login first|session expired/i.test(raw)) {
    return t('Session expired. Please sign in again.');
  }
  if (/core configuration is not available/i.test(raw)) {
    return t('Sync service configuration is not ready yet.');
  }
  if (/remote root is not configured/i.test(raw)) {
    return t('Remote sync folder is not configured yet.');
  }
  if (/connection refused|failed to connect|unreachable|dns|network/i.test(raw)) {
    return t('Could not reach the server. Check your network or VPN connection.');
  }
  if (/timed out|timeout|gateway slow/i.test(raw) || code === 'timeout') {
    return t('The server took too long to respond. Sync will retry automatically.');
  }
  if (/tls|pin|certificate|ssl/i.test(raw) || code === 'tls_pin_failed') {
    return t('Server TLS certificate verification failed. Check your connection security.');
  }
  if (/hash mismatch|digest/i.test(raw) || code === 'blob_hash_mismatch') {
    return t('File integrity check failed while downloading. Try refreshing.');
  }
  if (/conflict/i.test(raw) || code === 'conflict_same_parent') {
    return t('A file version conflict occurred. Open Conflicts to choose which version to keep.');
  }
  return raw;
}

export interface LocalizedError {
  codeLabel: string;
  message: string;
  rawDetail: string | null;
}

function inferCodeKeyFromMessage(raw: string, fallbackCode: string): string {
  if (/timed out|timeout|gateway slow/i.test(raw)) return 'Timeout';
  if (/connection refused|failed to connect|unreachable|dns|network/i.test(raw)) return 'Connection';
  if (/tls|pin|certificate|ssl/i.test(raw)) return 'Certificate';
  if (/credentials were rejected|invalid password|wrong password|authentication failed|not authenticated|run login first|session expired/i.test(raw)) {
    return 'Authentication';
  }
  if (/hash mismatch|digest/i.test(raw)) return 'Integrity';
  if (/conflict/i.test(raw)) return 'Conflict';
  return ERROR_CODE_LABELS[fallbackCode] ?? fallbackCode;
}

export function formatRecentError(error: RecentError): LocalizedError {
  const generic = error.code === 'validation_failed' || error.code === 'error' || error.code === '';
  const codeKey = generic
    ? inferCodeKeyFromMessage(error.message, error.code)
    : (ERROR_CODE_LABELS[error.code] ?? error.code);
  const codeLabel = t(codeKey);
  const message = localizeErrorMessage(error.message, error.code);
  return {
    codeLabel,
    message,
    rawDetail: message !== error.message ? error.message : null,
  };
}
