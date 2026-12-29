import type { CatalogEntry, GuiState, OnboardingState } from '../src/types';

export function makeOnboardingState(overrides: Partial<OnboardingState> = {}): OnboardingState {
  return {
    notice_accepted_version: 1,
    current_notice_version: 1,
    server_url: 'https://eac.example:443',
    server_configured: true,
    tls_pinned: true,
    tls_fingerprint_sha256: 'aa'.repeat(32),
    tls_san_entries: ['eac.example'],
    auth_mode: 'eac',
    authenticated: true,
    username: 'alice',
    remote_root_configured: true,
    remote_root_docid: 'gns://root-1',
    pin_changed_error: null,
    ...overrides,
  };
}

export function entry(overrides: Partial<CatalogEntry> = {}): CatalogEntry {
  const relative_path = overrides.relative_path ?? 'docs/report.pdf';
  return {
    path: `/sync/${relative_path}`,
    relative_path,
    state: 'downloaded',
    size: 1024,
    record_id: 'rec-1',
    pinned: false,
    mtime: 1_700_000_000,
    parent_record_id: null,
    sha256: '',
    record_name: '',
    content_name: '',
    ...overrides,
  };
}

export function makeState(overrides: Partial<GuiState> = {}): GuiState {
  return {
    link: {
      phase: 'online',
      reason: null,
      code: null,
      retry_attempt: 0,
      next_retry_in_ms: null,
      cached: false,
      polling_fallback: false,
      last_synced_at: 1_700_000_000,
    },
    account: {
      authenticated: true,
      configured: true,
      username: 'alice',
      account: 'alice',
      server_url: 'https://eac.example',
      auth_mode: 'eac',
    },
    sync_root: '/Users/alice/ReedAnyshare',
    paused: false,
    cached: false,
    last_synced_at: 1_700_000_000,
    cache_saved_at: null,
    last_event_id: 42,
    entries: [],
    conflicts: [],
    transfers: [],
    recent_errors: [],
    recent_events: [],
    settings: { sync_root: '/Users/alice/ReedAnyshare', autostart: false, catalog_refresh_secs: 30 },
    ...overrides,
  };
}
