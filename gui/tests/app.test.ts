import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GuiApp, TABS } from '../src/app';
import { browserFallbackBridge, createTauriBridge, type CoreBridge } from '../src/bridge';
import { LANGUAGE_PREFERENCE_KEY, setActiveLanguage } from '../src/i18n';
import { FILE_ROW_HEIGHT } from '../src/state';
import type {
  CatalogEntry,
  Diagnostics,
  GuiState,
  LoginResult,
  OnboardingState,
  RemoteFolderEntry,
  ResolveChoice,
  ResolveResult,
  RevealResult,
  ServerCertificateInfo,
  ServerProbeResult,
  Settings,
  SettingsUpdate,
  SyncRootProbeResult,
  UpdateStatus,
} from '../src/types';
import { entry, makeOnboardingState, makeState } from './fixtures';

class FakeBridge implements CoreBridge {
  state: GuiState;
  push: ((state: GuiState) => void) | null = null;

  constructor(state: GuiState) {
    this.state = state;
  }

  getState = vi.fn<() => Promise<GuiState>>(async () => this.state);
  refresh = vi.fn<() => Promise<GuiState>>(async () => this.state);
  reconnect = vi.fn<() => Promise<GuiState>>(async () => this.state);
  login = vi.fn<
    (
      username: string,
      password: string,
      probeRoot: boolean,
      rememberPassword?: boolean,
    ) => Promise<LoginResult>
  >(async (username) => ({
    authenticated: true,
    username,
    folder_count: 2,
    file_count: 5,
  }));
  logout = vi.fn<() => Promise<unknown>>(async () => ({ ok: true }));
  onboardingState?: CoreBridge['onboardingState'];
  ackNotice?: CoreBridge['ackNotice'];
  serverProbe?: CoreBridge['serverProbe'];
  serverTrust?: CoreBridge['serverTrust'];
  serverCertificate?: CoreBridge['serverCertificate'];
  onboardingLibraries?: CoreBridge['onboardingLibraries'];
  onboardingChildren?: CoreBridge['onboardingChildren'];
  onboardingProbeRoot?: CoreBridge['onboardingProbeRoot'];
  onboardingProbeRootByDocid?: CoreBridge['onboardingProbeRootByDocid'];
  onboardingBindByDocid?: CoreBridge['onboardingBindByDocid'];
  onboardingCreateRoot?: CoreBridge['onboardingCreateRoot'];
  resolveConflict = vi.fn<(relative_path: string, choice: ResolveChoice) => Promise<ResolveResult>>(
    async (relative_path, choice) => ({
      path: `/Users/alice/ReedAnyshare/${relative_path}`,
      choice,
      selected_record_id: 'head-1',
      copies: [],
      resolved: true,
    }),
  );
  updateSettings = vi.fn<(update: SettingsUpdate) => Promise<Settings>>(async (update) => ({
    ...(this.state.settings ?? {
      sync_root: '/Users/alice/ReedAnyshare',
      autostart: false,
      catalog_refresh_secs: 30,
    }),
    ...update,
  }));
  pause = vi.fn<() => Promise<unknown>>(async () => ({ paused: true }));
  resume = vi.fn<() => Promise<unknown>>(async () => ({ paused: false }));
  cancelTransfer = vi.fn<(id: string) => Promise<unknown>>(async () => ({ ok: true }));
  diagnostics = vi.fn<() => Promise<Diagnostics>>(async () => ({
    core_version: '0.1.0',
    contract_version: '1',
    checks: [
      { name: 'token-file', ok: true, detail: 'readable' },
      { name: 'catalog', ok: false, detail: 'stale snapshot' },
    ],
  }));
  openSyncRoot = vi.fn<() => Promise<RevealResult>>(async () => ({
    path: this.state.sync_root,
    fallback_to_parent: false,
  }));
  revealInFolder = vi.fn<(relativePath: string) => Promise<RevealResult>>(async (relativePath) => ({
    path: `${this.state.sync_root}/${relativePath}`,
    fallback_to_parent: false,
  }));
  updateInfo = vi.fn<() => Promise<UpdateStatus>>(async () => windowsUpdateStatus());
  checkUpdate = vi.fn<() => Promise<UpdateStatus>>(async () => windowsUpdateStatus());
  installUpdate = vi.fn<() => Promise<UpdateStatus>>(async () => windowsUpdateStatus());
  onState = vi.fn<(handler: (state: GuiState) => void) => Promise<() => void>>(async (handler) => {
    this.push = handler;
    return () => {
      this.push = null;
    };
  });
}

const NOW = 1_700_001_000;

function updateStatus(overrides: Partial<UpdateStatus> = {}): UpdateStatus {
  return {
    current_version: '0.1.0',
    latest_version: null,
    platform: 'macos',
    platform_managed: false,
    phase: 'idle',
    can_install: false,
    message: 'Check for a newer signed ReedAnyshare release.',
    error: null,
    checked_at: null,
    ...overrides,
  };
}

function windowsUpdateStatus(): UpdateStatus {
  return updateStatus({
    platform: 'windows',
    platform_managed: true,
    phase: 'platform_managed',
    message:
      'Windows updates are delivered by the signed MSIX package and its .appinstaller feed. Windows installs updates automatically; use Check for updates to verify the installed version.',
  });
}

const flush = async (): Promise<void> => {
  await Promise.resolve();
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
};

const mounted: GuiApp[] = [];
const roots: HTMLElement[] = [];

async function mountApp(
  state: GuiState,
  configure?: (bridge: FakeBridge) => void,
  now: () => number = () => NOW,
): Promise<{
  app: GuiApp;
  bridge: FakeBridge;
  root: HTMLElement;
  panel: (tab: string) => HTMLElement;
}> {
  const root = document.createElement('div');
  document.body.appendChild(root);
  const bridge = new FakeBridge(state);
  configure?.(bridge);
  const app = new GuiApp(root, { bridge, now });
  await app.mount();
  mounted.push(app);
  roots.push(root);
  return {
    app,
    bridge,
    root,
    panel: (tab: string) => root.querySelector<HTMLElement>(`[data-panel="${tab}"]`) as HTMLElement,
  };
}

beforeEach(() => {
  window.localStorage.setItem(LANGUAGE_PREFERENCE_KEY, 'en');
  setActiveLanguage('en');
});

afterEach(() => {
  for (const app of mounted.splice(0)) app.unmount();
  for (const root of roots.splice(0)) root.remove();
  document.body.innerHTML = '';
  window.localStorage.clear();
});

function setInput(root: HTMLElement, selector: string, value: string): HTMLInputElement {
  const input = root.querySelector<HTMLInputElement>(selector) as HTMLInputElement;
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  return input;
}

function submitForm(root: HTMLElement, selector: string): void {
  const form = root.querySelector<HTMLFormElement>(selector) as HTMLFormElement;
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
}

const sixEntries: CatalogEntry[] = [
  entry({ relative_path: '1-online.bin', state: 'online_only', size: 5_000_000, record_id: 'r1' }),
  entry({ relative_path: '2-pinned.txt', state: 'always_keep', size: 42, record_id: 'r2', pinned: true }),
  entry({ relative_path: '3-downloaded.pdf', state: 'downloaded', size: 2048, record_id: 'r3' }),
  entry({ relative_path: '4-pending.txt', state: 'pending_upload', size: 10, record_id: 'r4' }),
  entry({ relative_path: '5-downloading.zip', state: 'downloading', size: 1024, record_id: 'r5' }),
  entry({ relative_path: '6-conflict.docx', state: 'conflict', size: 512, record_id: 'r6' }),
];

describe('redesigned GUI shell', () => {
  it('defaults to Files, renders all four views, six file states, inspector, and zero update duplication', async () => {
    const state = makeState({
      entries: sixEntries,
      conflicts: [{ relative_path: '6-conflict.docx', head_record_ids: ['head-a', 'head-b'] }],
      transfers: [
        {
          id: 'tx-1',
          path: '5-downloading.zip',
          direction: 'download',
          bytes_done: 512,
          bytes_total: 1024,
          state: 'active',
        },
      ],
      recent_errors: [{ code: 'timeout', message: 'gateway slow', timestamp: NOW + 10 }],
      last_synced_at: NOW - 30,
      recent_events: [
        { id: 1, event_type: 'catalog.updated', timestamp: NOW - 15, summary: '6 files synced' },
      ],
    });
    const { app, bridge, root, panel } = await mountApp(state);
    await flush();

    // Default tab is Files (not Overview).
    expect(TABS).toEqual(['files', 'activity', 'conflicts', 'settings']);
    expect(app.activeTab()).toBe('files');
    expect(root.querySelector('[data-testid="auth-screen"]')).toBeNull();
    expect(root.querySelector<HTMLElement>('[data-slot="auth-root"]')?.hidden).toBe(true);

    // Sidebar dock shows human status + account without redundant cards.
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('Syncing 1 item…');
    expect(root.querySelector('[data-testid="sidebar-account"]')?.textContent).toContain('alice');
    expect(root.querySelector('[data-testid="nav-conflicts"] .nav-badge')?.textContent).toBe('1');
    expect(root.querySelector('[data-testid="nav-activity"] .nav-badge')?.textContent).toBe('2');

    // Six states rendered cleanly without noisy inline record_id or "rows rendered".
    const filesPanel = panel('files');
    const rows = filesPanel.querySelectorAll('[data-testid="file-row"]');
    expect(rows.length).toBe(6);
    expect(filesPanel.textContent).not.toContain('rows rendered');
    expect(filesPanel.querySelector('.file-list')?.textContent).not.toContain('r1');
    for (const s of ['online_only', 'always_keep', 'downloaded', 'pending_upload', 'downloading', 'conflict']) {
      expect(filesPanel.querySelector(`[data-entry-state="${s}"]`)).not.toBeNull();
    }

    // Contextual attention strip appears when conflicts exist and links to Conflicts.
    expect(filesPanel.querySelector('[data-testid="attention-strip"]')?.textContent).toContain('conflict');

    // Clicking a file opens the Inspector with technical details tucked inside <details>.
    (rows[2] as HTMLElement).click();
    const inspector = filesPanel.querySelector<HTMLElement>('[data-testid="file-inspector"]')!;
    expect(inspector.hidden).toBe(false);
    expect(inspector.textContent).toContain('3-downloaded.pdf');
    expect(inspector.querySelector('[data-testid="inspector-tech"]')?.textContent).toContain('r3');

    // Open folder & reveal in folder invoke the read-only bridge commands.
    filesPanel.querySelector<HTMLButtonElement>('[data-testid="open-sync-root"]')?.click();
    await flush();
    expect(bridge.openSyncRoot).toHaveBeenCalledTimes(1);

    filesPanel.querySelector<HTMLButtonElement>('[data-testid="inspector-reveal"]')?.click();
    await flush();
    expect(bridge.revealInFolder).toHaveBeenCalledWith('3-downloaded.pdf');

    // Activity view renders transfers, recent errors, and recent_events timeline.
    root.querySelector<HTMLButtonElement>('#tab-activity')?.click();
    expect(app.activeTab()).toBe('activity');
    const activity = panel('activity');
    expect(activity.querySelector('[data-testid="transfer-row"]')?.textContent).toContain('5-downloading.zip');
    expect(activity.querySelector('[data-testid="recent-errors-card"]')?.textContent).toContain(
      'The server took too long to respond',
    );
    expect(activity.querySelector('[title="gateway slow"]')).not.toBeNull();
    expect(activity.querySelector('[data-testid="activity-event"]')?.textContent).toContain('Catalog updated');

    // Conflicts view renders visual choice cards without HTTP endpoint leaks.
    root.querySelector<HTMLButtonElement>('#tab-conflicts')?.click();
    expect(panel('conflicts').querySelectorAll('[data-testid="conflict-card"]')).toHaveLength(1);
    expect(panel('conflicts').textContent).not.toContain('POST /conflicts');

    // Settings renders Sync, Account, Preferences, Updates (once), and Diagnostics.
    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    const settingsPanel = panel('settings');
    expect(settingsPanel.querySelector('[data-testid="settings-sync-section"]')).not.toBeNull();
    expect(settingsPanel.querySelector('[data-testid="settings-account-section"]')?.textContent).toContain('alice');
    expect(settingsPanel.querySelectorAll('[data-testid="updates-card-settings"]')).toHaveLength(1);
    expect(settingsPanel.querySelector('[data-testid="diagnostics-card"]')).not.toBeNull();
  });

  it('supports keyboard navigation, Cmd/Ctrl+1..4, Cmd/Ctrl+K, Esc, and Backspace', async () => {
    const entries = [
      entry({ relative_path: 'Work/plan.md', state: 'downloaded' }),
      entry({ relative_path: 'readme.txt', state: 'downloaded' }),
    ];
    const { app, root, panel } = await mountApp(makeState({ entries }));
    const filesTab = root.querySelector<HTMLButtonElement>('#tab-files')!;
    filesTab.focus();
    filesTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    expect(app.activeTab()).toBe('activity');

    filesTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    expect(app.activeTab()).toBe('settings');

    // Cmd/Ctrl+1..4 switches tabs.
    root.dispatchEvent(new KeyboardEvent('keydown', { key: '3', ctrlKey: true, bubbles: true }));
    expect(app.activeTab()).toBe('conflicts');

    // Cmd/Ctrl+K jumps to Files and focuses search.
    root.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
    expect(app.activeTab()).toBe('files');
    expect(document.activeElement).toBe(panel('files').querySelector('[data-file-search]'));

    // Enter Work folder, then Backspace goes back to root.
    panel('files').querySelector<HTMLButtonElement>('[data-action="open-folder"][data-folder-path="Work"]')?.click();
    expect(panel('files').querySelector('[data-testid="folder-up"]')).not.toBeNull();
    (panel('files').querySelector('[data-files-scroller]') as HTMLElement).focus();
    panel('files').querySelector('[data-files-scroller]')!.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Backspace', bubbles: true }),
    );
    expect(panel('files').querySelector('[data-testid="folder-up"]')).toBeNull();

    // Open inspector then Esc closes it.
    panel('files').querySelector<HTMLElement>('[data-testid="file-row"]')?.click();
    expect(panel('files').querySelector<HTMLElement>('[data-testid="file-inspector"]')?.hidden).toBe(false);
    root.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(panel('files').querySelector<HTMLElement>('[data-testid="file-inspector"]')?.hidden).toBe(true);
  });

  it('hides attention strip when healthy and calm', async () => {
    const { panel } = await mountApp(makeState({ entries: [entry()] }));
    expect(panel('files').querySelector('[data-testid="attention-strip"]')).toBeNull();
  });

  it('shows full-window auth shell when unauthenticated, validates, and signs in', async () => {
    const state = makeState({
      account: {
        authenticated: false,
        configured: true,
        username: null,
        account: null,
        server_url: 'https://eac.example:8443',
        auth_mode: 'eac',
      },
    });
    const { bridge, root } = await mountApp(state);
    await flush();

    // Full-window auth shell shown; workspace sidebar hidden.
    const authScreen = root.querySelector<HTMLElement>('[data-testid="auth-screen"]')!;
    expect(authScreen).not.toBeNull();
    expect(authScreen.textContent).toContain('eac.example:8443');
    expect(authScreen.textContent).not.toContain('POST /login');
    expect(root.querySelector<HTMLElement>('[data-shell]')?.hidden).toBe(true);

    submitForm(root, '[data-login-form]');
    expect(root.querySelector('[data-testid="login-error"]')?.textContent).toContain('username');
    expect(bridge.login).not.toHaveBeenCalled();

    setInput(root, '[data-login-username]', 'alice');
    setInput(root, '[data-login-password]', 'secret');
    submitForm(root, '[data-login-form]');
    await flush();

    expect(bridge.login).toHaveBeenCalledWith('alice', 'secret', true, false);
    expect(root.querySelector('[data-testid="flash"]')?.textContent).toContain('Signed in as alice');
  });

  it('surfaces 401 credential failures inline and lets signed-in users switch account or sign out', async () => {
    const unauth = makeState({
      account: {
        authenticated: false,
        configured: true,
        username: null,
        account: null,
        server_url: null,
        auth_mode: null,
      },
    });
    const { root: r1 } = await mountApp(unauth, (b) => {
      b.login.mockRejectedValue({
        code: 'unauthorized',
        message: 'ReedAnyshare credentials were rejected: {"cause":"bad password"}',
        status: 401,
        unauthorized: true,
      });
    });
    setInput(r1, '[data-login-username]', 'alice');
    setInput(r1, '[data-login-password]', 'wrong');
    submitForm(r1, '[data-login-form]');
    await flush();
    expect(r1.querySelector('[data-testid="login-error"]')?.textContent).toContain('Sign-in failed');
    expect(r1.querySelector('[data-testid="login-error"]')?.textContent).not.toContain('{"cause"');

    const { bridge, root } = await mountApp(makeState());
    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    root.querySelector<HTMLButtonElement>('[data-action="login-open"]')?.click();
    expect(root.querySelector('[data-testid="login-overlay"]')).not.toBeNull();
    root.querySelector<HTMLButtonElement>('[data-action="login-close"]')?.click();
    expect(root.querySelector('[data-testid="login-overlay"]')).toBeNull();

    root.querySelector<HTMLButtonElement>('[data-action="logout"]')?.click();
    await flush();
    expect(bridge.logout).toHaveBeenCalledTimes(1);
    expect(root.querySelector('[data-testid="flash"]')?.textContent).toContain('Signed out');
  });

  it('filters by state pills, searches, browses folders, and virtualizes 5000 entries', async () => {
    const entries: CatalogEntry[] = Array.from({ length: 5000 }, (_, i) =>
      entry({
        relative_path: `dir-${String(Math.floor(i / 500)).padStart(2, '0')}/file-${String(i).padStart(4, '0')}.txt`,
        state: i === 2500 ? 'conflict' : 'downloaded',
        size: i + 1,
      }),
    );
    const { panel } = await mountApp(makeState({ entries }));
    const files = panel('files');

    // Root lists 10 folders.
    expect(files.querySelectorAll('[data-testid="folder-row"]').length).toBe(10);

    // Clicking Conflict filter pill filters across all folders to the 1 conflict entry.
    files.querySelector<HTMLButtonElement>('[data-action="filter-state"][data-state-value="conflict"]')?.click();
    expect(files.querySelectorAll('[data-testid="file-row"]').length).toBe(1);
    expect(files.querySelector('[data-file-path="dir-05/file-2500.txt"]')).not.toBeNull();
    expect(files.textContent).toContain('file-2500.txt');
    expect(files.textContent).toContain('dir-05');

    // Clear filters back to folder browsing and open dir-00 (500 files -> bounded virtual window).
    files.querySelector<HTMLButtonElement>('[data-action="clear-filters"]')?.click();
    files.querySelector<HTMLButtonElement>('[data-action="open-folder"][data-folder-path="dir-00"]')?.click();
    const initialRows = files.querySelectorAll('[data-testid="file-row"]').length;
    expect(initialRows).toBeGreaterThan(0);
    expect(initialRows).toBeLessThan(40);

    const scroller = files.querySelector<HTMLElement>('[data-files-scroller]')!;
    scroller.scrollTop = FILE_ROW_HEIGHT * 200;
    scroller.dispatchEvent(new Event('scroll'));
    const midText = files.querySelector('[data-files-inner]')?.textContent ?? '';
    expect(midText).toContain('file-0200.txt');

    // Search miss shows clean empty state.
    setInput(files, '[data-file-search]', 'no-such-file');
    expect(files.querySelector('.empty-title')?.textContent).toContain('No matching files');
  });

  it('notifies gently when revealing an online-only file falls back to its local folder', async () => {
    const { bridge, root, panel } = await mountApp(
      makeState({ entries: [entry({ relative_path: 'cloud.pdf', state: 'online_only' })] }),
      (b) => {
        b.revealInFolder.mockResolvedValue({
          path: '/Users/alice/ReedAnyshare',
          fallback_to_parent: true,
        });
      },
    );
    panel('files').querySelector<HTMLButtonElement>('[data-action="reveal-file"]')?.click();
    await flush();
    expect(bridge.revealInFolder).toHaveBeenCalledWith('cloud.pdf');
    expect(root.querySelector('[data-testid="flash"]')?.textContent).toContain('online only');
  });

  it('resolves conflicts and handles empty and error conflict states', async () => {
    const conflictState = makeState({
      conflicts: [{ relative_path: 'notes/todo.md', head_record_ids: ['head-1', 'head-2'] }],
    });
    const { bridge, root, panel } = await mountApp(conflictState, (b) => {
      b.resolveConflict.mockResolvedValue({
        path: '/Users/alice/ReedAnyshare/notes/todo.md',
        choice: 'keep_both',
        selected_record_id: 'head-2',
        copies: ['/Users/alice/ReedAnyshare/notes/todo.conflict.md'],
        resolved: true,
      });
    });

    root.querySelector<HTMLButtonElement>('#tab-conflicts')?.click();
    const conflicts = panel('conflicts');
    const radio = conflicts.querySelector<HTMLInputElement>('input[value="keep_both"]')!;
    radio.checked = true;
    radio.dispatchEvent(new Event('change', { bubbles: true }));
    conflicts.querySelector<HTMLButtonElement>('[data-action="resolve-conflict"]')?.click();
    await flush();

    expect(bridge.resolveConflict).toHaveBeenCalledWith('notes/todo.md', 'keep_both');
    expect(root.querySelector('[data-testid="flash"]')?.textContent).toContain('1 conflict copy saved');

    // Empty conflicts state.
    const { root: r2, panel: p2 } = await mountApp(makeState({ conflicts: [] }));
    r2.querySelector<HTMLButtonElement>('#tab-conflicts')?.click();
    expect(p2('conflicts').querySelector('.empty-title')?.textContent).toContain('No conflicts');
  });

  it('edits, validates, resets, and saves partial settings updates', async () => {
    const { bridge, root, panel } = await mountApp(makeState());
    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    const settings = panel('settings');

    const saveBtn = settings.querySelector<HTMLButtonElement>('[data-settings-save]')!;
    expect(saveBtn.disabled).toBe(true);

    setInput(settings, '[data-field="catalog_refresh_secs"]', '0');
    expect(settings.querySelector('[data-error-for="catalog_refresh_secs"]')?.textContent).toContain('1 and 86400');
    expect(saveBtn.disabled).toBe(true);

    settings.querySelector<HTMLButtonElement>('[data-action="settings-reset"]')?.click();
    expect(settings.querySelector<HTMLInputElement>('[data-field="catalog_refresh_secs"]')?.value).toBe('30');

    setInput(settings, '[data-field="catalog_refresh_secs"]', '45');
    submitForm(settings, '[data-settings-form]');
    await flush();

    expect(bridge.updateSettings).toHaveBeenCalledWith({ catalog_refresh_secs: 45 });
    expect(settings.querySelector('[data-testid="settings-success"]')?.textContent).toContain('Settings saved');
  });

  it('runs pause/resume, transfer cancel, diagnostics, and degraded read-only guards', async () => {
    const state = makeState({
      transfers: [
        { id: 't-9', path: 'a.bin', direction: 'upload', bytes_done: 100, bytes_total: 200, state: 'active' },
      ],
    });
    const { app, bridge, root, panel } = await mountApp(state);

    root.querySelector<HTMLButtonElement>('[data-testid="sidebar-toggle-pause"]')?.click();
    await flush();
    expect(bridge.pause).toHaveBeenCalledTimes(1);

    root.querySelector<HTMLButtonElement>('#tab-activity')?.click();
    panel('activity').querySelector<HTMLButtonElement>('[data-action="cancel-transfer"]')?.click();
    await flush();
    expect(bridge.cancelTransfer).toHaveBeenCalledWith('t-9');

    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    panel('settings').querySelector<HTMLButtonElement>('[data-action="diagnostics"]')?.click();
    await flush();
    expect(panel('settings').querySelector('[data-testid="diagnostics-result"]')?.textContent).toContain(
      '1/2 checks passing',
    );

    // Push degraded state -> sidebar shows Reconnect, pause is hidden/disabled, files stay readable.
    app.pushState(
      makeState({
        cached: true,
        entries: [entry({ relative_path: 'cached.txt', state: 'downloaded' })],
        conflicts: [{ relative_path: 'cached.txt', head_record_ids: ['h1'] }],
        link: {
          phase: 'degraded',
          reason: 'Core unreachable',
          code: 'core_unavailable',
          retry_attempt: 1,
          next_retry_in_ms: 2000,
          cached: true,
          polling_fallback: false,
          last_synced_at: NOW - 120,
        },
      }),
    );
    expect(app.currentState().link.phase).toBe('degraded');
    expect(root.querySelector('[data-testid="sidebar-reconnect"]')).not.toBeNull();
    root.querySelector<HTMLButtonElement>('#tab-files')?.click();
    expect(panel('files').textContent).toContain('cached.txt');
    expect(panel('files').querySelector('[data-testid="attention-strip"]')?.textContent).toContain('Core unavailable');
  });

  it('handles macOS signed updates, daily auto-check, Windows managed path, and browser preview fallback', async () => {
    let now = NOW;
    const { app, bridge, root, panel } = await mountApp(
      makeState(),
      (b) => {
        b.updateInfo.mockResolvedValue(updateStatus({ current_version: '0.1.0' }));
        b.checkUpdate.mockResolvedValue(
          updateStatus({
            current_version: '0.1.0',
            latest_version: '0.2.0',
            phase: 'available',
            can_install: true,
            message: 'ReedAnyshare 0.2.0 is ready to install.',
            checked_at: NOW,
          }),
        );
        b.installUpdate.mockResolvedValue(
          updateStatus({
            current_version: '0.1.0',
            latest_version: '0.2.0',
            phase: 'restarting',
            can_install: false,
            message: 'Restarting ReedAnyshare…',
            checked_at: NOW,
          }),
        );
      },
      () => now,
    );
    await flush();

    // Auto-check ran once on mount and lit the settings update dot.
    expect(bridge.checkUpdate).toHaveBeenCalledTimes(1);
    expect(root.querySelector<HTMLElement>('[data-update-dot]')?.hidden).toBe(false);

    // Calling checkDueUpdate within 24h does not re-check; after 24h it does.
    await app.checkDueUpdate();
    expect(bridge.checkUpdate).toHaveBeenCalledTimes(1);
    now += 24 * 60 * 60 + 1;
    await app.checkDueUpdate();
    expect(bridge.checkUpdate).toHaveBeenCalledTimes(2);

    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    panel('settings').querySelector<HTMLButtonElement>('[data-testid="update-install-settings"]')?.click();
    await flush();
    expect(bridge.installUpdate).toHaveBeenCalledTimes(1);

    // Browser preview bridge rejects mutations gracefully.
    const preview = browserFallbackBridge();
    await expect(preview.openSyncRoot?.()).rejects.toMatchObject({ code: 'core_unavailable' });
    await expect(preview.revealInFolder?.('a.txt')).rejects.toMatchObject({ code: 'core_unavailable' });
    await expect(preview.installUpdate()).rejects.toMatchObject({ code: 'update_unsupported' });
  });

  it('never traps user on login while connecting or offline, closes login immediately on success, and supports modal close/backdrop', async () => {
    // 1. Connecting with unauthenticated initial state stays in workspace rather than blocking login.
    const { app, root } = await mountApp(
      makeState({
        link: { ...makeState().link, phase: 'connecting' },
        account: { authenticated: false, configured: true, username: null, account: null, server_url: null, auth_mode: null },
      }),
    );
    await flush();
    expect(root.querySelector('[data-testid="auth-screen"]')).toBeNull();
    expect(root.querySelector<HTMLElement>('[data-shell]')?.hidden).toBe(false);

    // 2. When link becomes online & unauthenticated, auth screen appears; on login success it closes immediately even before refresh returns.
    let resolveRefresh!: (state: GuiState) => void;
    const { bridge: b2, root: r2 } = await mountApp(
      makeState({
        account: { authenticated: false, configured: true, username: null, account: null, server_url: null, auth_mode: null },
      }),
      (b) => {
        b.refresh.mockImplementation(
          () =>
            new Promise<GuiState>((resolve) => {
              resolveRefresh = resolve;
            }),
        );
      },
    );
    await flush();
    expect(r2.querySelector('[data-testid="auth-screen"]')).not.toBeNull();
    setInput(r2, '[data-login-username]', 'alice');
    setInput(r2, '[data-login-password]', 'pw');
    submitForm(r2, '[data-login-form]');
    await flush();

    // Auth screen closed immediately without waiting for refresh() promise!
    expect(b2.login).toHaveBeenCalledTimes(1);
    expect(r2.querySelector('[data-testid="auth-screen"]')).toBeNull();
    expect(r2.querySelector<HTMLElement>('[data-shell]')?.hidden).toBe(false);
    resolveRefresh(makeState());
    await flush();

    // 3. Switch-account modal can be closed via top-right close button or backdrop click.
    r2.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    r2.querySelector<HTMLButtonElement>('[data-action="login-open"]')?.click();
    expect(r2.querySelector('[data-testid="login-overlay"]')).not.toBeNull();
    r2.querySelector<HTMLButtonElement>('[data-testid="login-close"]')?.click();
    expect(r2.querySelector('[data-testid="login-overlay"]')).toBeNull();

    r2.querySelector<HTMLButtonElement>('[data-action="login-open"]')?.click();
    r2.querySelector<HTMLElement>('[data-testid="login-overlay"]')?.click();
    expect(r2.querySelector('[data-testid="login-overlay"]')).toBeNull();

    // 4. Incoming SSE authenticated=true auto-closes switch-account modal.
    app.pushState(makeState({ account: { ...makeState().account, authenticated: true } }));
  });

  it('filters resolved errors in Chinese UI, aligns sidebar status with actionable issues, and renders folder names', async () => {
    window.localStorage.setItem(LANGUAGE_PREFERENCE_KEY, 'zh-CN');
    setActiveLanguage('zh-CN');
    const state = makeState({
      last_synced_at: NOW - 57,
      entries: [entry({ relative_path: 'Projects/design.pdf', state: 'downloaded' })],
      recent_errors: [
        { code: 'unauthorized', message: 'ReedAnyshare credentials were rejected', timestamp: NOW - 3600 },
        { code: 'validation_failed', message: 'gateway timed out', timestamp: NOW - 10800 },
        { code: 'tls_pin_failed', message: 'TLS certificate pin mismatch', timestamp: NOW - 10 },
      ],
    });
    const { app, root, panel } = await mountApp(state);
    await flush();

    // Folder row displays folder name inside .folder-open and CSS doesn't squeeze it.
    const folderRow = panel('files').querySelector('[data-testid="folder-row"]');
    expect(folderRow?.querySelector('.folder-name')?.textContent).toBe('Projects');

    // Sidebar status & account dock remain visible across every tab.
    for (const tab of ['files', 'activity', 'conflicts', 'settings']) {
      root.querySelector<HTMLButtonElement>(`#tab-${tab}`)?.click();
      expect(root.querySelector('[data-testid="sidebar-status"]')).not.toBeNull();
      expect(root.querySelector('[data-testid="sidebar-account"]')?.textContent).toContain('alice');
    }

    // Because tls_pin_failed occurred AFTER last_synced_at, sidebar warns "1 项同步异常" (not "已是最新")!
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('1 项同步异常');
    expect(root.querySelector('[data-testid="nav-activity"] .nav-badge')?.textContent).toBe('1');

    root.querySelector<HTMLButtonElement>('#tab-activity')?.click();
    const activity = panel('activity');
    const actionableCard = activity.querySelector('[data-testid="recent-errors-card"]')!;
    expect(actionableCard.textContent).toContain('需要处理');
    expect(actionableCard.textContent).toContain('证书安全');
    expect(actionableCard.textContent).toContain('服务器 TLS 证书校验未通过');
    expect(actionableCard.textContent).not.toContain('unauthorized');
    expect(activity.querySelector('[data-testid="resolved-errors"]')?.textContent).toContain('已恢复的历史记录（2）');
    expect(activity.querySelector('[data-testid="resolved-errors"]')?.textContent).toContain('请求超时');
    expect(activity.querySelector('[data-testid="activity-baseline"]')?.textContent).toContain('目录已同步');

    // Dismissing the actionable error clears the alert card, clears the badge, and flips sidebar to "已是最新".
    activity.querySelector<HTMLButtonElement>('[data-action="dismiss-recent-error"]')?.click();
    expect(activity.querySelector('[data-testid="recent-errors-card"]')).toBeNull();
    expect(root.querySelector<HTMLElement>('[data-testid="nav-activity"] .nav-badge')?.hidden).toBe(true);
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('已是最新');

    // Even if an old 3-hour timeout exists alone with a recent sync, sidebar stays "已是最新" with 0 red alerts.
    app.pushState(
      makeState({
        last_synced_at: NOW - 57,
        recent_errors: [{ code: 'validation_failed', message: 'gateway timed out', timestamp: NOW - 10800 }],
      }),
    );
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('已是最新');
    expect(activity.querySelector('[data-testid="recent-errors-card"]')).toBeNull();
  });

  it('walks ADR-0012 onboarding: notice, server TOFU/system trust, rememberPassword login, and 4-state root wizard', async () => {
    let currentOnboarding: OnboardingState = makeOnboardingState({
      notice_accepted_version: 0,
      server_url: '',
      server_configured: false,
      tls_pinned: false,
      tls_fingerprint_sha256: null,
      tls_san_entries: [],
      authenticated: false,
      username: '',
      remote_root_configured: false,
      remote_root_docid: null,
    });
    const probeResults: Record<string, SyncRootProbeResult> = {
      'gns://lib-1:ReedAnyshare-Sync': {
        status: 'missing',
        suggested_name: 'ReedAnyshare-Sync',
      },
      'gns://lib-1:EmptyFolder': {
        status: 'empty_or_whitelisted',
        docid: 'gns://empty-1',
        name: 'EmptyFolder',
        has_notice: true,
        has_manifest: false,
      },
      'gns://lib-1:ExistingFolder': {
        status: 'existing_cache',
        docid: 'gns://existing-1',
        name: 'ExistingFolder',
        record_count: 14,
        suggested_alternate_name: 'ExistingFolder-2',
        manifest: { created_at: '2026-12-28T10:00:00Z', schema_version: 1 },
      },
      'gns://lib-1:BusyFolder': {
        status: 'invalid_non_empty',
        docid: 'gns://busy-1',
        name: 'BusyFolder',
        reason: 'Directory contains user documents.',
      },
    };
    const libraries: RemoteFolderEntry[] = [{ name: 'My Docs', docid: 'gns://lib-1' }];
    const children: RemoteFolderEntry[] = [{ name: 'Team Space', docid: 'gns://folder-2' }];

    const unauthState = makeState({
      account: {
        authenticated: false,
        configured: false,
        username: null,
        account: null,
        server_url: null,
        auth_mode: 'eac',
      },
    });

    const onboardingState = vi.fn(async () => currentOnboarding);
    const ackNotice = vi.fn(async (version: number) => {
      currentOnboarding = { ...currentOnboarding, notice_accepted_version: version };
      return { notice_accepted_version: version };
    });
    const serverProbe = vi.fn(
      async (): Promise<ServerProbeResult> => ({
        status: 'tofu_required',
        connect_url: 'https://as.example.edu:443',
        sha256_fingerprint: '11'.repeat(32),
        san_entries: ['as.example.edu', '10.0.0.2'],
        not_before: '2026-01-01',
        not_after: '2027-01-01',
      }),
    );
    const serverTrust = vi.fn(async (serverUrl: string, expectedSha256: string) => {
      currentOnboarding = {
        ...currentOnboarding,
        server_url: serverUrl,
        server_configured: true,
        tls_pinned: true,
        tls_fingerprint_sha256: expectedSha256,
        tls_san_entries: ['as.example.edu'],
      };
      return { ok: true };
    });
    const onboardingLibraries = vi.fn(async () => libraries);
    const onboardingChildren = vi.fn(async () => children);
    const onboardingProbeRoot = vi.fn(async (parentDocid: string, name = 'ReedAnyshare-Sync') => {
      return (
        probeResults[`${parentDocid}:${name}`] ?? {
          status: 'missing',
          suggested_name: name,
        }
      );
    });
    const onboardingProbeRootByDocid = vi.fn(
      async (docid: string): Promise<SyncRootProbeResult> => ({
        status: 'empty_or_whitelisted',
        docid,
        name: 'ManualRoot',
      }),
    );
    const onboardingBindByDocid = vi.fn(async (docid: string) => {
      currentOnboarding = {
        ...currentOnboarding,
        remote_root_configured: true,
        remote_root_docid: docid,
      };
      return { docid };
    });
    const onboardingCreateRoot = vi.fn(async (_parentDocid: string, name = 'ReedAnyshare-Sync') => {
      currentOnboarding = {
        ...currentOnboarding,
        remote_root_configured: true,
        remote_root_docid: `gns://created/${name}`,
      };
      return { docid: `gns://created/${name}`, name };
    });
    const serverCertificate = vi.fn(
      async (): Promise<ServerCertificateInfo> => ({
        pinned: true,
        server_url: currentOnboarding.server_url,
        sha256_fingerprint: currentOnboarding.tls_fingerprint_sha256 ?? '',
        san_entries: currentOnboarding.tls_san_entries,
      }),
    );

    const { bridge, root } = await mountApp(unauthState, (b) => {
      b.onboardingState = onboardingState;
      b.ackNotice = ackNotice;
      b.serverProbe = serverProbe;
      b.serverTrust = serverTrust;
      b.serverCertificate = serverCertificate;
      b.onboardingLibraries = onboardingLibraries;
      b.onboardingChildren = onboardingChildren;
      b.onboardingProbeRoot = onboardingProbeRoot;
      b.onboardingProbeRootByDocid = onboardingProbeRootByDocid;
      b.onboardingBindByDocid = onboardingBindByDocid;
      b.onboardingCreateRoot = onboardingCreateRoot;
      b.login = vi.fn(async (username) => {
        currentOnboarding = { ...currentOnboarding, authenticated: true, username };
        return { authenticated: true, username };
      });
      b.refresh = vi.fn(async () =>
        makeState({
          account: {
            authenticated: currentOnboarding.authenticated,
            configured: currentOnboarding.server_configured,
            username: currentOnboarding.username || null,
            account: currentOnboarding.username || null,
            server_url: currentOnboarding.server_url || null,
            auth_mode: 'eac',
          },
        }),
      );
      b.getState = b.refresh;
    });
    await flush();

    // Step 1: First-run Notice blocks Continue until checked.
    expect(root.querySelector('[data-onboarding-step="notice"]')).not.toBeNull();
    const contBtn = root.querySelector<HTMLButtonElement>('[data-testid="notice-continue"]')!;
    expect(contBtn.disabled).toBe(true);
    const noticeBox = root.querySelector<HTMLInputElement>('[data-testid="notice-checkbox"]')!;
    noticeBox.checked = true;
    noticeBox.dispatchEvent(new Event('change', { bubbles: true }));
    expect(root.querySelector<HTMLButtonElement>('[data-testid="notice-continue"]')!.disabled).toBe(
      false,
    );
    root.querySelector<HTMLButtonElement>('[data-testid="notice-continue"]')!.click();
    await flush();
    expect(ackNotice).toHaveBeenCalledWith(1);

    // Step 2: Server probe + TOFU trust dialog.
    expect(root.querySelector('[data-onboarding-step="server"]')).not.toBeNull();
    setInput(root, '[data-testid="server-url-input"]', 'https://as.example.edu:443');
    submitForm(root, '[data-server-form]');
    await flush();
    expect(serverProbe).toHaveBeenCalledWith('https://as.example.edu:443');
    expect(root.querySelector('[data-testid="tofu-dialog"]')).not.toBeNull();
    expect(root.querySelector('[data-testid="tofu-fingerprint"]')?.textContent).toContain(
      '11'.repeat(32),
    );
    root.querySelector<HTMLButtonElement>('[data-testid="tofu-trust"]')!.click();
    await flush();
    expect(serverTrust).toHaveBeenCalledWith('https://as.example.edu:443', '11'.repeat(32), false);

    // Step 3: Login hides verify-sync-root when remote_root_configured=false and passes rememberPassword.
    expect(root.querySelector('[data-onboarding-step="login"]')).not.toBeNull();
    expect(root.querySelector('[data-login-probe]')).toBeNull();
    setInput(root, '[data-login-username]', 'alice');
    setInput(root, '[data-login-password]', 'secret');
    const rememberBox = root.querySelector<HTMLInputElement>('[data-testid="login-remember"]')!;
    rememberBox.checked = true;
    rememberBox.dispatchEvent(new Event('change', { bubbles: true }));
    submitForm(root, '[data-login-form]');
    await flush();
    await flush();
    expect(bridge.login).toHaveBeenCalledWith('alice', 'secret', false, true);

    // Step 4: Dedicated Sync Root wizard loads libraries and supports all 4 states + advanced docid.
    expect(root.querySelector('[data-onboarding-step="sync-root"]')).not.toBeNull();
    expect(onboardingLibraries).toHaveBeenCalledTimes(1);
    root.querySelector<HTMLButtonElement>('[data-action="root-wizard-select"]')?.click();

    // State 4: invalid_non_empty -> hard reject, only Back to edit.
    setInput(root, '[data-testid="root-wizard-name"]', 'BusyFolder');
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-probe"]')?.click();
    await flush();
    expect(
      root.querySelector('[data-testid="root-wizard-state"]')?.getAttribute('data-state'),
    ).toBe('invalid_non_empty');
    expect(root.querySelector('[data-testid="root-wizard-use"]')).toBeNull();
    expect(root.querySelector('[data-testid="root-wizard-reuse"]')).toBeNull();
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-back"]')?.click();
    expect(root.querySelector('[data-testid="root-wizard-state"]')).toBeNull();

    // State 3: existing_cache -> displays manifest + Reuse or Create <name>-2.
    setInput(root, '[data-testid="root-wizard-name"]', 'ExistingFolder');
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-probe"]')?.click();
    await flush();
    expect(
      root.querySelector('[data-testid="root-wizard-state"]')?.getAttribute('data-state'),
    ).toBe('existing_cache');
    expect(root.querySelector('[data-testid="root-wizard-manifest-records"]')?.textContent).toBe('14');
    expect(root.querySelector('[data-testid="root-wizard-alternate"]')?.textContent).toContain(
      'ExistingFolder-2',
    );

    // Test navigating child folder & up, plus Advanced docid probe.
    root.querySelector<HTMLButtonElement>('[data-action="root-wizard-enter"]')?.click();
    await flush();
    expect(onboardingChildren).toHaveBeenCalledWith('gns://lib-1');
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-up"]')?.click();
    await flush();
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-advanced-toggle"]')?.click();
    setInput(root, '[data-testid="root-wizard-advanced-docid"]', 'gns://manual-1');
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-advanced-submit"]')?.click();
    await flush();
    expect(onboardingProbeRootByDocid).toHaveBeenCalledWith('gns://manual-1');
    expect(
      root.querySelector('[data-testid="root-wizard-state"]')?.getAttribute('data-state'),
    ).toBe('empty_or_whitelisted');

    // Bind existing empty_or_whitelisted completes onboarding and enters main Files workspace!
    root.querySelector<HTMLButtonElement>('[data-testid="root-wizard-use"]')?.click();
    await flush();
    expect(onboardingBindByDocid).toHaveBeenCalledWith('gns://manual-1', 'use_empty');
    expect(root.querySelector('[data-testid="auth-screen"]')).toBeNull();
    expect(root.querySelector<HTMLElement>('[data-shell]')?.hidden).toBe(false);

    // Settings permanently offers certificate fingerprint & data notice modals.
    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    root.querySelector<HTMLButtonElement>('[data-testid="settings-view-certificate"]')?.click();
    await flush();
    expect(serverCertificate).toHaveBeenCalledTimes(1);
    expect(root.querySelector('[data-testid="certificate-fingerprint"]')?.textContent).toContain(
      '11'.repeat(32),
    );
    root.querySelector<HTMLButtonElement>('[data-action="certificate-close"]')?.click();
    expect(root.querySelector('[data-testid="certificate-dialog"]')).toBeNull();

    root.querySelector<HTMLButtonElement>('[data-testid="settings-view-notice"]')?.click();
    expect(root.querySelector('[data-testid="notice-modal"]')).not.toBeNull();
    root.querySelector<HTMLButtonElement>('[data-action="notice-close"]')?.click();
    expect(root.querySelector('[data-testid="notice-modal"]')).toBeNull();
  });

  it('handles TLS pin-changed dialog and trusted_by_system auto-trust', async () => {
    let pinCleared = false;
    let trustedSystemUrl = '';
    const state = makeState({
      account: {
        authenticated: false,
        configured: true,
        username: 'alice',
        account: 'alice',
        server_url: 'https://as.example.edu:443',
        auth_mode: 'eac',
      },
    });
    const onboardingState = vi.fn(async () =>
      makeOnboardingState({
        server_url: trustedSystemUrl
          ? 'https://192.0.2.10:43443'
          : 'https://as.example.edu:443',
        connect_to_host: trustedSystemUrl ? '198.51.100.12' : null,
        server_configured: !pinCleared || trustedSystemUrl !== '',
        authenticated: false,
        tls_fingerprint_sha256: 'aa'.repeat(32),
        pin_changed_error: pinCleared
          ? null
          : { code: 'tls_pin_changed', message: 'Pinned TLS certificate changed' },
      }),
    );
    const serverProbe = vi.fn(
      async (url: string): Promise<ServerProbeResult> =>
        url.includes('198.51.100.12')
          ? {
              status: 'trusted_by_system',
              sha256_fingerprint: 'dd'.repeat(32),
              san_entries: ['192.0.2.10'],
            }
          : url.includes('tofu-new.example')
            ? {
                status: 'tofu_required',
                connect_url: 'https://tofu-new.example:8443',
                sha256_fingerprint: 'ee'.repeat(32),
                san_entries: ['tofu-new.example'],
              }
            : {
                status: 'tofu_required',
                sha256_fingerprint: 'bb'.repeat(32),
                san_entries: ['as.example.edu'],
              },
    );
    const serverTrust = vi.fn(async (url: string) => {
      pinCleared = true;
      trustedSystemUrl = url;
      return { ok: true };
    });

    const { bridge, root } = await mountApp(state, (b) => {
      b.onboardingState = onboardingState;
      b.serverProbe = serverProbe;
      b.serverTrust = serverTrust;
      b.refresh = vi.fn(async () =>
        makeState({
          account: {
            authenticated: false,
            configured: true,
            username: 'alice',
            account: 'alice',
            server_url: trustedSystemUrl ? 'https://192.0.2.10:43443' : 'https://as.example.edu:443',
            auth_mode: 'eac',
          },
        }),
      );
    });
    await flush();

    // Pin changed dialog opens automatically with old fingerprint and disabled update button until probed.
    expect(root.querySelector('[data-testid="pin-changed-dialog"]')).not.toBeNull();
    expect(root.querySelector('[data-testid="pin-old-fp"]')?.textContent).toContain('aa'.repeat(32));
    expect(root.querySelector<HTMLButtonElement>('[data-testid="pin-changed-update"]')!.disabled).toBe(
      true,
    );

    root.querySelector<HTMLButtonElement>('[data-action="pin-changed-probe"]')?.click();
    await flush();
    expect(root.querySelector('[data-testid="pin-new-fp"]')?.textContent).toContain('bb'.repeat(32));
    root.querySelector<HTMLButtonElement>('[data-testid="pin-changed-update"]')!.click();
    await flush();
    expect(serverTrust).toHaveBeenCalledWith('https://as.example.edu:443', 'bb'.repeat(32), true);
    expect(root.querySelector('[data-testid="pin-changed-dialog"]')).toBeNull();

    // Switching to a NAT system-trusted server passes updateExisting=true, refreshes snapshot, and renders NAT dial IP.
    root.querySelector<HTMLButtonElement>('[data-testid="change-server-btn"]')?.click();
    setInput(root, '[data-testid="server-url-input"]', 'https://198.51.100.12:43443');
    submitForm(root, '[data-server-form]');
    await flush();
    expect(serverTrust).toHaveBeenCalledWith('https://198.51.100.12:43443', 'dd'.repeat(32), true);
    expect(bridge.refresh).toHaveBeenCalled();
    expect(root.querySelector('[data-testid="tofu-dialog"]')).toBeNull();
    expect(root.querySelector('[data-onboarding-step="login"]')).not.toBeNull();
    expect(root.querySelector('.auth-host-pill')?.textContent).toContain('198.51.100.12:43443');
    expect(root.querySelector('.auth-host-pill')?.getAttribute('title')).toBe('SAN: 192.0.2.10:43443');

    // Explicitly switching via TOFU dialog also passes updateExisting=true instead of hitting 409.
    root.querySelector<HTMLButtonElement>('[data-testid="change-server-btn"]')?.click();
    setInput(root, '[data-testid="server-url-input"]', 'https://tofu-new.example:8443');
    submitForm(root, '[data-server-form]');
    await flush();
    expect(root.querySelector('[data-testid="tofu-dialog"]')).not.toBeNull();
    root.querySelector<HTMLButtonElement>('[data-testid="tofu-trust"]')!.click();
    await flush();
    expect(serverTrust).toHaveBeenCalledWith('https://tofu-new.example:8443', 'ee'.repeat(32), true);
  });

  it('invokes Tauri IPC commands with camelCase argument keys matching #[tauri::command]', async () => {
    const invoke = vi.fn(async () => ({}));
    vi.doMock('@tauri-apps/api/core', () => ({ invoke }));
    const tauri = createTauriBridge();

    await tauri.login('alice', 'pw', false, true);
    await tauri.serverProbe!('https://as.example.edu:443');
    await tauri.serverTrust!('https://as.example.edu:443', 'cc'.repeat(32), true);
    await tauri.onboardingChildren!('gns://lib-1');
    await tauri.onboardingProbeRoot!('gns://lib-1', 'ReedAnyshare-Sync');
    await tauri.onboardingBindByDocid!('gns://root-1', 'reuse');
    await tauri.onboardingCreateRoot!('gns://lib-1', 'ReedAnyshare-Sync');
    await tauri.resolveConflict('docs/a.txt', 'keep_both');
    await tauri.revealInFolder!('docs/a.txt');

    expect(invoke).toHaveBeenCalledWith('gui_login', {
      username: 'alice',
      password: 'pw',
      probeRoot: false,
      rememberPassword: true,
    });
    expect(invoke).toHaveBeenCalledWith('gui_server_probe', {
      serverUrl: 'https://as.example.edu:443',
    });
    expect(invoke).toHaveBeenCalledWith('gui_server_trust', {
      serverUrl: 'https://as.example.edu:443',
      expectedSha256: 'cc'.repeat(32),
      updateExisting: true,
    });
    expect(invoke).toHaveBeenCalledWith('gui_onboarding_children', {
      parentDocid: 'gns://lib-1',
    });
    expect(invoke).toHaveBeenCalledWith('gui_onboarding_probe_root', {
      parentDocid: 'gns://lib-1',
      name: 'ReedAnyshare-Sync',
    });
    expect(invoke).toHaveBeenCalledWith('gui_onboarding_bind_by_docid', {
      docid: 'gns://root-1',
      expectedMode: 'reuse',
    });
    expect(invoke).toHaveBeenCalledWith('gui_onboarding_create_root', {
      parentDocid: 'gns://lib-1',
      name: 'ReedAnyshare-Sync',
    });
    expect(invoke).toHaveBeenCalledWith('gui_resolve_conflict', {
      relativePath: 'docs/a.txt',
      choice: 'keep_both',
    });
    expect(invoke).toHaveBeenCalledWith('gui_reveal_in_folder', {
      relativePath: 'docs/a.txt',
    });
    vi.doUnmock('@tauri-apps/api/core');
  });

  it('shows first-run notice when onboarding fetch initially fails before core link is online', async () => {
    let onboardingCalls = 0;
    const freshOnboarding = makeOnboardingState({
      notice_accepted_version: 0,
      current_notice_version: 1,
      server_configured: false,
      authenticated: false,
      remote_root_configured: false,
    });
    const connectingState = makeState({
      link: { ...makeState().link, phase: 'connecting' },
      account: { ...makeState().account, authenticated: false, configured: false },
    });
    const onlineState = makeState({
      link: { ...makeState().link, phase: 'online' },
      account: { ...makeState().account, authenticated: false, configured: false },
    });

    const { bridge, root } = await mountApp(connectingState, (b) => {
      b.onboardingState = vi.fn(async () => {
        onboardingCalls += 1;
        if (onboardingCalls === 1) throw new Error('core link is still connecting');
        return freshOnboarding;
      });
    });
    await flush();
    // Initial fetch failed while connecting: no onboarding modal yet.
    expect(root.querySelector('[data-onboarding-step="notice"]')).toBeNull();

    bridge.push?.(onlineState);
    await flush();
    expect(onboardingCalls).toBeGreaterThanOrEqual(2);
    expect(root.querySelector('[data-onboarding-step="notice"]')).not.toBeNull();
    expect(
      root.querySelector<HTMLButtonElement>('[data-testid="notice-continue"]')?.disabled,
    ).toBe(true);
  });
});
