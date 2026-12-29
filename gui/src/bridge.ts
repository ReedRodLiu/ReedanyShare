// Bridge between the webview and the Tauri backend (contract v1 GUI commands
// exposed in src-tauri/src/lib.rs). Every business action goes through the
// core via the engine; the frontend keeps only ephemeral view state.

import type {
  CommandError,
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
} from './types';
import type { LanguageChoice } from './i18n';
import { normalizeState } from './state';

export interface CoreBridge {
  getState(): Promise<GuiState>;
  refresh(): Promise<GuiState>;
  reconnect(): Promise<GuiState>;
  login(
    username: string,
    password: string,
    probeRoot: boolean,
    rememberPassword?: boolean,
  ): Promise<LoginResult>;
  logout(): Promise<unknown>;
  onboardingState?(): Promise<OnboardingState>;
  ackNotice?(version: number): Promise<unknown>;
  serverProbe?(serverUrl: string): Promise<ServerProbeResult>;
  serverTrust?(serverUrl: string, expectedSha256: string, updateExisting?: boolean): Promise<unknown>;
  serverCertificate?(): Promise<ServerCertificateInfo>;
  onboardingLibraries?(): Promise<RemoteFolderEntry[]>;
  onboardingChildren?(parentDocid: string): Promise<RemoteFolderEntry[]>;
  onboardingProbeRoot?(parentDocid: string, name?: string): Promise<SyncRootProbeResult>;
  onboardingProbeRootByDocid?(docid: string): Promise<SyncRootProbeResult>;
  onboardingBindByDocid?(docid: string, expectedMode?: string): Promise<unknown>;
  onboardingCreateRoot?(parentDocid: string, name?: string): Promise<unknown>;
  resolveConflict(relative_path: string, choice: ResolveChoice): Promise<ResolveResult>;
  updateSettings(update: SettingsUpdate): Promise<Settings>;
  pause(): Promise<unknown>;
  resume(): Promise<unknown>;
  cancelTransfer(id: string): Promise<unknown>;
  diagnostics(): Promise<Diagnostics>;
  /** Platform/version info for the signed-update card (no network). */
  updateInfo(): Promise<UpdateStatus>;
  /** Checks the signed update feed; resolves to an `unavailable` status when offline. */
  checkUpdate(): Promise<UpdateStatus>;
  /** Stops core, installs the signed update and restarts the app when supported. */
  installUpdate(): Promise<UpdateStatus>;
  /** Subscribes to pushed state projections; resolves to an unsubscribe fn. */
  onState(handler: (state: GuiState) => void): Promise<() => void>;
  /** Mirrors the presentation language to the native tray menu (Tauri only). */
  setLanguage?(choice: LanguageChoice): Promise<void>;
  /** Opens the local sync root directory in Finder / Explorer (read-only). */
  openSyncRoot?(): Promise<RevealResult>;
  /** Reveals a catalog file or its nearest local folder in Finder / Explorer. */
  revealInFolder?(relativePath: string): Promise<RevealResult>;
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function normalizeError(error: unknown): CommandError {
  if (error && typeof error === 'object') {
    const record = error as Record<string, unknown>;
    const code = typeof record.code === 'string' ? record.code : 'error';
    const message =
      typeof record.message === 'string'
        ? record.message
        : typeof record.error === 'string'
          ? record.error
          : 'The core rejected the request.';
    const status = typeof record.status === 'number' ? record.status : null;
    const unauthorized = record.unauthorized === true || status === 401;
    return { code, message, status, unauthorized };
  }
  if (typeof error === 'string' && error.trim() !== '') {
    return { code: 'error', message: error };
  }
  return { code: 'error', message: 'Unexpected error while talking to the core.' };
}

function offlineState(reason: string): GuiState {
  return normalizeState({
    link: {
      phase: 'degraded',
      reason,
      code: 'shell_unavailable',
      retry_attempt: 0,
      next_retry_in_ms: null,
      cached: false,
      polling_fallback: false,
      last_synced_at: null,
    },
  });
}

function fallbackUpdateStatus(checked = false): UpdateStatus {
  return {
    current_version: '0.0.0',
    latest_version: null,
    platform: 'other',
    platform_managed: false,
    phase: 'unavailable',
    can_install: false,
    message: checked
      ? 'Could not check for updates: the desktop bridge is unavailable in the browser preview.'
      : 'Updates are managed by the packaged ReedAnyshare app.',
    error: checked ? 'browser_preview' : null,
    checked_at: null,
  };
}

function unavailable(): Promise<never> {
  return Promise.reject({
    code: 'core_unavailable',
    message: 'The ReedAnyshare desktop shell is not attached. Start the app with Tauri.',
  } satisfies CommandError);
}

/** Browser-preview bridge (plain `npm run dev`): no core access. */
export function browserFallbackBridge(): CoreBridge {
  const state = offlineState(
    'Desktop bridge unavailable — launch the desktop app (Tauri shell) to connect to anyshare-core.',
  );
  return {
    getState: async () => state,
    refresh: async () => state,
    reconnect: async () => state,
    login: unavailable,
    logout: unavailable,
    onboardingState: unavailable,
    ackNotice: unavailable,
    serverProbe: unavailable,
    serverTrust: unavailable,
    serverCertificate: unavailable,
    onboardingLibraries: unavailable,
    onboardingChildren: unavailable,
    onboardingProbeRoot: unavailable,
    onboardingProbeRootByDocid: unavailable,
    onboardingBindByDocid: unavailable,
    onboardingCreateRoot: unavailable,
    resolveConflict: unavailable,
    updateSettings: unavailable,
    pause: unavailable,
    resume: unavailable,
    cancelTransfer: unavailable,
    diagnostics: unavailable,
    updateInfo: async () => fallbackUpdateStatus(),
    checkUpdate: async () => fallbackUpdateStatus(true),
    installUpdate: async () =>
      Promise.reject({
        code: 'update_unsupported',
        message: 'Updates are unavailable in the browser preview. Launch the packaged ReedAnyshare app.',
      } satisfies CommandError),
    onState: async () => () => undefined,
    setLanguage: async () => undefined,
    openSyncRoot: unavailable,
    revealInFolder: unavailable,
  };
}

/** Real Tauri bridge: uses only `core:default` IPC + our own `gui://state` event. */
export function createTauriBridge(): CoreBridge {
  // Imported lazily so the browser fallback and unit tests never require the
  // Tauri IPC globals.
  const load = async () => await import('@tauri-apps/api/core');
  const loadEvent = async () => await import('@tauri-apps/api/event');
  return {
    getState: async () => normalizeState(await (await load()).invoke('gui_get_state')),
    refresh: async () => normalizeState(await (await load()).invoke('gui_refresh')),
    reconnect: async () => normalizeState(await (await load()).invoke('gui_reconnect')),
    login: async (username, password, probeRoot, rememberPassword) =>
      await (await load()).invoke<LoginResult>('gui_login', {
        username,
        password,
        probeRoot,
        rememberPassword: rememberPassword ?? false,
      }),
    logout: async () => await (await load()).invoke('gui_logout'),
    onboardingState: async () =>
      await (await load()).invoke<OnboardingState>('gui_onboarding_state'),
    ackNotice: async (version) =>
      await (await load()).invoke('gui_onboarding_ack_notice', { version }),
    serverProbe: async (serverUrl) =>
      await (await load()).invoke<ServerProbeResult>('gui_server_probe', { serverUrl }),
    serverTrust: async (serverUrl, expectedSha256, updateExisting) =>
      await (await load()).invoke('gui_server_trust', {
        serverUrl,
        expectedSha256,
        updateExisting: updateExisting ?? false,
      }),
    serverCertificate: async () =>
      await (await load()).invoke<ServerCertificateInfo>('gui_server_certificate'),
    onboardingLibraries: async () =>
      await (await load()).invoke<RemoteFolderEntry[]>('gui_onboarding_libraries'),
    onboardingChildren: async (parentDocid) =>
      await (await load()).invoke<RemoteFolderEntry[]>('gui_onboarding_children', {
        parentDocid,
      }),
    onboardingProbeRoot: async (parentDocid, name) =>
      await (await load()).invoke<SyncRootProbeResult>('gui_onboarding_probe_root', {
        parentDocid,
        name: name ?? 'ReedAnyshare-Sync',
      }),
    onboardingProbeRootByDocid: async (docid) =>
      await (await load()).invoke<SyncRootProbeResult>('gui_onboarding_probe_root_by_docid', {
        docid,
      }),
    onboardingBindByDocid: async (docid, expectedMode) =>
      await (await load()).invoke('gui_onboarding_bind_by_docid', {
        docid,
        expectedMode: expectedMode ?? 'use_empty',
      }),
    onboardingCreateRoot: async (parentDocid, name) =>
      await (await load()).invoke('gui_onboarding_create_root', {
        parentDocid,
        name: name ?? 'ReedAnyshare-Sync',
      }),
    resolveConflict: async (relative_path, choice) =>
      await (await load()).invoke<ResolveResult>('gui_resolve_conflict', {
        relativePath: relative_path,
        choice,
      }),
    updateSettings: async (update) =>
      await (await load()).invoke<Settings>('gui_update_settings', { update }),
    pause: async () => await (await load()).invoke('gui_pause'),
    resume: async () => await (await load()).invoke('gui_resume'),
    cancelTransfer: async (id) => await (await load()).invoke('gui_cancel_transfer', { id }),
    diagnostics: async () => await (await load()).invoke<Diagnostics>('gui_diagnostics'),
    updateInfo: async () => await (await load()).invoke<UpdateStatus>('gui_update_info'),
    checkUpdate: async () => await (await load()).invoke<UpdateStatus>('gui_update_check'),
    installUpdate: async () => await (await load()).invoke<UpdateStatus>('gui_update_install'),
    setLanguage: async (choice) =>
      await (await load()).invoke('gui_set_language', { choice }),
    openSyncRoot: async () => await (await load()).invoke<RevealResult>('gui_open_sync_root'),
    revealInFolder: async (relativePath) =>
      await (await load()).invoke<RevealResult>('gui_reveal_in_folder', { relativePath }),
    onState: async (handler) => {
      const { listen } = await loadEvent();
      return await listen<GuiState>('gui://state', (event) => handler(normalizeState(event.payload)));
    },
  };
}

export function createBridge(): CoreBridge {
  return isTauriRuntime() ? createTauriBridge() : browserFallbackBridge();
}
