// GUI shell coordinator: mounts the Auth/Onboarding shell or the 4-tab
// workspace (Files / Activity / Conflicts / Settings), handles keyboard
// shortcuts and user actions, and projects `GuiState` without storing business
// truth locally.

import type { CoreBridge } from './bridge';
import { normalizeError } from './bridge';
import {
  activeLanguage,
  languageOptions,
  readLanguageChoice,
  resolveLanguage,
  saveLanguageChoice,
  setActiveLanguage,
  t,
  type LanguageChoice,
} from './i18n';
import { icon, type IconName } from './icons';
import {
  compactStatusSummary,
  accountLabel,
  buildSettingsUpdate,
  classifyRecentErrors,
  describeError,
  displayServerUrl,
  errorKey,
  localizeErrorMessage,
  loginValidation,
  normalizeState,
  pathSegments,
  resolveChoiceLabel,
  serverHostLabel,
  settingsDraftFrom,
  FILE_ROW_HEIGHT,
  type SettingsDraft,
  type SettingsField,
  type Tone,
} from './state';
import type {
  CommandError,
  GuiState,
  OnboardingState,
  RemoteFolderEntry,
  ResolveChoice,
  Settings,
  UpdateStatus,
} from './types';
import { renderActivity } from './views/activity';
import { renderAuthScreen } from './views/auth';
import { renderConflicts } from './views/conflicts';
import { normalizeTargetDir, renderFileRows, renderFilesView } from './views/files';
import {
  renderNoticeStep,
  renderOnboardingModals,
  renderRootWizardStep,
  renderServerStep,
} from './views/onboarding';
import { renderSettings } from './views/settings';
import {
  esc,
  isEditingWithin,
  TABS,
  tPlural,
  type Ephemeral,
  type OnboardingStep,
  type RenderContext,
  type TabId,
} from './views/shared';

export { TABS, type TabId };

/** Daily automatic update check interval (seconds) for self-managed (macOS) builds. */
export const UPDATE_CHECK_INTERVAL_SECS = 24 * 60 * 60;
const UPDATE_LAST_CHECK_KEY = 'anyshare.update.lastCheckAt';

const TAB_TITLES: Record<TabId, string> = {
  files: 'Files',
  activity: 'Activity',
  conflicts: 'Conflicts',
  settings: 'Settings',
};

const TAB_ICONS: Record<TabId, IconName> = {
  files: 'folder',
  activity: 'activity',
  conflicts: 'alert-triangle',
  settings: 'settings',
};

export interface GuiAppOptions {
  bridge: CoreBridge;
  /** Injectable clock (epoch seconds) for deterministic watermark tests. */
  now?: () => number;
}

function draftMatchesSettings(draft: SettingsDraft, settings: Settings): boolean {
  return (
    draft.sync_root === settings.sync_root &&
    draft.autostart === settings.autostart &&
    draft.catalog_refresh_secs === String(settings.catalog_refresh_secs)
  );
}

export class GuiApp {
  private readonly root: HTMLElement;
  private readonly options: GuiAppOptions;
  private readonly now: () => number;
  private state: GuiState;
  private ephemeral: Ephemeral;
  private unsubscribe: (() => void) | null = null;
  private tickTimer: ReturnType<typeof setInterval> | null = null;
  private flashTimer: ReturnType<typeof setTimeout> | null = null;
  private focusOutTimer: ReturnType<typeof setTimeout> | null = null;
  private mounted = false;
  private destroyed = false;
  private readonly lastHtml = new Map<string, string>();

  constructor(root: HTMLElement, options: GuiAppOptions) {
    this.root = root;
    this.options = options;
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
    this.state = normalizeState(null);
    const language = readLanguageChoice();
    setActiveLanguage(resolveLanguage(language));
    this.ephemeral = {
      tab: 'files',
      fileFilters: { query: '', state: 'all', sort: 'path' },
      currentDir: '',
      selectedFilePath: null,
      fileScrollTop: 0,
      fileViewportHeight: 480,
      loginOpen: false,
      loginUsername: '',
      loginPassword: '',
      loginProbeRoot: true,
      loginRememberPassword: false,
      loginBusy: false,
      loginError: null,
      onboarding: null,
      onboardingLoading: false,
      forceServerStep: false,
      noticeChecked: false,
      noticeBusy: false,
      noticeError: null,
      noticeModalOpen: false,
      serverUrlInput: '',
      serverProbeBusy: false,
      serverProbeError: null,
      serverProbeResult: null,
      tofuDialog: null,
      tofuBusy: false,
      tofuError: null,
      certificateDialogOpen: false,
      certificateInfo: null,
      fingerprintCopied: false,
      rootWizardLoading: false,
      rootWizardBusy: false,
      rootWizardEntries: null,
      rootWizardBreadcrumb: [],
      rootWizardSelectedParentDocid: null,
      rootWizardSelectedParentName: null,
      rootWizardName: 'ReedAnyshare-Sync',
      rootWizardProbe: null,
      rootWizardError: null,
      rootWizardAdvanced: false,
      rootWizardAdvancedDocid: '',
      conflictSelections: {},
      conflictBusy: null,
      conflictError: null,
      settingsOriginal: null,
      settingsDraft: null,
      settingsSaving: false,
      settingsMessage: null,
      settingsError: null,
      language,
      diagnostics: null,
      diagnosticsError: null,
      diagnosticsBusy: false,
      update: null,
      updateChecking: false,
      updateInstalling: false,
      updateError: null,
      autoCheckRunning: false,
      busy: false,
      actionError: null,
      dismissedErrorKeys: new Set<string>(),
      flash: null,
    };
  }

  async mount(): Promise<void> {
    if (this.mounted || this.destroyed) return;
    this.mounted = true;
    this.ensureShell();
    this.root.addEventListener('click', this.onClick);
    this.root.addEventListener('input', this.onInput);
    this.root.addEventListener('change', this.onChange);
    this.root.addEventListener('submit', this.onSubmit);
    this.root.addEventListener('keydown', this.onKeyDown);
    this.root.addEventListener('scroll', this.onScroll, true);
    this.root.addEventListener('focusout', this.onFocusOut);
    this.render();

    this.tickTimer = setInterval(() => {
      if (!this.destroyed) {
        this.render();
        void this.maybeAutoCheckUpdate();
      }
    }, 15_000);

    try {
      this.unsubscribe = await this.options.bridge.onState((pushed) => {
        if (this.destroyed) return;
        this.applyIncomingState(pushed);
        // The first snapshot can arrive before the core link is online, so the
        // initial onboarding fetch may fail. Recover as soon as the link comes
        // online; otherwise notice/server/root steps are skipped on first run.
        if (
          this.ephemeral.onboarding === null &&
          !this.ephemeral.onboardingLoading &&
          this.state.link.phase === 'online'
        ) {
          void this.refreshOnboarding();
        }
        this.render();
      });
    } catch {
      // Snapshot polling / initial pull below still populates state.
    }

    try {
      const initial = await this.options.bridge.getState();
      if (!this.destroyed) {
        this.applyIncomingState(initial);
        await this.refreshOnboarding();
        this.render();
      }
    } catch (error) {
      if (!this.destroyed) {
        this.ephemeral.actionError = describeError(normalizeError(error));
        this.render();
      }
    }

    try {
      const update = await this.options.bridge.updateInfo();
      if (!this.destroyed) {
        this.ephemeral.update = update;
        this.render();
        void this.maybeAutoCheckUpdate();
      }
    } catch {
      // Unsupported/mocked bridges leave update as null.
    }

    try {
      await this.options.bridge.setLanguage?.(this.ephemeral.language);
    } catch {
      // Browser preview / mocked bridges need no native tray sync.
    }
  }

  /** Current active tab identifier. */
  activeTab(): TabId {
    return this.ephemeral.tab;
  }

  /** Latest normalized state projection held by the shell. */
  currentState(): GuiState {
    return this.state;
  }

  /** Applies an external state payload (useful for deterministic unit tests). */
  pushState(raw: unknown): void {
    if (this.destroyed) return;
    this.applyIncomingState(raw);
    this.render();
  }

  /** Runs the daily macOS auto-check if due. */
  async checkDueUpdate(): Promise<void> {
    await this.maybeAutoCheckUpdate();
  }

  unmount(): void {
    this.destroyed = true;
    if (this.tickTimer !== null) clearInterval(this.tickTimer);
    if (this.flashTimer !== null) clearTimeout(this.flashTimer);
    if (this.focusOutTimer !== null) clearTimeout(this.focusOutTimer);
    this.tickTimer = null;
    this.flashTimer = null;
    this.focusOutTimer = null;
    if (this.unsubscribe) {
      try {
        this.unsubscribe();
      } catch {
        // Ignore teardown errors.
      }
      this.unsubscribe = null;
    }
    this.root.removeEventListener('click', this.onClick);
    this.root.removeEventListener('input', this.onInput);
    this.root.removeEventListener('change', this.onChange);
    this.root.removeEventListener('submit', this.onSubmit);
    this.root.removeEventListener('keydown', this.onKeyDown);
    this.root.removeEventListener('scroll', this.onScroll, true);
    this.root.removeEventListener('focusout', this.onFocusOut);
    this.root.innerHTML = '';
    this.lastHtml.clear();
  }

  // -------------------------------------------------------------------------
  // Event delegation

  private readonly onClick = (event: Event): void => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const control = target.closest<HTMLElement>('[data-action]');
    if (!control) return;
    const action = control.dataset.action;

    if (action === 'reveal-file') {
      event.stopPropagation();
      const path = control.dataset.path ?? '';
      if (path) void this.revealInFolder(path);
      return;
    }

    switch (action) {
      case 'tab': {
        const tab = control.dataset.tab as TabId | undefined;
        if (tab) this.setTab(tab);
        break;
      }
      case 'go-conflicts':
        this.setTab('conflicts');
        break;
      case 'go-activity':
        this.setTab('activity');
        break;
      case 'go-diagnostics':
      case 'go-account':
        this.setTab('settings');
        break;
      case 'refresh':
        void this.refresh();
        break;
      case 'reconnect':
        void this.reconnect();
        break;
      case 'toggle-pause':
        void this.togglePause();
        break;
      case 'logout':
        void this.logout();
        break;
      case 'login-open':
        this.ephemeral.loginOpen = true;
        this.ephemeral.loginError = null;
        this.render();
        break;
      case 'login-close':
        this.ephemeral.loginOpen = false;
        this.ephemeral.loginPassword = '';
        this.ephemeral.loginError = null;
        this.render();
        break;
      case 'login-backdrop':
        if (event.target === control) {
          this.ephemeral.loginOpen = false;
          this.ephemeral.loginPassword = '';
          this.ephemeral.loginError = null;
          this.render();
        }
        break;
      case 'dismiss-recent-error': {
        const key = control.dataset.errorKey ?? '';
        if (key !== '') {
          this.ephemeral.dismissedErrorKeys.add(key);
          this.render();
        }
        break;
      }
      case 'dismiss-all-errors': {
        const { actionable } = classifyRecentErrors(
          this.state,
          this.ephemeral.dismissedErrorKeys,
        );
        for (const err of actionable) {
          this.ephemeral.dismissedErrorKeys.add(errorKey(err));
        }
        this.setFlash(t('Cleared previous errors.'), 'info');
        this.render();
        break;
      }
      case 'cancel-transfer':
        void this.cancelTransfer(control.dataset.id ?? '');
        break;
      case 'resolve-conflict':
        void this.resolveConflict(control.dataset.path ?? '');
        break;
      case 'diagnostics':
        void this.runDiagnostics();
        break;
      case 'settings-reset':
        this.resetSettingsDraft();
        break;
      case 'open-folder':
        this.openFolder(control.dataset.folderPath ?? '');
        break;
      case 'folder-up':
        this.openParentFolder();
        break;
      case 'select-file': {
        const path = control.dataset.path ?? '';
        if (path !== '') {
          this.ephemeral.selectedFilePath =
            this.ephemeral.selectedFilePath === path ? null : path;
          this.render();
        }
        break;
      }
      case 'close-inspector':
        this.ephemeral.selectedFilePath = null;
        this.render();
        break;
      case 'filter-state': {
        const value = control.dataset.stateValue;
        if (value) {
          this.ephemeral.fileFilters.state = value as Ephemeral['fileFilters']['state'];
          this.applyFileFilterChange();
        }
        break;
      }
      case 'clear-search':
        this.ephemeral.fileFilters.query = '';
        this.applyFileFilterChange();
        break;
      case 'clear-filters':
        this.ephemeral.fileFilters = { query: '', state: 'all', sort: 'path' };
        this.applyFileFilterChange();
        break;
      case 'open-sync-root':
        void this.openSyncRoot();
        break;
      case 'copy-text': {
        const value = control.dataset.copyValue ?? '';
        if (value) void this.copyText(value);
        break;
      }
      case 'update-check':
        void this.checkForUpdates(true);
        break;
      case 'update-install':
        void this.installUpdate();
        break;
      case 'dismiss-error':
        this.ephemeral.actionError = null;
        this.render();
        break;
      case 'notice-ack':
        void this.ackNotice();
        break;
      case 'show-notice':
        this.ephemeral.noticeModalOpen = true;
        this.render();
        break;
      case 'notice-close':
        this.ephemeral.noticeModalOpen = false;
        this.render();
        break;
      case 'notice-backdrop':
        if (event.target === control) {
          this.ephemeral.noticeModalOpen = false;
          this.render();
        }
        break;
      case 'server-probe':
        void this.probeServer();
        break;
      case 'onboarding-change-server':
        this.ephemeral.forceServerStep = true;
        this.ephemeral.serverProbeError = null;
        {
          const currentDisplay = displayServerUrl(
            this.ephemeral.onboarding,
            this.state.account.server_url,
          );
          if (currentDisplay) {
            this.ephemeral.serverUrlInput = currentDisplay;
          }
        }
        this.render();
        break;
      case 'onboarding-back-to-login':
        this.ephemeral.forceServerStep = false;
        this.ephemeral.serverProbeError = null;
        this.render();
        break;
      case 'tofu-cancel':
        this.ephemeral.tofuDialog = null;
        this.ephemeral.tofuError = null;
        this.ephemeral.fingerprintCopied = false;
        this.render();
        break;
      case 'tofu-trust':
        void this.confirmTofu(false);
        break;
      case 'pin-changed-keep':
        this.ephemeral.tofuDialog = null;
        this.ephemeral.tofuError = null;
        this.render();
        break;
      case 'pin-changed-update':
        void this.confirmTofu(true);
        break;
      case 'pin-changed-probe':
        void this.probeForPinChange();
        break;
      case 'copy-fingerprint':
        void this.copyFingerprint();
        break;
      case 'show-certificate':
        void this.showCertificate();
        break;
      case 'certificate-close':
        this.ephemeral.certificateDialogOpen = false;
        this.ephemeral.fingerprintCopied = false;
        this.render();
        break;
      case 'certificate-backdrop':
        if (event.target === control) {
          this.ephemeral.certificateDialogOpen = false;
          this.ephemeral.fingerprintCopied = false;
          this.render();
        }
        break;
      case 'root-wizard-select': {
        const idx = Number(control.dataset.index ?? -1);
        const item = this.ephemeral.rootWizardEntries?.[idx];
        if (item) {
          this.ephemeral.rootWizardSelectedParentDocid = item.docid;
          this.ephemeral.rootWizardSelectedParentName = item.name;
          this.ephemeral.rootWizardProbe = null;
          this.ephemeral.rootWizardError = null;
          this.render();
        }
        break;
      }
      case 'root-wizard-enter': {
        const idx = Number(control.dataset.index ?? -1);
        const item = this.ephemeral.rootWizardEntries?.[idx];
        if (item) void this.enterRootWizardFolder(item);
        break;
      }
      case 'root-wizard-up':
        void this.goRootWizardUp();
        break;
      case 'root-wizard-probe':
        void this.probeRootWizard();
        break;
      case 'root-wizard-advanced-toggle':
        this.ephemeral.rootWizardAdvanced = !this.ephemeral.rootWizardAdvanced;
        this.ephemeral.rootWizardError = null;
        this.render();
        break;
      case 'root-wizard-advanced-submit':
        void this.probeRootWizardByDocid();
        break;
      case 'root-wizard-create':
        void this.createRootWizard();
        break;
      case 'root-wizard-use':
        void this.bindRootWizard('use_empty');
        break;
      case 'root-wizard-reuse':
        void this.bindRootWizard('reuse');
        break;
      case 'root-wizard-alternate': {
        const baseName = this.ephemeral.rootWizardName.trim() || 'ReedAnyshare-Sync';
        const suggested =
          this.ephemeral.rootWizardProbe?.suggested_alternate_name ?? `${baseName}-2`;
        void this.createRootWizard(suggested);
        break;
      }
      case 'root-wizard-back':
        this.ephemeral.rootWizardProbe = null;
        this.ephemeral.rootWizardError = null;
        this.render();
        break;
    }
  };

  private readonly onInput = (event: Event): void => {
    const target = event.target;
    if (!(target instanceof HTMLElement)) return;

    if (target.matches('[data-file-search]') && target instanceof HTMLInputElement) {
      this.ephemeral.fileFilters.query = target.value;
      this.ephemeral.fileScrollTop = 0;
      const panel = this.panel('files');
      const scroller = panel.querySelector<HTMLElement>('[data-files-scroller]');
      if (scroller) scroller.scrollTop = 0;
      const kbd = panel.querySelector<HTMLElement>('[data-search-kbd]');
      const clearBtn = panel.querySelector<HTMLButtonElement>('[data-action="clear-search"]');
      const hasQuery = target.value.trim() !== '';
      if (kbd) kbd.hidden = hasQuery;
      if (clearBtn) clearBtn.hidden = !hasQuery;
      renderFileRows(panel, this.context(), this.lastHtml);
      return;
    }
    if (target.matches('[data-login-username]') && target instanceof HTMLInputElement) {
      this.ephemeral.loginUsername = target.value;
      return;
    }
    if (target.matches('[data-login-password]') && target instanceof HTMLInputElement) {
      this.ephemeral.loginPassword = target.value;
      return;
    }
    if (target.matches('[data-server-url-input]') && target instanceof HTMLInputElement) {
      this.ephemeral.serverUrlInput = target.value;
      this.ephemeral.serverProbeError = null;
      const submit = this.root.querySelector<HTMLButtonElement>('[data-action="server-probe"]');
      if (submit) submit.disabled = this.ephemeral.serverProbeBusy || target.value.trim() === '';
      return;
    }
    if (target.matches('[data-root-wizard-name]') && target instanceof HTMLInputElement) {
      this.ephemeral.rootWizardName = target.value;
      return;
    }
    if (target.matches('[data-root-wizard-advanced-docid]') && target instanceof HTMLInputElement) {
      this.ephemeral.rootWizardAdvancedDocid = target.value;
      const submit = this.root.querySelector<HTMLButtonElement>(
        '[data-action="root-wizard-advanced-submit"]',
      );
      if (submit) submit.disabled = this.ephemeral.rootWizardBusy || target.value.trim() === '';
      return;
    }
    if (target.matches('[data-settings-input]') && target instanceof HTMLInputElement) {
      this.updateSettingsDraftFromInput(target);
    }
  };

  private readonly onChange = (event: Event): void => {
    const target = event.target;
    if (!(target instanceof HTMLElement)) return;

    if (target.matches('[data-file-sort]') && target instanceof HTMLSelectElement) {
      this.ephemeral.fileFilters.sort = target.value as Ephemeral['fileFilters']['sort'];
      this.applyFileFilterChange();
      return;
    }
    if (target.matches('[data-login-probe]') && target instanceof HTMLInputElement) {
      this.ephemeral.loginProbeRoot = target.checked;
      return;
    }
    if (target.matches('[data-login-remember]') && target instanceof HTMLInputElement) {
      this.ephemeral.loginRememberPassword = target.checked;
      return;
    }
    if (target.matches('[data-notice-checkbox]') && target instanceof HTMLInputElement) {
      this.ephemeral.noticeChecked = target.checked;
      this.ephemeral.noticeError = null;
      this.render();
      return;
    }
    if (target.matches('[data-conflict-choice]') && target instanceof HTMLInputElement) {
      const path = target.dataset.path ?? '';
      if (path !== '') {
        this.ephemeral.conflictSelections[path] = target.value as ResolveChoice;
        this.syncConflictButtons();
      }
      return;
    }
    if (target.matches('[data-settings-input]') && target instanceof HTMLInputElement) {
      this.updateSettingsDraftFromInput(target);
      return;
    }
    if (target.matches('[data-language-select]') && target instanceof HTMLSelectElement) {
      this.applyLanguageChoice(target.value as LanguageChoice);
    }
  };

  private readonly onSubmit = (event: Event): void => {
    const target = event.target;
    if (!(target instanceof HTMLFormElement)) return;
    event.preventDefault();
    if (target.matches('[data-login-form]')) {
      void this.submitLogin();
      return;
    }
    if (target.matches('[data-server-form]')) {
      void this.probeServer();
      return;
    }
    if (target.matches('[data-settings-form]')) {
      void this.submitSettings();
    }
  };

  private readonly onKeyDown = (event: KeyboardEvent): void => {
    const target = event.target;
    const key = event.key;
    const mod = event.metaKey || event.ctrlKey;
    const onboardingActive = this.activeOnboardingStep() !== null;

    if (mod && !event.altKey && !event.shiftKey) {
      if (key.toLowerCase() === 'k' && !onboardingActive) {
        event.preventDefault();
        this.setTab('files');
        this.root.querySelector<HTMLInputElement>('[data-file-search]')?.focus();
        return;
      }
      const idx = ['1', '2', '3', '4'].indexOf(key);
      if (idx >= 0 && !onboardingActive) {
        event.preventDefault();
        this.setTab(TABS[idx]);
        return;
      }
    }

    if (key === 'Escape') {
      if (this.ephemeral.noticeModalOpen) {
        event.preventDefault();
        this.ephemeral.noticeModalOpen = false;
        this.render();
        return;
      }
      if (this.ephemeral.certificateDialogOpen) {
        event.preventDefault();
        this.ephemeral.certificateDialogOpen = false;
        this.ephemeral.fingerprintCopied = false;
        this.render();
        return;
      }
      if (this.ephemeral.tofuDialog?.kind === 'tofu') {
        event.preventDefault();
        this.ephemeral.tofuDialog = null;
        this.ephemeral.tofuError = null;
        this.ephemeral.fingerprintCopied = false;
        this.render();
        return;
      }
      if (this.ephemeral.loginOpen) {
        event.preventDefault();
        this.ephemeral.loginOpen = false;
        this.ephemeral.loginPassword = '';
        this.ephemeral.loginError = null;
        this.render();
        return;
      }
      if (this.ephemeral.tab === 'files' && this.ephemeral.selectedFilePath !== null) {
        event.preventDefault();
        this.ephemeral.selectedFilePath = null;
        this.render();
        return;
      }
      if (this.ephemeral.tab === 'files' && this.ephemeral.fileFilters.query !== '') {
        event.preventDefault();
        this.ephemeral.fileFilters.query = '';
        this.applyFileFilterChange();
        return;
      }
    }

    if (!(target instanceof HTMLElement)) return;

    const isTextControl = ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName);
    if (
      key === 'Backspace' &&
      !isTextControl &&
      !onboardingActive &&
      this.ephemeral.tab === 'files' &&
      this.ephemeral.currentDir !== '' &&
      this.ephemeral.fileFilters.query.trim() === '' &&
      this.ephemeral.fileFilters.state === 'all'
    ) {
      event.preventDefault();
      this.openParentFolder();
      return;
    }

    const tabButton = target.closest<HTMLButtonElement>('[role="tab"]');
    if (tabButton) {
      const index = TABS.indexOf((tabButton.dataset.tab as TabId) ?? 'files');
      if (index < 0) return;
      let next = -1;
      if (key === 'ArrowDown' || key === 'ArrowRight') next = (index + 1) % TABS.length;
      else if (key === 'ArrowUp' || key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length;
      else if (key === 'Home') next = 0;
      else if (key === 'End') next = TABS.length - 1;
      if (next >= 0) {
        event.preventDefault();
        const nextTab = TABS[next];
        this.setTab(nextTab);
        this.root.querySelector<HTMLButtonElement>(`#tab-${nextTab}`)?.focus();
      }
      return;
    }

    const scroller = target.closest<HTMLElement>('[data-files-scroller]');
    if (scroller && target === scroller) {
      const viewport = scroller.clientHeight > 0 ? scroller.clientHeight : this.ephemeral.fileViewportHeight;
      const page = Math.max(FILE_ROW_HEIGHT, viewport - FILE_ROW_HEIGHT);
      let next: number | null = null;
      if (key === 'ArrowDown') next = scroller.scrollTop + FILE_ROW_HEIGHT;
      else if (key === 'ArrowUp') next = scroller.scrollTop - FILE_ROW_HEIGHT;
      else if (key === 'PageDown') next = scroller.scrollTop + page;
      else if (key === 'PageUp') next = scroller.scrollTop - page;
      else if (key === 'Home') next = 0;
      else if (key === 'End') next = scroller.scrollHeight;
      if (next !== null) {
        event.preventDefault();
        scroller.scrollTop = Math.max(0, next);
        this.ephemeral.fileScrollTop = scroller.scrollTop;
        renderFileRows(this.panel('files'), this.context(), this.lastHtml);
      }
    }
  };

  private readonly onScroll = (event: Event): void => {
    const target = event.target;
    if (!(target instanceof HTMLElement) || !target.matches('[data-files-scroller]')) return;
    this.ephemeral.fileScrollTop = target.scrollTop;
    renderFileRows(this.panel('files'), this.context(), this.lastHtml);
  };

  private readonly onFocusOut = (): void => {
    if (this.focusOutTimer !== null) clearTimeout(this.focusOutTimer);
    this.focusOutTimer = setTimeout(() => {
      this.focusOutTimer = null;
      if (this.destroyed || !this.mounted) return;
      const active = document.activeElement;
      const preserving =
        active instanceof HTMLElement &&
        active.closest('[data-preserve]') !== null &&
        ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
      if (!preserving) this.render();
    }, 0);
  };

  // -------------------------------------------------------------------------
  // Shell & rendering

  private context(): RenderContext {
    return {
      state: this.state,
      ephemeral: this.ephemeral,
      now: this.now(),
      online: this.state.link.phase === 'online',
    };
  }

  private panel(tab: TabId): HTMLElement {
    return this.root.querySelector<HTMLElement>(`[data-panel="${tab}"]`) as HTMLElement;
  }

  private slot(name: string): HTMLElement | null {
    return this.root.querySelector<HTMLElement>(`[data-slot="${name}"]`);
  }

  private ensureShell(): void {
    if (this.root.querySelector('[data-app-root]')) return;
    this.root.innerHTML = `
      <div class="gui-root" data-app-root>
        <div data-slot="auth-root" hidden></div>
        <div class="app" data-shell>
          <aside class="sidebar">
            <div class="brand">
              <span class="brand-picture" aria-hidden="true">
                <img class="brand-mark brand-mark--light" src="/app-icon-light.png" alt="" />
                <img class="brand-mark brand-mark--dark" src="/app-icon-dark.png" alt="" />
              </span>
              <span class="brand-name">ReedAnyshare</span>
            </div>
            <nav class="nav" role="tablist" aria-label="${esc(t('Sections'))}" aria-orientation="vertical">
              ${TABS.map(
                (id) => `<button type="button" class="nav-item" role="tab" id="tab-${id}" aria-controls="panel-${id}" aria-selected="false" tabindex="-1" data-action="tab" data-tab="${id}" data-testid="nav-${id}">
                  <span class="nav-icon">${icon(TAB_ICONS[id])}</span>
                  <span class="nav-label">${t(TAB_TITLES[id])}</span>
                  ${id === 'activity' || id === 'conflicts' ? `<span class="nav-badge" data-badge="${id}" hidden></span>` : ''}
                  ${id === 'settings' ? `<span class="nav-dot" data-update-dot hidden aria-hidden="true"></span>` : ''}
                </button>`,
              ).join('')}
            </nav>
            <div class="sidebar-footer" data-slot="sidebar-status"></div>
          </aside>
          <main class="main">
            ${TABS.map(
              (id) => `<section class="panel" id="panel-${id}" data-panel="${id}" role="tabpanel" aria-labelledby="tab-${id}" tabindex="0" hidden></section>`,
            ).join('')}
          </main>
        </div>
        <div data-slot="modal"></div>
        <div data-slot="modals"></div>
        <div data-slot="toast" class="toast-slot" aria-live="polite"></div>
      </div>`;
  }

  private applyLanguageChoice(choice: LanguageChoice): void {
    this.ephemeral.language = choice;
    saveLanguageChoice(choice);
    const resolved = resolveLanguage(choice);
    setActiveLanguage(resolved);
    this.updateShellChromeText();
    this.lastHtml.clear();
    this.render();
    void this.options.bridge.setLanguage?.(choice).catch(() => undefined);
  }

  private updateShellChromeText(): void {
    const nav = this.root.querySelector<HTMLElement>('.nav');
    if (nav) nav.setAttribute('aria-label', t('Sections'));
    for (const id of TABS) {
      const label = this.root.querySelector<HTMLElement>(`#tab-${id} .nav-label`);
      if (label) label.textContent = t(TAB_TITLES[id]);
    }
    const filesPanel = this.panel('files');
    if (filesPanel) {
      filesPanel.innerHTML = '';
      this.lastHtml.delete('panel:files');
    }
  }

  private writeSlot(name: string, html: string): void {
    const element = this.slot(name);
    if (!element) return;
    const key = `slot:${name}`;
    if (this.lastHtml.get(key) === html) return;
    this.lastHtml.set(key, html);
    element.innerHTML = html;
  }

  private writePanel(tab: TabId, html: string): void {
    const panel = this.panel(tab);
    const key = `panel:${tab}`;
    if (this.lastHtml.get(key) === html) return;
    if (isEditingWithin(panel)) return;
    this.lastHtml.set(key, html);
    panel.innerHTML = html;
  }

  private clearPanel(tab: TabId): void {
    const panel = this.panel(tab);
    panel.innerHTML = '';
    panel.hidden = true;
    this.lastHtml.delete(`panel:${tab}`);
    if (tab === 'files') {
      this.lastHtml.delete('slot:files-breadcrumb');
      this.lastHtml.delete('slot:files-attention');
      this.lastHtml.delete('slot:files-pills');
      this.lastHtml.delete('slot:files-summary');
      this.lastHtml.delete('slot:files-inspector');
    }
  }

  private syncDraft(): void {
    const settings = this.state.settings;
    if (!settings) {
      if (this.ephemeral.settingsDraft !== null) {
        this.ephemeral.settingsDraft = null;
        this.ephemeral.settingsOriginal = null;
      }
      return;
    }
    if (this.ephemeral.settingsDraft === null || this.ephemeral.settingsOriginal === null) {
      this.ephemeral.settingsOriginal = { ...settings };
      this.ephemeral.settingsDraft = settingsDraftFrom(settings);
      return;
    }
    const original = this.ephemeral.settingsOriginal;
    const changedUnderneath =
      original.sync_root !== settings.sync_root ||
      original.autostart !== settings.autostart ||
      original.catalog_refresh_secs !== settings.catalog_refresh_secs;
    if (changedUnderneath && draftMatchesSettings(this.ephemeral.settingsDraft, original)) {
      this.ephemeral.settingsOriginal = { ...settings };
      this.ephemeral.settingsDraft = settingsDraftFrom(settings);
    }
  }

  private setTab(tab: TabId): void {
    if (!TABS.includes(tab) || this.ephemeral.tab === tab) return;
    this.ephemeral.tab = tab;
    for (const id of TABS) {
      if (id !== tab) this.clearPanel(id);
    }
    this.render();
  }

  private blurEditing(): void {
    const active = document.activeElement;
    if (
      active instanceof HTMLElement &&
      this.root.contains(active) &&
      ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)
    ) {
      active.blur();
    }
  }

  private setFlash(text: string, tone: Tone): void {
    this.ephemeral.flash = { text, tone };
    if (this.flashTimer !== null) clearTimeout(this.flashTimer);
    this.flashTimer = setTimeout(() => {
      this.flashTimer = null;
      if (this.destroyed) return;
      this.ephemeral.flash = null;
      this.render();
    }, 4500);
  }

  private renderSidebarDock(ctx: RenderContext): string {
    const { state, ephemeral, now, online } = ctx;
    const summary = compactStatusSummary(state, now, ephemeral.dismissedErrorKeys);
    const degraded = state.link.phase === 'degraded';
    const account = state.account;
    const name = accountLabel(account);
    const host = serverHostLabel(account.server_url);
    const initials = (name.trim().charAt(0) || 'R').toUpperCase();

    const controls = degraded
      ? `<button type="button" class="btn btn--icon btn--small" data-action="reconnect" data-testid="sidebar-reconnect" title="${esc(t('Reconnect'))}" aria-label="${esc(t('Reconnect'))}" ${ephemeral.busy ? 'disabled' : ''}>${icon('refresh')}</button>`
      : `<button type="button" class="btn btn--icon btn--small" data-action="toggle-pause" data-testid="sidebar-toggle-pause" title="${esc(state.paused ? t('Resume sync') : t('Pause sync'))}" aria-label="${esc(state.paused ? t('Resume sync') : t('Pause sync'))}" ${ephemeral.busy || !online ? 'disabled' : ''}>${icon(state.paused ? 'play' : 'pause')}</button>
         <button type="button" class="btn btn--icon btn--small" data-action="refresh" data-testid="sidebar-refresh" title="${esc(t('Refresh'))}" aria-label="${esc(t('Refresh'))}" ${ephemeral.busy ? 'disabled' : ''}>${icon('refresh')}</button>`;

    return `
      <div class="status-dock" data-testid="sidebar-status">
        <div class="status-dock-top">
          <span class="dot dot--${summary.tone} ${summary.syncing ? 'dot--pulse' : ''}" aria-hidden="true"></span>
          <div class="status-dock-copy">
            <div class="status-dock-label">${esc(summary.label)}</div>
            <div class="status-dock-sub muted small">${esc(summary.sublabel)}</div>
          </div>
        </div>
        <div class="status-dock-actions">${controls}</div>
      </div>
      <button type="button" class="account-dock" data-action="go-account" data-testid="sidebar-account" title="${esc(t('Account & settings'))}">
        <span class="avatar avatar--sm" aria-hidden="true">${esc(initials)}</span>
        <span class="account-dock-copy">
          <span class="account-dock-name">${esc(name)}</span>
          ${host ? `<span class="account-dock-host muted small">${esc(host)}</span>` : ''}
        </span>
      </button>`;
  }

  private renderToast(): string {
    const items: string[] = [];
    if (this.ephemeral.actionError) {
      items.push(
        `<div class="toast toast--danger" role="alert" data-testid="action-error">
          <span>${esc(this.ephemeral.actionError)}</span>
          <button type="button" class="btn btn--ghost btn--small" data-action="dismiss-error" aria-label="${esc(t('Dismiss error'))}">${icon('x')}</button>
        </div>`,
      );
    }
    if (this.ephemeral.flash) {
      items.push(
        `<div class="toast toast--${this.ephemeral.flash.tone}" role="status" data-testid="flash">
          <span>${esc(this.ephemeral.flash.text)}</span>
        </div>`,
      );
    }
    return items.join('');
  }

  private applyIncomingState(raw: unknown): void {
    const wasAuthenticated = this.state.account.authenticated;
    const next = normalizeState(raw);
    this.state = next;
    if (!wasAuthenticated && next.account.authenticated) {
      this.ephemeral.loginOpen = false;
      this.ephemeral.loginError = null;
      this.ephemeral.loginPassword = '';
    }
  }

  private activeOnboardingStep(): OnboardingStep | null {
    if (this.state.link.phase !== 'online') return null;
    const o = this.ephemeral.onboarding;
    if (o) {
      if (o.notice_accepted_version < o.current_notice_version) return 'notice';
      if (this.ephemeral.forceServerStep || !o.server_configured) return 'server';
      if (!this.state.account.authenticated) return 'login';
      if (o.remote_root_configured === false) return 'sync-root';
      return null;
    }
    return !this.state.account.authenticated ? 'login' : null;
  }

  private render(): void {
    if (this.destroyed || !this.root.querySelector('[data-app-root]')) return;
    this.syncDraft();
    const ctx = this.context();
    const shell = this.root.querySelector<HTMLElement>('[data-shell]');
    const authRoot = this.slot('auth-root');

    // Toast and onboarding/info modals stay available over both shells.
    this.writeSlot('toast', this.renderToast());
    const onboardingModalsSlot = this.slot('modals');
    if (onboardingModalsSlot && !isEditingWithin(onboardingModalsSlot)) {
      this.writeSlot('modals', renderOnboardingModals(ctx));
    }

    const step = this.activeOnboardingStep();
    if (step !== null) {
      if (shell) shell.hidden = true;
      if (authRoot) {
        authRoot.hidden = false;
        if (!isEditingWithin(authRoot)) {
          const stepHtml =
            step === 'notice'
              ? renderNoticeStep(ctx)
              : step === 'server'
                ? renderServerStep(ctx)
                : step === 'sync-root'
                  ? renderRootWizardStep(ctx)
                  : renderAuthScreen(ctx, 'full');
          this.writeSlot('auth-root', stepHtml);
        }
      }
      this.writeSlot('modal', '');
      return;
    }

    if (authRoot) {
      authRoot.hidden = true;
      this.writeSlot('auth-root', '');
    }
    if (shell) shell.hidden = false;

    const modalSlot = this.slot('modal');
    if (this.ephemeral.loginOpen) {
      if (modalSlot && !isEditingWithin(modalSlot)) {
        this.writeSlot('modal', renderAuthScreen(ctx, 'modal'));
      }
    } else {
      this.writeSlot('modal', '');
    }

    const { actionable } = classifyRecentErrors(this.state, this.ephemeral.dismissedErrorKeys);

    // Navigation state + contextual badges.
    for (const tab of TABS) {
      const button = this.root.querySelector<HTMLButtonElement>(`#tab-${tab}`);
      if (!button) continue;
      const selected = tab === this.ephemeral.tab;
      button.setAttribute('aria-selected', selected ? 'true' : 'false');
      button.tabIndex = selected ? 0 : -1;
      button.classList.toggle('nav-item--active', selected);

      const badge = button.querySelector<HTMLElement>('[data-badge]');
      if (badge) {
        if (tab === 'activity') {
          const total = this.state.transfers.length + actionable.length;
          badge.hidden = total === 0;
          badge.textContent = String(total);
          badge.className =
            actionable.length > 0
              ? 'nav-badge nav-badge--danger'
              : 'nav-badge nav-badge--progress';
        } else if (tab === 'conflicts') {
          const total = this.state.conflicts.length;
          badge.hidden = total === 0;
          badge.textContent = String(total);
          badge.className = 'nav-badge nav-badge--danger';
        }
      }
      const dot = button.querySelector<HTMLElement>('[data-update-dot]');
      if (dot) {
        dot.hidden = this.ephemeral.update?.phase !== 'available';
      }
    }

    this.writeSlot('sidebar-status', this.renderSidebarDock(ctx));

    for (const id of TABS) {
      this.panel(id).hidden = id !== this.ephemeral.tab;
    }

    if (this.ephemeral.tab === 'files') {
      renderFilesView(this.panel('files'), ctx, this.lastHtml);
    } else if (this.ephemeral.tab === 'activity') {
      this.writePanel('activity', renderActivity(ctx));
    } else if (this.ephemeral.tab === 'conflicts') {
      this.writePanel('conflicts', renderConflicts(ctx));
    } else {
      this.writePanel('settings', renderSettings(ctx));
    }
  }

  // -------------------------------------------------------------------------
  // Files helpers

  private openFolder(folderPath: string): void {
    const next = normalizeTargetDir(folderPath, this.state.entries);
    if (next === null) return;
    this.ephemeral.currentDir = next;
    this.ephemeral.fileScrollTop = 0;
    const panel = this.panel('files');
    const scroller = panel.querySelector<HTMLElement>('[data-files-scroller]');
    if (scroller) scroller.scrollTop = 0;
    renderFileRows(panel, this.context(), this.lastHtml);
  }

  private openParentFolder(): void {
    const segments = pathSegments(this.ephemeral.currentDir);
    segments.pop();
    this.openFolder(segments.join('/'));
  }

  private applyFileFilterChange(): void {
    this.ephemeral.fileScrollTop = 0;
    const panel = this.panel('files');
    const scroller = panel.querySelector<HTMLElement>('[data-files-scroller]');
    if (scroller) scroller.scrollTop = 0;
    renderFilesView(panel, this.context(), this.lastHtml);
  }

  // -------------------------------------------------------------------------
  // Conflicts & Settings form helpers

  private syncConflictButtons(): void {
    const panel = this.panel('conflicts');
    const online = this.state.link.phase === 'online';
    panel.querySelectorAll<HTMLElement>('[data-testid="conflict-card"]').forEach((card) => {
      const path = card.getAttribute('data-conflict-path') ?? '';
      const selected = this.ephemeral.conflictSelections[path];
      const button = card.querySelector<HTMLButtonElement>('[data-action="resolve-conflict"]');
      if (button) {
        button.disabled = !online || !selected || this.ephemeral.conflictBusy !== null;
      }
    });
  }

  private updateSettingsDraftFromInput(target: HTMLInputElement): void {
    const draft = this.ephemeral.settingsDraft;
    if (!draft) return;
    const field = target.dataset.field as SettingsField | undefined;
    if (field === 'autostart') draft.autostart = target.checked;
    else if (field === 'sync_root' || field === 'catalog_refresh_secs') draft[field] = target.value;
    this.ephemeral.settingsMessage = null;
    this.ephemeral.settingsError = null;
    this.refreshSettingsFormDom();
  }

  private refreshSettingsFormDom(): void {
    const panel = this.panel('settings');
    const form = panel.querySelector<HTMLFormElement>('[data-settings-form]');
    const original = this.ephemeral.settingsOriginal;
    const draft = this.ephemeral.settingsDraft;
    if (!form || !original || !draft) return;
    const validation = buildSettingsUpdate(original, draft);
    const save = form.querySelector<HTMLButtonElement>('[data-settings-save]');
    if (save) save.disabled = !validation.dirty || !validation.ok || this.ephemeral.settingsSaving;
    const reset = form.querySelector<HTMLButtonElement>('[data-action="settings-reset"]');
    if (reset) reset.disabled = !validation.dirty || this.ephemeral.settingsSaving;
    const errEl = form.querySelector<HTMLElement>('[data-testid="settings-error"]');
    if (errEl && !this.ephemeral.settingsError) errEl.hidden = true;
    const bar = form.querySelector<HTMLElement>('[data-settings-bar]');
    if (bar) {
      bar.hidden = !validation.dirty && !this.ephemeral.settingsMessage && !this.ephemeral.settingsError;
    }
    for (const field of ['sync_root', 'catalog_refresh_secs'] as const) {
      const message = validation.errors[field] ?? '';
      const error = form.querySelector<HTMLElement>(`[data-error-for="${field}"]`);
      if (error) {
        error.textContent = message;
        error.hidden = message === '';
      }
      const input = form.querySelector<HTMLElement>(`[data-field="${field}"]`);
      if (input) input.setAttribute('aria-invalid', message ? 'true' : 'false');
    }
  }

  // -------------------------------------------------------------------------
  // Command actions

  private async refresh(): Promise<void> {
    if (this.ephemeral.busy) return;
    this.ephemeral.busy = true;
    this.ephemeral.actionError = null;
    this.render();
    try {
      this.applyIncomingState(await this.options.bridge.refresh());
      this.setFlash(t('Files and status refreshed.'), 'good');
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.busy = false;
      this.render();
    }
  }

  private async reconnect(): Promise<void> {
    if (this.ephemeral.busy) return;
    this.ephemeral.busy = true;
    this.ephemeral.actionError = null;
    this.render();
    try {
      this.applyIncomingState(await this.options.bridge.reconnect());
      this.setFlash(t('Reconnecting…'), 'info');
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.busy = false;
      this.render();
    }
  }

  private async togglePause(): Promise<void> {
    if (this.ephemeral.busy) return;
    if (this.state.link.phase !== 'online') return;
    const wasPaused = this.state.paused;
    this.ephemeral.busy = true;
    this.ephemeral.actionError = null;
    this.render();
    try {
      if (wasPaused) await this.options.bridge.resume();
      else await this.options.bridge.pause();
      this.setFlash(wasPaused ? t('Sync resumed.') : t('Sync paused.'), 'good');
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.busy = false;
      this.render();
    }
  }

  private async logout(): Promise<void> {
    if (this.ephemeral.busy) return;
    this.ephemeral.busy = true;
    this.ephemeral.actionError = null;
    this.render();
    try {
      await this.options.bridge.logout();
      this.ephemeral.selectedFilePath = null;
      this.ephemeral.loginOpen = false;
      this.ephemeral.loginError = null;
      this.ephemeral.forceServerStep = false;
      await this.refreshOnboarding();
      this.setFlash(t('Signed out.'), 'good');
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.busy = false;
      this.render();
    }
  }

  private async submitLogin(): Promise<void> {
    if (this.ephemeral.loginBusy) return;
    const { loginUsername, loginPassword, loginProbeRoot, loginRememberPassword } = this.ephemeral;
    const problem = loginValidation(loginUsername, loginPassword);
    if (problem) {
      this.ephemeral.loginError = problem;
      this.render();
      return;
    }
    this.blurEditing();
    this.ephemeral.loginBusy = true;
    this.ephemeral.loginError = null;
    this.render();
    const effectiveProbeRoot =
      this.ephemeral.onboarding?.remote_root_configured === false ? false : loginProbeRoot;
    try {
      const result = await this.options.bridge.login(
        loginUsername,
        loginPassword,
        effectiveProbeRoot,
        loginRememberPassword,
      );
      this.ephemeral.loginPassword = '';
      this.ephemeral.loginOpen = false;
      this.ephemeral.loginError = null;
      if (result.authenticated) {
        this.ephemeral.rootWizardEntries = null;
        this.ephemeral.rootWizardBreadcrumb = [];
        this.ephemeral.rootWizardSelectedParentDocid = null;
        this.ephemeral.rootWizardSelectedParentName = null;
        this.ephemeral.rootWizardError = null;
        this.ephemeral.rootWizardProbe = null;
        this.state = {
          ...this.state,
          account: {
            ...this.state.account,
            authenticated: true,
            configured: true,
            username: result.username ?? (loginUsername.trim() || this.state.account.username),
          },
        };
        await this.refreshOnboarding();
        void this.options.bridge
          .refresh()
          .then((fresh) => {
            if (!this.destroyed) {
              this.applyIncomingState(fresh);
              this.render();
            }
          })
          .catch(() => undefined);
      }
      const probe =
        result.folder_count != null || result.file_count != null
          ? t(' Sync root verified: {folders} folders, {files} files.', {
              folders: result.folder_count ?? 0,
              files: result.file_count ?? 0,
            })
          : '';
      this.setFlash(
        t('Signed in as {username}.{probe}', {
          username: result.username ?? loginUsername.trim(),
          probe,
        }),
        'good',
      );
    } catch (error) {
      const normalized: CommandError = normalizeError(error);
      const localized = localizeErrorMessage(normalized.message, normalized.code);
      this.ephemeral.loginError =
        normalized.status === 401
          ? t('Sign-in failed: {message}', { message: localized })
          : `${localized}${normalized.code && normalized.code !== 'error' ? ` (${normalized.code})` : ''}`;
    } finally {
      this.ephemeral.loginBusy = false;
      this.render();
    }
  }

  // -------------------------------------------------------------------------
  // Onboarding / TOFU / Dedicated Sync Root Wizard

  private asFolderEntries(res: unknown): RemoteFolderEntry[] {
    if (Array.isArray(res)) return res as RemoteFolderEntry[];
    if (res && typeof res === 'object') {
      const obj = res as Record<string, unknown>;
      if (Array.isArray(obj.items)) return obj.items as RemoteFolderEntry[];
      if (Array.isArray(obj.folders)) return obj.folders as RemoteFolderEntry[];
    }
    return [];
  }

  private async refreshOnboarding(): Promise<void> {
    const fn = this.options.bridge.onboardingState;
    if (!fn) {
      this.ephemeral.onboarding = null;
      return;
    }
    this.ephemeral.onboardingLoading = true;
    try {
      const next: OnboardingState = await fn();
      this.ephemeral.onboarding = next;
      const currentDisplay = displayServerUrl(next, this.state.account.server_url);
      if (currentDisplay && !this.ephemeral.serverUrlInput.trim()) {
        this.ephemeral.serverUrlInput = currentDisplay;
      }
      if (next.username && !this.ephemeral.loginUsername.trim()) {
        this.ephemeral.loginUsername = next.username;
      }
      if (next.pin_changed_error && this.ephemeral.tofuDialog === null) {
        this.ephemeral.tofuDialog = {
          kind: 'change',
          oldFingerprint: next.tls_fingerprint_sha256 ?? '',
          newFingerprint: null,
          sanEntries: next.tls_san_entries ?? [],
          serverUrl: next.server_url ?? '',
          message: next.pin_changed_error.message ?? '',
        };
      }
      if (this.state.account.authenticated && next.remote_root_configured === false) {
        void this.ensureRootWizardLoaded();
      }
    } catch {
      this.ephemeral.onboarding = null;
    } finally {
      this.ephemeral.onboardingLoading = false;
      if (!this.destroyed) this.render();
    }
  }

  private async ackNotice(): Promise<void> {
    if (!this.ephemeral.noticeChecked || this.ephemeral.noticeBusy) return;
    const version = Number(this.ephemeral.onboarding?.current_notice_version ?? 1) || 1;
    const fn = this.options.bridge.ackNotice;
    this.ephemeral.noticeBusy = true;
    this.ephemeral.noticeError = null;
    this.render();
    try {
      if (fn) {
        await fn(version);
        await this.refreshOnboarding();
      }
      this.ephemeral.noticeChecked = false;
    } catch (error) {
      this.ephemeral.noticeError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.noticeBusy = false;
      this.render();
    }
  }

  private async probeServer(): Promise<void> {
    const fn = this.options.bridge.serverProbe;
    const url = this.ephemeral.serverUrlInput.trim();
    if (!fn || !url || this.ephemeral.serverProbeBusy) return;
    this.blurEditing();
    this.ephemeral.serverProbeBusy = true;
    this.ephemeral.serverProbeError = null;
    this.render();
    try {
      const result = await fn(url);
      this.ephemeral.serverProbeResult = result;
      if (result.status === 'tofu_required') {
        this.ephemeral.tofuError = null;
        this.ephemeral.fingerprintCopied = false;
        this.ephemeral.tofuDialog = { kind: 'tofu', data: result };
      } else if (result.status === 'trusted_by_system') {
        const trust = this.options.bridge.serverTrust;
        if (trust) {
          await trust(url, result.sha256_fingerprint, this.ephemeral.forceServerStep);
          this.ephemeral.forceServerStep = false;
          this.ephemeral.rootWizardEntries = null;
          this.ephemeral.rootWizardProbe = null;
          await this.refreshOnboarding();
          try {
            this.applyIncomingState(await this.options.bridge.refresh());
          } catch {
            try {
              this.applyIncomingState(await this.options.bridge.getState());
            } catch {
              // Keep optimistic state if immediate snapshot fails.
            }
          }
          this.setFlash(t('Trusted server certificate.'), 'good');
        }
      }
    } catch (error) {
      this.ephemeral.serverProbeError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.serverProbeBusy = false;
      this.render();
    }
  }

  private async probeForPinChange(): Promise<void> {
    const probe = this.options.bridge.serverProbe;
    const dlg = this.ephemeral.tofuDialog;
    if (!probe || !dlg || dlg.kind !== 'change') return;
    const url = dlg.serverUrl || this.ephemeral.serverUrlInput.trim();
    if (!url) return;
    this.ephemeral.tofuBusy = true;
    this.ephemeral.tofuError = null;
    this.render();
    try {
      const res = await probe(url);
      this.ephemeral.tofuDialog = {
        ...dlg,
        newFingerprint: res.sha256_fingerprint,
        sanEntries: res.san_entries ?? dlg.sanEntries,
      };
    } catch (error) {
      this.ephemeral.tofuError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.tofuBusy = false;
      this.render();
    }
  }

  private async confirmTofu(updateExisting: boolean): Promise<void> {
    const dlg = this.ephemeral.tofuDialog;
    const trust = this.options.bridge.serverTrust;
    if (!dlg || !trust || this.ephemeral.tofuBusy) return;
    const url =
      dlg.kind === 'tofu'
        ? this.ephemeral.serverUrlInput.trim() ||
          dlg.data.connect_url ||
          this.ephemeral.onboarding?.server_url ||
          ''
        : dlg.serverUrl || this.ephemeral.serverUrlInput.trim();
    const fp = dlg.kind === 'tofu' ? dlg.data.sha256_fingerprint : dlg.newFingerprint;
    if (!url || !fp) return;
    this.ephemeral.tofuBusy = true;
    this.ephemeral.tofuError = null;
    this.render();
    const allowReplace = updateExisting || this.ephemeral.forceServerStep;
    try {
      await trust(url, fp, allowReplace);
      this.ephemeral.tofuDialog = null;
      this.ephemeral.forceServerStep = false;
      this.ephemeral.fingerprintCopied = false;
      this.ephemeral.rootWizardEntries = null;
      this.ephemeral.rootWizardProbe = null;
      await this.refreshOnboarding();
      try {
        this.applyIncomingState(await this.options.bridge.refresh());
      } catch {
        try {
          this.applyIncomingState(await this.options.bridge.getState());
        } catch {
          // Ignore transient refresh failure right after trust.
        }
      }
      this.setFlash(
        updateExisting ? t('Server certificate trust updated.') : t('Trusted server certificate.'),
        'good',
      );
    } catch (error) {
      this.ephemeral.tofuError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.tofuBusy = false;
      this.render();
    }
  }

  private async showCertificate(): Promise<void> {
    const fn = this.options.bridge.serverCertificate;
    this.ephemeral.actionError = null;
    this.ephemeral.fingerprintCopied = false;
    if (fn) {
      try {
        this.ephemeral.certificateInfo = await fn();
      } catch (error) {
        this.ephemeral.actionError = describeError(normalizeError(error));
        this.render();
        return;
      }
    }
    this.ephemeral.certificateDialogOpen = true;
    this.render();
  }

  private async copyFingerprint(): Promise<void> {
    const fp =
      this.ephemeral.tofuDialog?.kind === 'tofu'
        ? this.ephemeral.tofuDialog.data.sha256_fingerprint
        : this.ephemeral.tofuDialog?.kind === 'change'
          ? this.ephemeral.tofuDialog.newFingerprint
          : this.ephemeral.certificateInfo?.sha256_fingerprint;
    if (!fp) return;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(fp);
      }
      this.ephemeral.fingerprintCopied = true;
      this.setFlash(t('Copied certificate fingerprint.'), 'good');
    } catch {
      this.setFlash(t('Could not copy to clipboard.'), 'warn');
    }
    this.render();
  }

  private async ensureRootWizardLoaded(): Promise<void> {
    if (this.ephemeral.rootWizardLoading || this.ephemeral.rootWizardEntries !== null) return;
    if (this.ephemeral.onboarding?.remote_root_configured !== false) return;
    this.ephemeral.rootWizardLoading = true;
    this.ephemeral.rootWizardError = null;
    this.render();
    try {
      const fn = this.options.bridge.onboardingLibraries;
      this.ephemeral.rootWizardEntries = fn ? this.asFolderEntries(await fn()) : [];
      this.ephemeral.rootWizardBreadcrumb = [];
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
      // Keep the cache unset so a later sign-in / server recovery retries
      // instead of being stuck on a stale error with an empty folder list.
      this.ephemeral.rootWizardEntries = null;
    } finally {
      this.ephemeral.rootWizardLoading = false;
      this.render();
    }
  }

  private async enterRootWizardFolder(folder: RemoteFolderEntry): Promise<void> {
    const fn = this.options.bridge.onboardingChildren;
    this.ephemeral.rootWizardBreadcrumb = [...this.ephemeral.rootWizardBreadcrumb, folder];
    this.ephemeral.rootWizardSelectedParentDocid = folder.docid;
    this.ephemeral.rootWizardSelectedParentName = folder.name;
    this.ephemeral.rootWizardProbe = null;
    this.ephemeral.rootWizardError = null;
    this.ephemeral.rootWizardEntries = null;
    this.ephemeral.rootWizardLoading = true;
    this.render();
    try {
      this.ephemeral.rootWizardEntries = fn ? this.asFolderEntries(await fn(folder.docid)) : [];
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
      this.ephemeral.rootWizardEntries = [];
    } finally {
      this.ephemeral.rootWizardLoading = false;
      this.render();
    }
  }

  private async goRootWizardUp(): Promise<void> {
    if (this.ephemeral.rootWizardBreadcrumb.length === 0) return;
    const next = this.ephemeral.rootWizardBreadcrumb.slice(0, -1);
    this.ephemeral.rootWizardBreadcrumb = next;
    this.ephemeral.rootWizardProbe = null;
    this.ephemeral.rootWizardError = null;
    this.ephemeral.rootWizardEntries = null;
    this.ephemeral.rootWizardLoading = true;
    if (next.length === 0) {
      this.ephemeral.rootWizardSelectedParentDocid = null;
      this.ephemeral.rootWizardSelectedParentName = null;
    } else {
      const parent = next[next.length - 1];
      this.ephemeral.rootWizardSelectedParentDocid = parent.docid;
      this.ephemeral.rootWizardSelectedParentName = parent.name;
    }
    this.render();
    try {
      if (next.length === 0) {
        const fn = this.options.bridge.onboardingLibraries;
        this.ephemeral.rootWizardEntries = fn ? this.asFolderEntries(await fn()) : [];
      } else {
        const fn = this.options.bridge.onboardingChildren;
        const parent = next[next.length - 1];
        this.ephemeral.rootWizardEntries = fn ? this.asFolderEntries(await fn(parent.docid)) : [];
      }
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
      this.ephemeral.rootWizardEntries = [];
    } finally {
      this.ephemeral.rootWizardLoading = false;
      this.render();
    }
  }

  private async probeRootWizard(): Promise<void> {
    const fn = this.options.bridge.onboardingProbeRoot;
    const parent = this.ephemeral.rootWizardSelectedParentDocid;
    if (!fn || !parent) {
      this.ephemeral.rootWizardError = t('Select a parent folder first.');
      this.render();
      return;
    }
    this.blurEditing();
    this.ephemeral.rootWizardBusy = true;
    this.ephemeral.rootWizardError = null;
    this.render();
    try {
      const name = this.ephemeral.rootWizardName.trim() || 'ReedAnyshare-Sync';
      this.ephemeral.rootWizardProbe = await fn(parent, name);
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.rootWizardBusy = false;
      this.render();
    }
  }

  private async probeRootWizardByDocid(): Promise<void> {
    const fn = this.options.bridge.onboardingProbeRootByDocid;
    const docid = this.ephemeral.rootWizardAdvancedDocid.trim();
    if (!docid) return;
    if (!fn) {
      this.ephemeral.rootWizardError = t('Advanced probing is unavailable.');
      this.render();
      return;
    }
    this.blurEditing();
    this.ephemeral.rootWizardBusy = true;
    this.ephemeral.rootWizardError = null;
    this.render();
    try {
      this.ephemeral.rootWizardProbe = await fn(docid);
      this.ephemeral.rootWizardSelectedParentDocid = docid;
      this.ephemeral.rootWizardSelectedParentName = docid;
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.rootWizardBusy = false;
      this.render();
    }
  }

  private async createRootWizard(nameOverride?: string): Promise<void> {
    const fn = this.options.bridge.onboardingCreateRoot;
    const parent = this.ephemeral.rootWizardSelectedParentDocid;
    const name = (nameOverride ?? this.ephemeral.rootWizardName).trim() || 'ReedAnyshare-Sync';
    if (!fn || !parent) {
      this.ephemeral.rootWizardError = t('Select a parent folder first.');
      this.render();
      return;
    }
    this.ephemeral.rootWizardBusy = true;
    this.ephemeral.rootWizardError = null;
    this.render();
    try {
      await fn(parent, name);
      await this.refreshOnboarding();
      try {
        this.applyIncomingState(await this.options.bridge.getState());
      } catch {
        // Ignore transient state fetch error.
      }
      this.ephemeral.rootWizardProbe = null;
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.rootWizardBusy = false;
      this.render();
    }
  }

  private async bindRootWizard(expectedMode: string): Promise<void> {
    const fn = this.options.bridge.onboardingBindByDocid;
    const probe = this.ephemeral.rootWizardProbe;
    const docid =
      probe?.docid ??
      this.ephemeral.rootWizardSelectedParentDocid ??
      this.ephemeral.rootWizardAdvancedDocid.trim();
    if (!fn || !docid) {
      this.ephemeral.rootWizardError = t('Probe a location first.');
      this.render();
      return;
    }
    this.ephemeral.rootWizardBusy = true;
    this.ephemeral.rootWizardError = null;
    this.render();
    try {
      await fn(docid, expectedMode);
      await this.refreshOnboarding();
      try {
        this.applyIncomingState(await this.options.bridge.getState());
      } catch {
        // Ignore transient state fetch error.
      }
      this.ephemeral.rootWizardProbe = null;
    } catch (error) {
      this.ephemeral.rootWizardError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.rootWizardBusy = false;
      this.render();
    }
  }

  private async cancelTransfer(id: string): Promise<void> {
    if (id === '') return;
    this.ephemeral.actionError = null;
    try {
      await this.options.bridge.cancelTransfer(id);
      this.setFlash(t('Transfer cancelled.'), 'good');
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
    }
    this.render();
  }

  private async runDiagnostics(): Promise<void> {
    if (this.ephemeral.diagnosticsBusy) return;
    this.ephemeral.diagnosticsBusy = true;
    this.ephemeral.diagnosticsError = null;
    this.render();
    try {
      this.ephemeral.diagnostics = await this.options.bridge.diagnostics();
    } catch (error) {
      this.ephemeral.diagnosticsError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.diagnosticsBusy = false;
      this.render();
    }
  }

  private async resolveConflict(path: string): Promise<void> {
    const choice = this.ephemeral.conflictSelections[path];
    if (!choice || path === '' || this.ephemeral.conflictBusy !== null) return;
    if (this.state.link.phase !== 'online') return;
    this.blurEditing();
    this.ephemeral.conflictBusy = path;
    this.ephemeral.conflictError = null;
    this.render();
    try {
      const result = await this.options.bridge.resolveConflict(path, choice);
      delete this.ephemeral.conflictSelections[path];
      const copies =
        result.copies.length > 0
          ? ` (${tPlural(result.copies.length, '1 conflict copy saved', '{count} conflict copies saved', '已保存 {count} 份冲突副本')})`
          : '';
      this.setFlash(
        t('Resolved {path} — {choice}{copies}.', {
          path: result.path,
          choice: resolveChoiceLabel(result.choice),
          copies,
        }),
        'good',
      );
    } catch (error) {
      this.ephemeral.conflictError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.conflictBusy = null;
      this.render();
    }
  }

  private async submitSettings(): Promise<void> {
    if (this.ephemeral.settingsSaving) return;
    const original = this.ephemeral.settingsOriginal;
    const draft = this.ephemeral.settingsDraft;
    if (!original || !draft) return;
    const validation = buildSettingsUpdate(original, draft);
    if (!validation.dirty || !validation.ok) {
      this.refreshSettingsFormDom();
      return;
    }
    this.blurEditing();
    this.ephemeral.settingsSaving = true;
    this.ephemeral.settingsError = null;
    this.ephemeral.settingsMessage = null;
    this.render();
    try {
      const saved = await this.options.bridge.updateSettings(validation.update);
      this.ephemeral.settingsOriginal = { ...saved };
      this.ephemeral.settingsDraft = settingsDraftFrom(saved);
      this.ephemeral.settingsMessage = t('Settings saved.');
      this.lastHtml.delete('panel:settings');
      this.setFlash(t('Settings saved.'), 'good');
    } catch (error) {
      this.ephemeral.settingsError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.settingsSaving = false;
      this.render();
    }
  }

  private resetSettingsDraft(): void {
    if (!this.ephemeral.settingsOriginal) return;
    this.blurEditing();
    this.ephemeral.settingsDraft = settingsDraftFrom(this.ephemeral.settingsOriginal);
    this.ephemeral.settingsMessage = null;
    this.ephemeral.settingsError = null;
    this.lastHtml.delete('panel:settings');
    this.render();
  }

  private async openSyncRoot(): Promise<void> {
    if (!this.options.bridge.openSyncRoot) return;
    this.ephemeral.actionError = null;
    try {
      await this.options.bridge.openSyncRoot();
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
      this.render();
    }
  }

  private async revealInFolder(relativePath: string): Promise<void> {
    if (!this.options.bridge.revealInFolder) return;
    this.ephemeral.actionError = null;
    try {
      const result = await this.options.bridge.revealInFolder(relativePath);
      if (result.fallback_to_parent) {
        this.setFlash(t('File is online only — opened its local folder.'), 'info');
        this.render();
      }
    } catch (error) {
      this.ephemeral.actionError = describeError(normalizeError(error));
      this.render();
    }
  }

  private async copyText(text: string): Promise<void> {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      this.setFlash(t('Copied to clipboard.'), 'good');
    } catch {
      this.setFlash(t('Could not copy to clipboard.'), 'warn');
    }
    this.render();
  }

  // -------------------------------------------------------------------------
  // Signed updates: daily auto-check, manual check, drain-and-install

  private readLastUpdateCheck(): number | null {
    try {
      const raw = window.localStorage.getItem(UPDATE_LAST_CHECK_KEY);
      if (raw === null) return null;
      const parsed = Number(raw);
      return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
    } catch {
      return null;
    }
  }

  private writeLastUpdateCheck(at: number): void {
    try {
      window.localStorage.setItem(UPDATE_LAST_CHECK_KEY, String(at));
    } catch {
      // Storage may be unavailable; the in-memory status still works.
    }
  }

  private async maybeAutoCheckUpdate(): Promise<void> {
    if (this.destroyed || this.ephemeral.autoCheckRunning) return;
    if (this.ephemeral.updateChecking || this.ephemeral.updateInstalling) return;
    const info: UpdateStatus | null = this.ephemeral.update;
    if (!info || info.platform_managed || info.platform !== 'macos') return;
    const last = this.readLastUpdateCheck();
    if (last !== null && this.now() - last < UPDATE_CHECK_INTERVAL_SECS) return;
    this.ephemeral.autoCheckRunning = true;
    try {
      await this.checkForUpdates(false);
    } finally {
      this.ephemeral.autoCheckRunning = false;
    }
  }

  private async checkForUpdates(manual: boolean): Promise<void> {
    if (this.ephemeral.updateChecking || this.ephemeral.updateInstalling) return;
    this.ephemeral.updateChecking = true;
    this.ephemeral.updateError = null;
    if (manual) this.render();
    try {
      const status = await this.options.bridge.checkUpdate();
      this.ephemeral.update = status;
      this.writeLastUpdateCheck(this.now());
      if (manual) {
        if (status.phase === 'up_to_date') {
          this.setFlash(
            t('ReedAnyshare {version} is up to date.', { version: status.current_version }),
            'good',
          );
        } else if (status.phase === 'available') {
          this.setFlash(
            t('ReedAnyshare {version} is available.', {
              version: status.latest_version ?? t('update'),
            }),
            'info',
          );
        } else if (status.phase === 'unavailable') {
          this.setFlash(t('Update check unavailable.'), 'warn');
        }
      }
    } catch (error) {
      this.ephemeral.updateError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.updateChecking = false;
      if (!this.destroyed && this.mounted) this.render();
    }
  }

  private async installUpdate(): Promise<void> {
    if (this.ephemeral.updateChecking || this.ephemeral.updateInstalling) return;
    const previous = this.ephemeral.update;
    if (!previous?.can_install) return;
    this.ephemeral.updateInstalling = true;
    this.ephemeral.updateError = null;
    this.ephemeral.update = {
      ...previous,
      phase: 'installing',
      message: t('Preparing update and safely pausing sync…'),
    };
    this.render();
    try {
      const status = await this.options.bridge.installUpdate();
      this.ephemeral.update = status;
      this.setFlash(t('Update installed. ReedAnyshare is restarting…'), 'good');
    } catch (error) {
      this.ephemeral.update = previous;
      this.ephemeral.updateError = describeError(normalizeError(error));
    } finally {
      this.ephemeral.updateInstalling = false;
      if (!this.destroyed && this.mounted) this.render();
    }
  }
}

export { languageOptions, activeLanguage, esc };
