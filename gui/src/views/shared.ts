import type {
  Diagnostics,
  GuiState,
  OnboardingState,
  RemoteFolderEntry,
  ResolveChoice,
  ServerCertificateInfo,
  ServerProbeResult,
  Settings,
  SyncRootProbeResult,
  UpdateStatus,
} from '../types';
import type { FileFilters, SettingsDraft, Tone } from '../state';
import { activeLanguage, t, type LanguageChoice, type TranslateVars } from '../i18n';
import { icon, type IconName } from '../icons';

export const TABS = ['files', 'activity', 'conflicts', 'settings'] as const;
export type TabId = (typeof TABS)[number];
export type OnboardingStep = 'notice' | 'server' | 'login' | 'sync-root';

export type TofuDialogState =
  | { kind: 'tofu'; data: ServerProbeResult }
  | {
      kind: 'change';
      oldFingerprint: string;
      newFingerprint: string | null;
      sanEntries: string[];
      serverUrl: string;
      message: string;
    };

export interface Flash {
  text: string;
  tone: Tone;
}

export interface Ephemeral {
  tab: TabId;
  fileFilters: FileFilters;
  /** Relative directory currently browsed in Files ('' = catalog root). */
  currentDir: string;
  /** Currently inspected file relative path in the right-hand File Inspector. */
  selectedFilePath: string | null;
  fileScrollTop: number;
  fileViewportHeight: number;
  loginOpen: boolean;
  loginUsername: string;
  loginPassword: string;
  loginProbeRoot: boolean;
  loginRememberPassword: boolean;
  loginBusy: boolean;
  loginError: string | null;
  onboarding: OnboardingState | null;
  onboardingLoading: boolean;
  forceServerStep: boolean;
  noticeChecked: boolean;
  noticeBusy: boolean;
  noticeError: string | null;
  noticeModalOpen: boolean;
  serverUrlInput: string;
  serverProbeBusy: boolean;
  serverProbeError: string | null;
  serverProbeResult: ServerProbeResult | null;
  tofuDialog: TofuDialogState | null;
  tofuBusy: boolean;
  tofuError: string | null;
  certificateDialogOpen: boolean;
  certificateInfo: ServerCertificateInfo | null;
  fingerprintCopied: boolean;
  rootWizardLoading: boolean;
  rootWizardBusy: boolean;
  rootWizardEntries: RemoteFolderEntry[] | null;
  rootWizardBreadcrumb: RemoteFolderEntry[];
  rootWizardSelectedParentDocid: string | null;
  rootWizardSelectedParentName: string | null;
  rootWizardName: string;
  rootWizardProbe: SyncRootProbeResult | null;
  rootWizardError: string | null;
  rootWizardAdvanced: boolean;
  rootWizardAdvancedDocid: string;
  conflictSelections: Record<string, ResolveChoice>;
  conflictBusy: string | null;
  conflictError: string | null;
  settingsOriginal: Settings | null;
  settingsDraft: SettingsDraft | null;
  settingsSaving: boolean;
  settingsMessage: string | null;
  settingsError: string | null;
  language: LanguageChoice;
  diagnostics: Diagnostics | null;
  diagnosticsError: string | null;
  diagnosticsBusy: boolean;
  update: UpdateStatus | null;
  updateChecking: boolean;
  updateInstalling: boolean;
  updateError: string | null;
  autoCheckRunning: boolean;
  busy: boolean;
  actionError: string | null;
  dismissedErrorKeys: Set<string>;
  flash: Flash | null;
}

export interface RenderContext {
  state: GuiState;
  ephemeral: Ephemeral;
  now: number;
  online: boolean;
}

export function esc(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      default:
        return '&#39;';
    }
  });
}

export function emptyStateHtml(
  iconName: IconName,
  title: string,
  detail: string,
  actionHtml = '',
): string {
  return `<div class="empty-state">
    <span class="empty-icon">${icon(iconName)}</span>
    <p class="empty-title">${esc(title)}</p>
    <p class="empty-detail">${esc(detail)}</p>
    ${actionHtml ? `<div class="empty-action">${actionHtml}</div>` : ''}
  </div>`;
}

/** English singular/plural copy with a single, plural-free Chinese template. */
export function tPlural(
  count: number,
  enOne: string,
  enMany: string,
  zh: string,
  vars: TranslateVars = {},
): string {
  return activeLanguage() === 'zh-CN'
    ? t(zh, { count, ...vars })
    : t(count === 1 ? enOne : enMany, { count, ...vars });
}

/** Two pluralized counts (folders and files) in one phrase. */
export function tPair(
  first: number,
  second: number,
  en: (oneFirst: boolean, oneSecond: boolean) => string,
  zh: string,
  vars: TranslateVars = {},
): string {
  if (activeLanguage() === 'zh-CN') return t(zh, { folders: first, files: second, ...vars });
  return en(first === 1, second === 1);
}

export function isEditingWithin(el: HTMLElement): boolean {
  const active = document.activeElement;
  if (!(active instanceof HTMLElement) || !el.contains(active)) return false;
  if (!active.closest('[data-preserve]')) return false;
  return ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
}
