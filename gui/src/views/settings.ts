import { languageOptions, t } from '../i18n';
import { icon } from '../icons';
import {
  accountLabel,
  buildSettingsUpdate,
  describeLink,
  diagnosticsSummary,
  formatAuthMode,
  formatRelative,
  watermarkText,
  type SettingsField,
} from '../state';
import type { UpdatePhase } from '../types';
import { emptyStateHtml, esc, type RenderContext } from './shared';

export function renderUpdatesSection(ctx: RenderContext): string {
  const { ephemeral, now } = ctx;
  const update = ephemeral.update;
  const checking = ephemeral.updateChecking;
  const installing = ephemeral.updateInstalling;
  const phase: UpdatePhase = checking
    ? 'checking'
    : installing
      ? 'installing'
      : (update?.phase ?? 'idle');
  const busy = checking || installing;
  const managed = update?.platform_managed ?? false;
  const platformLabel =
    update?.platform === 'macos'
      ? 'macOS'
      : update?.platform === 'windows'
        ? 'Windows'
        : update
          ? t('Unsupported platform')
          : t('Desktop shell');
  const phaseLabel: Record<UpdatePhase, string> = {
    idle: t('Idle'),
    checking: t('Checking…'),
    up_to_date: t('Up to date'),
    available: t('Update available'),
    downloading: t('Downloading…'),
    installing: t('Installing'),
    restarting: t('Restarting…'),
    platform_managed: t('Managed by Windows'),
    unavailable: t('Unavailable'),
    error: t('Error'),
  };
  const tone =
    phase === 'available' || phase === 'downloading' || phase === 'installing' || phase === 'restarting'
      ? 'progress'
      : phase === 'up_to_date' || phase === 'platform_managed'
        ? 'good'
        : phase === 'error'
          ? 'danger'
          : phase === 'unavailable'
            ? 'warn'
            : 'neutral';
  const currentVersion = update?.current_version ?? '—';
  const latest = update?.latest_version;
  const errorText = ephemeral.updateError;
  const message = t(
    errorText ??
      update?.message ??
      (update === null
        ? 'Update capability is not available from the connected shell.'
        : 'No status yet.'),
  );
  const checkedText =
    update?.checked_at != null
      ? t('Last checked {time}', { time: formatRelative(update.checked_at, now) })
      : t('Not checked yet');
  const installButton =
    update?.can_install && (phase === 'available' || installing)
      ? `<button type="button" class="btn btn--primary btn--small" data-action="update-install" data-testid="update-install-settings" ${busy ? 'disabled' : ''}>${installing ? t('Installing update…') : t('Install update & restart')}</button>`
      : '';
  const platformHint = managed
    ? t('Windows installs updates through the signed MSIX package and its .appinstaller feed.')
    : update?.platform === 'macos'
      ? t('Checks once a day in the background and restarts ReedAnyshare after safely pausing sync.')
      : t('Signed updates are not available for this build.');

  return `<section class="settings-group" data-testid="updates-card-settings">
    <div class="settings-group-head">
      <h2>${t('Updates')}</h2>
      <div class="settings-group-meta">
        <span class="badge badge--${tone}" data-testid="update-phase-settings">${esc(phaseLabel[phase])}</span>
        <span class="muted small" data-testid="update-version-settings">ReedAnyshare ${esc(currentVersion)}</span>
      </div>
    </div>
    <div class="settings-panel">
      <div class="settings-row">
        <div class="settings-row-label">
          <strong>${t('Release status')}</strong>
          <p class="${errorText ? 'inline-error' : 'muted small'}" ${errorText ? 'role="alert"' : ''} data-testid="update-message-settings">${esc(message)}</p>
        </div>
        <div class="settings-row-control">
          <button type="button" class="btn btn--small" data-action="update-check" data-testid="update-check-settings" ${busy ? 'disabled' : ''}>${checking ? t('Checking…') : t('Check for updates')}</button>
          ${installButton}
        </div>
      </div>
      <div class="settings-row settings-row--meta">
        <span class="muted small">${esc(platformLabel)} · ${esc(checkedText)}${latest ? ` · ${t('Latest version')}: ${esc(latest)}` : ''}</span>
        <p class="muted small">${esc(platformHint)}</p>
      </div>
    </div>
  </section>`;
}

export function renderSettings(ctx: RenderContext): string {
  const { state, ephemeral, now, online } = ctx;
  const settings = state.settings;
  const draft = ephemeral.settingsDraft;
  const original = ephemeral.settingsOriginal;
  const account = state.account;
  const banner = describeLink(state, now);

  let syncSection: string;
  if (!settings || !draft || !original) {
    syncSection = `<section class="settings-group" data-testid="settings-sync-section">
      <div class="settings-group-head"><h2>${t('Sync & Storage')}</h2></div>
      <div class="settings-panel">
        ${emptyStateHtml(
          'folder',
          t('Sync settings unavailable'),
          state.link.phase === 'connecting'
            ? t('Waiting for the sync service…')
            : t('Reconnect to the sync service to edit folder and refresh preferences.'),
        )}
      </div>
    </section>`;
  } else {
    const validation = buildSettingsUpdate(original, draft);
    const busy = ephemeral.settingsSaving;
    const disabled = busy ? 'disabled' : '';
    const invalid = (field: SettingsField): string => (validation.errors[field] ? 'true' : 'false');
    const errorFor = (field: SettingsField): string => {
      const message = validation.errors[field] ?? '';
      return `<p class="inline-error field-error" id="error-${field}" data-error-for="${field}" aria-live="polite" ${message ? '' : 'hidden'}>${esc(message)}</p>`;
    };

    syncSection = `<section class="settings-group" data-testid="settings-sync-section">
      <div class="settings-group-head"><h2>${t('Sync & Storage')}</h2></div>
      <form class="settings-panel settings-form" data-settings-form data-preserve novalidate>
        <div class="settings-row settings-row--stack">
          <div class="settings-row-top">
            <label for="settings-sync-root">${t('Sync folder')}</label>
            <button type="button" class="btn btn--ghost btn--small" data-action="open-sync-root" ${draft.sync_root.trim() ? '' : 'disabled'}>
              ${icon('folder-open')}<span>${t('Open folder')}</span>
            </button>
          </div>
          <input id="settings-sync-root" name="sync_root" type="text" data-settings-input data-field="sync_root" value="${esc(draft.sync_root)}" aria-describedby="hint-sync-root error-sync_root" aria-invalid="${invalid('sync_root')}" ${disabled} />
          <p class="hint" id="hint-sync-root">${t('Local folder kept in sync with ReedAnyshare. Changing this path updates the sync service configuration without deleting local files.')}</p>
          ${errorFor('sync_root')}
        </div>

        <div class="settings-row">
          <div class="settings-row-label">
            <label for="settings-refresh">${t('Catalog refresh interval (seconds)')}</label>
            <p class="hint" id="hint-refresh">${t('Background check frequency in whole seconds (1–86400).')}</p>
            ${errorFor('catalog_refresh_secs')}
          </div>
          <div class="settings-row-control">
            <input id="settings-refresh" class="input--compact" name="catalog_refresh_secs" type="number" min="1" max="86400" step="1" data-settings-input data-field="catalog_refresh_secs" value="${esc(draft.catalog_refresh_secs)}" aria-describedby="hint-refresh error-catalog_refresh_secs" aria-invalid="${invalid('catalog_refresh_secs')}" ${disabled} />
          </div>
        </div>

        <div class="settings-row">
          <div class="settings-row-label">
            <label for="settings-autostart">${t('Start ReedAnyshare automatically')}</label>
            <p class="hint">${t('Launch background sync automatically when you sign in to this computer.')}</p>
          </div>
          <div class="settings-row-control">
            <label class="switch" for="settings-autostart">
              <input id="settings-autostart" name="autostart" type="checkbox" data-settings-input data-field="autostart" ${draft.autostart ? 'checked' : ''} ${disabled} />
              <span class="switch-track" aria-hidden="true"></span>
            </label>
          </div>
        </div>

        <div class="settings-form-bar" data-settings-bar ${validation.dirty || ephemeral.settingsMessage || ephemeral.settingsError ? '' : 'hidden'}>
          <div class="settings-form-feedback">
            ${ephemeral.settingsMessage ? `<p class="inline-success" role="status" data-testid="settings-success">${esc(ephemeral.settingsMessage)}</p>` : ''}
            ${ephemeral.settingsError ? `<p class="inline-error" role="alert" data-testid="settings-error">${esc(ephemeral.settingsError)}</p>` : ''}
          </div>
          <div class="form-actions">
            <button type="button" class="btn btn--small" data-action="settings-reset" ${!validation.dirty || busy ? 'disabled' : ''}>${t('Reset')}</button>
            <button type="submit" class="btn btn--primary btn--small" data-settings-save ${!validation.dirty || !validation.ok || busy ? 'disabled' : ''}>${busy ? t('Saving…') : t('Save settings')}</button>
          </div>
        </div>
      </form>
    </section>`;
  }

  const initials = (accountLabel(account).trim().charAt(0) || 'R').toUpperCase();
  const accountSection = `<section class="settings-group" data-testid="settings-account-section">
    <div class="settings-group-head"><h2>${t('Account & Server')}</h2></div>
    <div class="settings-panel">
      <div class="settings-row">
        <div class="account-summary">
          <span class="avatar" aria-hidden="true">${esc(initials)}</span>
          <div>
            <strong data-testid="account-status">${esc(accountLabel(account))}</strong>
            <p class="muted small">${account.server_url ? esc(account.server_url) : t('Connected server')}${account.auth_mode ? ` · ${esc(formatAuthMode(account.auth_mode))}` : ''}</p>
          </div>
        </div>
        <div class="settings-row-control">
          <button type="button" class="btn btn--small" data-action="login-open">${account.authenticated ? t('Switch account') : t('Sign in')}</button>
          ${account.authenticated ? `<button type="button" class="btn btn--small" data-action="logout" ${ephemeral.busy || !online ? 'disabled' : ''}>${t('Sign out')}</button>` : ''}
        </div>
      </div>
      <div class="settings-row">
        <div class="settings-row-label">
          <strong>${t('Server certificate fingerprint')}</strong>
          <p class="hint">${t('Inspect the pinned SHA-256 fingerprint and SAN entries used to verify this server.')}</p>
        </div>
        <div class="settings-row-control">
          <button type="button" class="btn btn--small" data-action="show-certificate" data-testid="settings-view-certificate" ${!online ? 'disabled' : ''}>${t('View server certificate fingerprint')}</button>
        </div>
      </div>
      <div class="settings-row">
        <div class="settings-row-label">
          <strong>${t('Data storage and transfer notice')}</strong>
          <p class="hint">${t('Review how local metadata, TLS pinning, and remote sync folders are handled.')}</p>
        </div>
        <div class="settings-row-control">
          <button type="button" class="btn btn--small" data-action="show-notice" data-testid="settings-view-notice">${t('View data storage and transfer notice')}</button>
        </div>
      </div>
    </div>
  </section>`;

  const languageSection = `<section class="settings-group" data-testid="language-card">
    <div class="settings-group-head"><h2>${t('Preferences')}</h2></div>
    <div class="settings-panel">
      <div class="settings-row">
        <div class="settings-row-label">
          <label for="settings-language">${t('Language')}</label>
          <p class="hint">${t('Applies immediately to the interface and tray menu. Auto follows your system language.')}</p>
        </div>
        <div class="settings-row-control">
          <select id="settings-language" data-language-select>
            ${languageOptions()
              .map(
                (option) =>
                  `<option value="${option.value}" ${ephemeral.language === option.value ? 'selected' : ''}>${esc(t(option.label))}</option>`,
              )
              .join('')}
          </select>
        </div>
      </div>
    </div>
  </section>`;

  const diagnostics = ephemeral.diagnostics;
  const diagChecks = Array.isArray(diagnostics?.checks) ? diagnostics.checks : [];
  const diagnosticsResultHtml = diagnostics
    ? `<div class="diagnostics-result" data-testid="diagnostics-result">
        <p class="small muted">${esc(diagnosticsSummary(diagnostics))}</p>
        ${
          diagChecks.length > 0
            ? `<ul class="check-list">${diagChecks
                .map((check) => {
                  const ok = check.ok !== false;
                  return `<li class="check-row"><span class="badge badge--${ok ? 'good' : 'danger'}">${ok ? t('OK') : t('Fail')}</span><span class="mono small">${esc(String(check.name ?? t('check')))}</span>${check.detail ? `<span class="muted small">${esc(String(check.detail))}</span>` : ''}</li>`;
                })
                .join('')}</ul>`
            : ''
        }
      </div>`
    : '';

  const diagnosticsSection = `<section class="settings-group" data-testid="diagnostics-card">
    <div class="settings-group-head">
      <h2>${t('Diagnostics & Core')}</h2>
      <span class="badge badge--${banner.tone}" data-testid="phase-badge">${esc(banner.phaseLabel)}</span>
    </div>
    <div class="settings-panel">
      <div class="settings-row">
        <div class="settings-row-label">
          <strong>${esc(banner.title)}</strong>
          <p class="muted small" data-testid="watermark">${esc(watermarkText(state, now))}</p>
          <p class="muted small">${t('Event #{id} · Retries: {retries}', { id: state.last_event_id, retries: state.link.retry_attempt })}${state.link.code ? ` · ${esc(state.link.code)}` : ''}</p>
        </div>
        <div class="settings-row-control">
          ${state.link.phase === 'degraded' ? `<button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>` : ''}
          <button type="button" class="btn btn--small" data-action="diagnostics" ${ephemeral.diagnosticsBusy || !online ? 'disabled' : ''}>
            ${icon('stethoscope')}<span>${ephemeral.diagnosticsBusy ? t('Running…') : t('Run diagnostics')}</span>
          </button>
        </div>
      </div>
      ${ephemeral.diagnosticsError ? `<div class="settings-row"><p class="inline-error" role="alert" data-testid="diagnostics-error">${esc(ephemeral.diagnosticsError)}</p></div>` : ''}
      ${diagnosticsResultHtml ? `<div class="settings-row settings-row--stack">${diagnosticsResultHtml}</div>` : ''}
    </div>
  </section>`;

  return `
    <div class="view-header">
      <div class="view-header-title"><h1>${t('Settings')}</h1></div>
    </div>
    <div class="view-scroll">
      <div class="settings-stack">
        ${syncSection}
        ${accountSection}
        ${languageSection}
        ${renderUpdatesSection(ctx)}
        ${diagnosticsSection}
      </div>
    </div>`;
}
