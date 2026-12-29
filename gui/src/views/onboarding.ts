import { languageOptions, t } from '../i18n';
import { icon } from '../icons';
import { describeLink } from '../state';
import { esc, type OnboardingStep, type RenderContext } from './shared';

const STEP_ORDER: ReadonlyArray<{ id: OnboardingStep; label: string }> = [
  { id: 'notice', label: 'Notice' },
  { id: 'server', label: 'Server' },
  { id: 'login', label: 'Sign in' },
  { id: 'sync-root', label: 'Dedicated sync root' },
];

export const NOTICE_POINTS: ReadonlyArray<string> = [
  'Dedicated sync root isolated from the official AnyShare client.',
  'HTTPS with TLS certificate fingerprint pinning (Pin).',
  'Passwords are encrypted with the server public key and never logged.',
  'Cloud file objects are stored in plaintext without application-layer end-to-end encryption.',
  'A local SQLite database records versions and operation intent.',
  'No remote garbage collection in phase one (append-only).',
];

export function renderOnboardingStepper(active: OnboardingStep): string {
  const activeIdx = STEP_ORDER.findIndex((s) => s.id === active);
  return `<nav class="onboarding-stepper" aria-label="${esc(t('Setup steps'))}">
    ${STEP_ORDER.map((step, index) => {
      const done = index < activeIdx;
      const current = index === activeIdx;
      const cls = current
        ? 'stepper-item stepper-item--active'
        : done
          ? 'stepper-item stepper-item--done'
          : 'stepper-item';
      return `<span class="${cls}" ${current ? 'aria-current="step"' : ''}>
        <span class="stepper-num">${done ? icon('check') : index + 1}</span>
        <span>${esc(t(step.label))}</span>
      </span>`;
    }).join('<span class="stepper-sep" aria-hidden="true"></span>')}
  </nav>`;
}

export function renderOnboardingShell(
  ctx: RenderContext,
  step: OnboardingStep,
  bodyHtml: string,
  wide = false,
): string {
  const { state, ephemeral, now } = ctx;
  const linkNotice =
    state.link.phase === 'degraded'
      ? `<div class="auth-notice ${wide ? 'auth-notice--wide' : ''}" role="status" data-testid="link-banner" data-tone="danger">
          <span class="auth-notice-text">${icon('wifi-off')}<span>${esc(describeLink(state, now).title)}</span></span>
          <button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>
        </div>`
      : '';

  return `<div class="auth-shell" data-testid="auth-screen" data-onboarding-step="${esc(step)}">
    <div class="auth-topbar">
      <span class="auth-brand-inline">ReedAnyshare</span>
      <label class="auth-lang" aria-label="${esc(t('Language'))}">
        <select data-language-select>
          ${languageOptions()
            .map(
              (option) =>
                `<option value="${option.value}" ${ephemeral.language === option.value ? 'selected' : ''}>${esc(t(option.label))}</option>`,
            )
            .join('')}
        </select>
      </label>
    </div>
    <main class="auth-center">
      ${ephemeral.onboarding ? renderOnboardingStepper(step) : ''}
      ${linkNotice}
      <section class="login-card ${wide ? 'onboarding-card--wide' : ''}" data-testid="onboarding-card">
        ${bodyHtml}
      </section>
    </main>
  </div>`;
}

export function renderNoticeStep(ctx: RenderContext): string {
  const { ephemeral } = ctx;
  const busy = ephemeral.noticeBusy;
  const canContinue = ephemeral.noticeChecked && !busy;

  return renderOnboardingShell(
    ctx,
    'notice',
    `<div class="auth-brand">
      <span class="login-picture" aria-hidden="true">
        <img class="login-mark login-mark--light" src="/app-icon-light.png" alt="" />
        <img class="login-mark login-mark--dark" src="/app-icon-dark.png" alt="" />
      </span>
      <h2 id="onboarding-title">${t('Please review how data is stored and transferred before use')}</h2>
      <p class="muted small">${t('Read and understand the notice below before continuing.')}</p>
    </div>
    <ul class="notice-list" data-testid="notice-points">
      ${NOTICE_POINTS.map((point) => `<li><span class="notice-dot" aria-hidden="true"></span><span>${esc(t(point))}</span></li>`).join('')}
    </ul>
    <label class="check notice-ack-check">
      <input type="checkbox" data-notice-checkbox data-testid="notice-checkbox" ${ephemeral.noticeChecked ? 'checked' : ''} ${busy ? 'disabled' : ''} />
      <span>${t('I have read and understood the above notice')}</span>
    </label>
    ${ephemeral.noticeError ? `<p class="inline-error" role="alert" data-testid="notice-error">${esc(ephemeral.noticeError)}</p>` : ''}
    <div class="form-actions form-actions--stack">
      <button type="button" class="btn btn--primary btn--wide" data-action="notice-ack" data-testid="notice-continue" ${canContinue ? '' : 'disabled'}>${busy ? t('Saving…') : t('Continue')}</button>
    </div>`,
    true,
  );
}

export function renderServerStep(ctx: RenderContext): string {
  const { ephemeral } = ctx;
  const busy = ephemeral.serverProbeBusy;
  const url = ephemeral.serverUrlInput;
  const canGoBack = Boolean(ephemeral.onboarding?.server_configured && ephemeral.forceServerStep);

  return renderOnboardingShell(
    ctx,
    'server',
    `<div class="auth-brand">
      <span class="login-picture" aria-hidden="true">
        <img class="login-mark login-mark--light" src="/app-icon-light.png" alt="" />
        <img class="login-mark login-mark--dark" src="/app-icon-dark.png" alt="" />
      </span>
      <h2 id="onboarding-title">${t('Connect to your AnyShare server')}</h2>
      <p class="muted small">${t('Enter your server address with port. ReedAnyshare verifies and pins its TLS certificate fingerprint.')}</p>
    </div>
    <form class="login-form" data-server-form data-preserve novalidate>
      <label class="field" for="server-url-input">
        <span>${t('Server address (with port)')}</span>
        <input id="server-url-input" name="server_url" type="url" autocomplete="url" placeholder="https://example.com:443" data-server-url-input data-testid="server-url-input" value="${esc(url)}" ${busy ? 'disabled' : ''} />
      </label>
      ${ephemeral.serverProbeError ? `<p class="inline-error" role="alert" data-testid="server-probe-error">${esc(ephemeral.serverProbeError)}</p>` : ''}
      <div class="form-actions form-actions--stack">
        <button type="submit" class="btn btn--primary btn--wide" data-action="server-probe" data-testid="server-probe" ${busy || !url.trim() ? 'disabled' : ''}>${busy ? t('Connecting…') : t('Probe server')}</button>
        ${canGoBack ? `<button type="button" class="btn btn--ghost btn--wide" data-action="onboarding-back-to-login" ${busy ? 'disabled' : ''}>${t('Back to sign in')}</button>` : ''}
      </div>
    </form>`,
  );
}

export function renderRootWizardStep(ctx: RenderContext): string {
  const { ephemeral } = ctx;
  const loading = ephemeral.rootWizardLoading;
  const busy = ephemeral.rootWizardBusy;
  const entries = ephemeral.rootWizardEntries ?? [];
  const breadcrumb = ephemeral.rootWizardBreadcrumb;
  const selectedDocid = ephemeral.rootWizardSelectedParentDocid;
  const name = ephemeral.rootWizardName;
  const probe = ephemeral.rootWizardProbe;

  const breadcrumbHtml =
    breadcrumb.length === 0
      ? `<span class="wizard-crumb-current">${esc(t('Personal document libraries'))}</span>`
      : [
          `<span class="wizard-crumb">${esc(t('Personal document libraries'))}</span>`,
          ...breadcrumb.map((b, i) =>
            i === breadcrumb.length - 1
              ? `<span class="wizard-crumb-current">${esc(b.name)}</span>`
              : `<span class="wizard-crumb">${esc(b.name)}</span>`,
          ),
        ].join(`<span class="wizard-crumb-sep" aria-hidden="true">${icon('chevron-right')}</span>`);

  const currentParentLabel = selectedDocid
    ? `${ephemeral.rootWizardSelectedParentName ?? selectedDocid} (${selectedDocid})`
    : t('No parent selected yet.');

  const folderRows = entries
    .map((entry, idx) => {
      const selected = selectedDocid === entry.docid;
      return `<li class="wizard-folder-row ${selected ? 'wizard-folder-row--selected' : ''}" data-testid="root-wizard-entry">
        <button type="button" class="wizard-folder-select" data-action="root-wizard-select" data-index="${idx}" aria-pressed="${selected ? 'true' : 'false'}" ${busy ? 'disabled' : ''}>
          <span class="wizard-folder-icon">${icon(selected ? 'folder-filled' : 'folder')}</span>
          <span class="wizard-folder-name">${esc(entry.name)}</span>
          ${selected ? `<span class="wizard-selected-pill">${t('Selected')}</span>` : ''}
        </button>
        <button type="button" class="btn btn--ghost btn--small" data-action="root-wizard-enter" data-index="${idx}" ${busy ? 'disabled' : ''}>
          <span>${t('Browse into')}</span>${icon('chevron-right')}
        </button>
      </li>`;
    })
    .join('');

  let stateCard = '';
  if (probe) {
    const status = probe.status;
    if (status === 'missing') {
      stateCard = `<div class="wizard-state-card wizard-state-card--info" data-testid="root-wizard-state" data-state="missing">
        <h4>${t('This location does not contain a ReedAnyshare sync root yet.')}</h4>
        <p class="muted small">${t('ReedAnyshare will create the dedicated sync root and write REEDANYSHARE-NOTICE.txt and REEDANYSHARE-MANIFEST.json.')}</p>
        <div class="form-actions">
          <button type="button" class="btn btn--primary" data-action="root-wizard-create" data-testid="root-wizard-create" ${busy ? 'disabled' : ''}>${busy ? t('Creating…') : t('Create and start syncing')}</button>
        </div>
      </div>`;
    } else if (status === 'empty_or_whitelisted') {
      stateCard = `<div class="wizard-state-card wizard-state-card--good" data-testid="root-wizard-state" data-state="empty_or_whitelisted">
        <h4>${t('This directory is empty or contains only ReedAnyshare whitelist files.')}</h4>
        <p class="muted small">${t('ReedAnyshare can use this directory as the dedicated sync root.')}</p>
        <div class="form-actions">
          <button type="button" class="btn btn--primary" data-action="root-wizard-use" data-testid="root-wizard-use" ${busy ? 'disabled' : ''}>${busy ? t('Binding…') : t('Use this directory')}</button>
        </div>
      </div>`;
    } else if (status === 'existing_cache') {
      const manifest = probe.manifest;
      const suggested = probe.suggested_alternate_name ?? `${name.trim() || 'ReedAnyshare-Sync'}-2`;
      const manifestVersion = manifest?.schema_version ?? manifest?.min_client_version ?? '—';
      stateCard = `<div class="wizard-state-card wizard-state-card--info" data-testid="root-wizard-state" data-state="existing_cache">
        <h4>${t('Existing ReedAnyshare sync data detected in this folder')}</h4>
        <dl class="kv">
          <dt>${t('Created')}</dt><dd class="mono small" data-testid="root-wizard-manifest-created">${esc(manifest?.created_at ?? '—')}</dd>
          <dt>${t('Version')}</dt><dd class="mono small" data-testid="root-wizard-manifest-version">${esc(String(manifestVersion))}</dd>
          <dt>${t('Record count')}</dt><dd class="mono small" data-testid="root-wizard-manifest-records">${esc(String(probe.record_count ?? 0))}</dd>
        </dl>
        <div class="form-actions">
          <button type="button" class="btn btn--primary" data-action="root-wizard-reuse" data-testid="root-wizard-reuse" ${busy ? 'disabled' : ''}>${busy ? t('Binding…') : t('Reuse existing data (recommended)')}</button>
          <button type="button" class="btn" data-action="root-wizard-alternate" data-testid="root-wizard-alternate" ${busy ? 'disabled' : ''}>${t('Create {name} alongside', { name: suggested })}</button>
        </div>
      </div>`;
    } else if (status === 'invalid_non_empty') {
      stateCard = `<div class="wizard-state-card wizard-state-card--danger" data-testid="root-wizard-state" data-state="invalid_non_empty">
        <h4>${t('This directory cannot be used as a ReedAnyshare sync root.')}</h4>
        <p class="muted small">${esc(probe.reason ?? t('It contains non-ReedAnyshare files, or its manifest root_docid does not match.'))}</p>
        <div class="form-actions">
          <button type="button" class="btn" data-action="root-wizard-back" data-testid="root-wizard-back" ${busy ? 'disabled' : ''}>${t('Back to edit')}</button>
        </div>
      </div>`;
    }
  }

  const advanced = ephemeral.rootWizardAdvanced
    ? `<div class="wizard-advanced" data-testid="root-wizard-advanced">
        <label class="field" for="root-wizard-advanced-docid">
          <span>${t('Exact folder docid (gns://)')}</span>
          <input id="root-wizard-advanced-docid" type="text" placeholder="gns://..." data-root-wizard-advanced-docid data-testid="root-wizard-advanced-docid" value="${esc(ephemeral.rootWizardAdvancedDocid)}" ${busy ? 'disabled' : ''} />
        </label>
        <div class="form-actions">
          <button type="button" class="btn btn--small" data-action="root-wizard-advanced-submit" data-testid="root-wizard-advanced-submit" ${busy || !ephemeral.rootWizardAdvancedDocid.trim() ? 'disabled' : ''}>${t('Probe this location')}</button>
        </div>
      </div>`
    : '';

  return renderOnboardingShell(
    ctx,
    'sync-root',
    `<div class="auth-brand auth-brand--left">
      <h2 id="onboarding-title">${t('Choose where to create the dedicated sync root')}</h2>
      <p class="muted small">${t('Select a parent location, enter a folder name, then probe the location to continue.')}</p>
    </div>
    <div class="wizard-section">
      <div class="wizard-label-row">
        <span class="field-title">${t('Current parent')}</span>
        <span class="mono small muted wizard-parent-pill" data-testid="root-wizard-current-parent">${esc(currentParentLabel)}</span>
      </div>
      <div class="wizard-browser">
        <div class="wizard-browser-bar">
          <div class="wizard-breadcrumbs">${breadcrumbHtml}</div>
          ${breadcrumb.length > 0 ? `<button type="button" class="btn btn--ghost btn--small" data-action="root-wizard-up" data-testid="root-wizard-up" ${busy ? 'disabled' : ''}>${icon('chevron-left')}<span>${t('Go up')}</span></button>` : ''}
        </div>
        <ul class="wizard-folder-list" data-testid="root-wizard-library-list">
          ${loading ? `<li class="wizard-folder-empty muted small">${t('Loading…')}</li>` : folderRows || `<li class="wizard-folder-empty muted small">${t('No folders found.')}</li>`}
        </ul>
      </div>
      <label class="field" for="root-wizard-name">
        <span>${t('Folder name')}</span>
        <input id="root-wizard-name" type="text" data-root-wizard-name data-testid="root-wizard-name" value="${esc(name)}" ${busy ? 'disabled' : ''} />
        <span class="hint">${t('Default name; you can change it.')}</span>
      </label>
      <div class="form-actions">
        <button type="button" class="btn btn--primary" data-action="root-wizard-probe" data-testid="root-wizard-probe" ${busy || !selectedDocid ? 'disabled' : ''}>${busy ? t('Checking…') : t('Probe this location')}</button>
        <button type="button" class="btn btn--ghost" data-action="root-wizard-advanced-toggle" data-testid="root-wizard-advanced-toggle">${t('Advanced: paste an exact gns:// docid')}</button>
      </div>
      ${advanced}
      ${ephemeral.rootWizardError ? `<p class="inline-error" role="alert" data-testid="root-wizard-error">${esc(ephemeral.rootWizardError)}</p>` : ''}
      ${stateCard}
    </div>`,
    true,
  );
}

export function renderOnboardingModals(ctx: RenderContext): string {
  const { ephemeral } = ctx;
  const parts: string[] = [];

  if (ephemeral.tofuDialog) {
    const busy = ephemeral.tofuBusy;
    if (ephemeral.tofuDialog.kind === 'tofu') {
      const data = ephemeral.tofuDialog.data;
      const addr = data.connect_url || ephemeral.serverUrlInput || '—';
      const san = data.san_entries?.length ? data.san_entries.join(', ') : '—';
      const fp = data.sha256_fingerprint || '—';
      parts.push(`<div class="modal-backdrop" data-testid="tofu-overlay">
        <section class="modal-dialog" data-testid="tofu-dialog" role="dialog" aria-modal="true" aria-labelledby="tofu-title">
          <div class="modal-head">
            <span class="modal-badge-icon modal-badge-icon--info">${icon('shield')}</span>
            <div>
              <h2 id="tofu-title">${t('Trust this server certificate?')}</h2>
              <p class="muted small">${t('Verify the certificate fingerprint with your server administrator before trusting.')}</p>
            </div>
          </div>
          <dl class="kv modal-kv">
            <dt>${t('Connection address')}</dt><dd class="mono small">${esc(addr)}</dd>
            <dt>${t('Certificate address (SAN)')}</dt><dd class="mono small">${esc(san)}</dd>
            <dt>${t('SHA-256 fingerprint')}</dt>
            <dd>
              <div class="fingerprint-box" data-testid="tofu-fingerprint">
                <code class="mono small">${esc(fp)}</code>
                <button type="button" class="btn btn--ghost btn--small" data-action="copy-fingerprint" data-testid="copy-fingerprint">${icon(ephemeral.fingerprintCopied ? 'check' : 'copy')}<span>${ephemeral.fingerprintCopied ? t('Copied') : t('Copy fingerprint')}</span></button>
              </div>
            </dd>
            ${data.not_before || data.not_after ? `<dt>${t('Validity')}</dt><dd class="mono small">${esc(data.not_before ?? '—')} → ${esc(data.not_after ?? '—')}</dd>` : ''}
          </dl>
          ${ephemeral.tofuError ? `<p class="inline-error" role="alert">${esc(ephemeral.tofuError)}</p>` : ''}
          <div class="form-actions">
            <button type="button" class="btn" data-action="tofu-cancel" ${busy ? 'disabled' : ''}>${t('Cancel')}</button>
            <button type="button" class="btn btn--primary" data-action="tofu-trust" data-testid="tofu-trust" ${busy ? 'disabled' : ''}>${busy ? t('Trusting…') : t('Trust and continue')}</button>
          </div>
        </section>
      </div>`);
    } else {
      const dlg = ephemeral.tofuDialog;
      const newFp = dlg.newFingerprint;
      parts.push(`<div class="modal-backdrop" data-testid="pin-changed-overlay">
        <section class="modal-dialog modal-dialog--danger" data-testid="pin-changed-dialog" role="alertdialog" aria-modal="true" aria-labelledby="pin-change-title">
          <div class="modal-head">
            <span class="modal-badge-icon modal-badge-icon--danger">${icon('alert-triangle')}</span>
            <div>
              <h2 id="pin-change-title">${t('Server certificate changed')}</h2>
              <p class="muted small">${t('The pinned certificate no longer matches. Keep disconnected unless you have verified the new fingerprint.')}</p>
            </div>
          </div>
          <dl class="kv modal-kv">
            <dt>${t('Connection address')}</dt><dd class="mono small">${esc(dlg.serverUrl || '—')}</dd>
            <dt>${t('Old fingerprint')}</dt><dd class="mono small fingerprint-text" data-testid="pin-old-fp">${esc(dlg.oldFingerprint || '—')}</dd>
            <dt>${t('New fingerprint')}</dt>
            <dd class="mono small fingerprint-text" data-testid="pin-new-fp">
              ${newFp ? esc(newFp) : `<button type="button" class="btn btn--small" data-action="pin-changed-probe" ${busy ? 'disabled' : ''}>${busy ? t('Checking…') : t('Fetch current certificate fingerprint')}</button>`}
            </dd>
          </dl>
          ${ephemeral.tofuError ? `<p class="inline-error" role="alert">${esc(ephemeral.tofuError)}</p>` : ''}
          <div class="form-actions">
            <button type="button" class="btn btn--primary" data-action="pin-changed-keep" data-testid="pin-changed-keep" ${busy ? 'disabled' : ''}>${t('Keep disconnected (safe)')}</button>
            <button type="button" class="btn btn--danger" data-action="pin-changed-update" data-testid="pin-changed-update" ${busy || !newFp ? 'disabled' : ''}>${busy ? t('Updating…') : t('Verified, update trust')}</button>
          </div>
        </section>
      </div>`);
    }
  }

  if (ephemeral.noticeModalOpen) {
    parts.push(`<div class="modal-backdrop" data-action="notice-backdrop" data-testid="notice-modal-overlay">
      <section class="modal-dialog" data-testid="notice-modal" role="dialog" aria-modal="true" aria-labelledby="notice-modal-title">
        <button type="button" class="btn btn--icon btn--ghost modal-close" data-action="notice-close" aria-label="${esc(t('Close'))}">${icon('x')}</button>
        <div class="modal-head">
          <span class="modal-badge-icon modal-badge-icon--info">${icon('info')}</span>
          <div>
            <h2 id="notice-modal-title">${t('Data storage and transfer notice')}</h2>
            <p class="muted small">${t('Summary of how ReedAnyshare isolates and stores local and cloud sync data.')}</p>
          </div>
        </div>
        <ul class="notice-list">
          ${NOTICE_POINTS.map((point) => `<li><span class="notice-dot" aria-hidden="true"></span><span>${esc(t(point))}</span></li>`).join('')}
        </ul>
        <div class="form-actions">
          <button type="button" class="btn btn--primary" data-action="notice-close">${t('Close')}</button>
        </div>
      </section>
    </div>`);
  }

  if (ephemeral.certificateDialogOpen) {
    const cert = ephemeral.certificateInfo;
    const pinned = Boolean(cert?.pinned);
    const san = cert?.san_entries?.length ? cert.san_entries.join(', ') : '—';
    const fp = cert?.sha256_fingerprint ?? '';
    parts.push(`<div class="modal-backdrop" data-action="certificate-backdrop" data-testid="certificate-modal-overlay">
      <section class="modal-dialog" data-testid="certificate-dialog" role="dialog" aria-modal="true" aria-labelledby="cert-modal-title">
        <button type="button" class="btn btn--icon btn--ghost modal-close" data-action="certificate-close" aria-label="${esc(t('Close'))}">${icon('x')}</button>
        <div class="modal-head">
          <span class="modal-badge-icon modal-badge-icon--info">${icon('shield')}</span>
          <div>
            <h2 id="cert-modal-title">${t('Server certificate fingerprint')}</h2>
            <p class="muted small">${t('Compare this SHA-256 fingerprint character-by-character when setting up another device.')}</p>
          </div>
        </div>
        ${
          pinned
            ? `<dl class="kv modal-kv">
                <dt>${t('Connection address')}</dt><dd class="mono small">${esc(cert?.server_url ?? '—')}</dd>
                <dt>${t('SAN')}</dt><dd class="mono small">${esc(san)}</dd>
                <dt>${t('SHA-256 fingerprint')}</dt>
                <dd>
                  <div class="fingerprint-box">
                    <code class="mono small" data-testid="certificate-fingerprint">${esc(fp)}</code>
                    <button type="button" class="btn btn--ghost btn--small" data-action="copy-fingerprint" data-testid="copy-fingerprint">${icon(ephemeral.fingerprintCopied ? 'check' : 'copy')}<span>${ephemeral.fingerprintCopied ? t('Copied') : t('Copy fingerprint')}</span></button>
                  </div>
                </dd>
                ${cert?.not_before || cert?.not_after ? `<dt>${t('Validity')}</dt><dd class="mono small">${esc(cert?.not_before ?? '—')} → ${esc(cert?.not_after ?? '—')}</dd>` : ''}
              </dl>`
            : `<p class="muted small">${t('No pinned server certificate is configured yet.')}</p>`
        }
        <div class="form-actions">
          <button type="button" class="btn btn--primary" data-action="certificate-close">${t('Close')}</button>
        </div>
      </section>
    </div>`);
  }

  return parts.join('');
}
