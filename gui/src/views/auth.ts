import { languageOptions, t } from '../i18n';
import { icon } from '../icons';
import { describeLink, displayServerUrl, serverHostLabel } from '../state';
import { renderOnboardingStepper } from './onboarding';
import { esc, type RenderContext } from './shared';

function renderLoginFormBody(ctx: RenderContext, showCancel: boolean): string {
  const { state, ephemeral } = ctx;
  const busy = ephemeral.loginBusy;
  const displayUrl = displayServerUrl(ephemeral.onboarding, state.account.server_url);
  const host = serverHostLabel(displayUrl);
  const sanOrigin = serverHostLabel(ephemeral.onboarding?.server_url ?? null);
  const pillTitle = sanOrigin && sanOrigin !== host ? `SAN: ${sanOrigin}` : '';
  const canProbeRootOnLogin = ephemeral.onboarding?.remote_root_configured !== false;
  const canChangeServer = !showCancel && ephemeral.onboarding !== null;

  return `
    <div class="auth-brand">
      <span class="login-picture" aria-hidden="true">
        <img class="login-mark login-mark--light" src="/app-icon-light.png" alt="" />
        <img class="login-mark login-mark--dark" src="/app-icon-dark.png" alt="" />
      </span>
      <h2 id="login-title">${showCancel ? t('Switch ReedAnyshare account') : t('Sign in to ReedAnyshare')}</h2>
      <p class="muted small">${t('Sign in with your ReedAnyshare account to sync files on this device.')}</p>
      ${
        host || canChangeServer
          ? `<div class="auth-host-row">
              ${host ? `<span class="auth-host-pill mono" ${pillTitle ? `title="${esc(pillTitle)}"` : ''}>${icon('shield')}<span>${esc(host)}</span></span>` : ''}
              ${canChangeServer ? `<button type="button" class="btn btn--ghost btn--small" data-action="onboarding-change-server" data-testid="change-server-btn" ${busy ? 'disabled' : ''}>${t('Change server')}</button>` : ''}
            </div>`
          : ''
      }
    </div>
    <form class="login-form" data-login-form data-preserve novalidate>
      <label class="field" for="login-username">
        <span>${t('Username')}</span>
        <input id="login-username" name="username" type="text" autocomplete="username" data-login-username value="${esc(ephemeral.loginUsername)}" ${busy ? 'disabled' : ''} />
      </label>
      <label class="field" for="login-password">
        <span>${t('Password')}</span>
        <input id="login-password" name="password" type="password" autocomplete="current-password" data-login-password value="${esc(ephemeral.loginPassword)}" ${busy ? 'disabled' : ''} />
      </label>
      ${
        canProbeRootOnLogin
          ? `<label class="check">
              <input type="checkbox" data-login-probe ${ephemeral.loginProbeRoot ? 'checked' : ''} ${busy ? 'disabled' : ''} />
              <span>${t('Verify the sync root after signing in')}</span>
            </label>`
          : ''
      }
      <label class="check">
        <input type="checkbox" data-login-remember data-testid="login-remember" ${ephemeral.loginRememberPassword ? 'checked' : ''} ${busy ? 'disabled' : ''} />
        <span>${t('Save password to system keychain / credential manager (keep syncing after restart)')}</span>
      </label>
      <p class="hint">${t('Reuse the web login flow; the password is stored only in the OS credential store when checked.')}</p>
      ${ephemeral.loginError ? `<p class="inline-error" role="alert" data-testid="login-error">${esc(ephemeral.loginError)}</p>` : ''}
      <div class="form-actions form-actions--stack">
        <button type="submit" class="btn btn--primary btn--wide" ${busy ? 'disabled' : ''}>${busy ? t('Signing in…') : t('Sign in')}</button>
        ${showCancel ? `<button type="button" class="btn btn--ghost btn--wide" data-action="login-close">${t('Cancel')}</button>` : ''}
      </div>
    </form>`;
}

export function renderAuthScreen(ctx: RenderContext, mode: 'full' | 'modal'): string {
  const { state, ephemeral, now } = ctx;
  if (mode === 'modal') {
    return `<div class="modal-backdrop" data-action="login-backdrop" data-testid="login-overlay">
      <section class="login-card login-card--modal" data-testid="login-card" role="dialog" aria-modal="true" aria-labelledby="login-title">
        <button type="button" class="btn btn--icon btn--ghost modal-close" data-action="login-close" data-testid="login-close" aria-label="${esc(t('Close'))}" title="${esc(t('Close (Esc)'))}">${icon('x')}</button>
        ${renderLoginFormBody(ctx, true)}
      </section>
    </div>`;
  }

  const linkNotice =
    state.link.phase === 'degraded'
      ? `<div class="auth-notice" role="status" data-testid="link-banner" data-tone="danger">
          <span class="auth-notice-text">${icon('wifi-off')}<span>${esc(describeLink(state, now).title)}</span></span>
          <button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>
        </div>`
      : '';

  return `<div class="auth-shell" data-testid="auth-screen" data-onboarding-step="login">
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
      ${ephemeral.onboarding ? renderOnboardingStepper('login') : ''}
      ${linkNotice}
      <section class="login-card" data-testid="login-card" aria-labelledby="login-title">
        ${renderLoginFormBody(ctx, false)}
      </section>
    </main>
  </div>`;
}
