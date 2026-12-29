import { t } from '../i18n';
import { icon } from '../icons';
import {
  classifyRecentErrors,
  describeRecentEvent,
  errorKey,
  formatRecentError,
  formatRelative,
  transferProgress,
} from '../state';
import { emptyStateHtml, esc, tPlural, type RenderContext } from './shared';

export function renderActivity(ctx: RenderContext): string {
  const { state, ephemeral, now } = ctx;
  const transfers = state.transfers;
  const { actionable, resolved } = classifyRecentErrors(state, ephemeral.dismissedErrorKeys);
  const events = state.recent_events;

  const activePill =
    transfers.length > 0
      ? `<span class="badge badge--progress">${esc(tPlural(transfers.length, '1 active', '{count} active', '{count} 项进行中'))}</span>`
      : '';

  const transfersHtml =
    transfers.length === 0
      ? `<div class="calm-row">
          <span class="calm-icon calm-icon--good">${icon('check-circle')}</span>
          <span>${t('All caught up — no active transfers.')}</span>
        </div>`
      : `<ul class="transfer-list">${transfers
          .map((transfer) => {
            const progress = transferProgress(transfer);
            const dirIcon = transfer.direction === 'upload' ? 'arrow-up-circle' : 'arrow-down-circle';
            return `<li class="transfer" data-testid="transfer-row">
              <div class="transfer-head">
                <span class="transfer-name">
                  <span class="transfer-dir transfer-dir--${transfer.direction}">${icon(dirIcon)}</span>
                  <span class="transfer-path mono" title="${esc(transfer.path)}">${esc(transfer.path)}</span>
                </span>
                <button type="button" class="btn btn--ghost btn--small" data-action="cancel-transfer" data-id="${esc(transfer.id)}" aria-label="${esc(t('Cancel transfer for {path}', { path: transfer.path }))}">${t('Cancel')}</button>
              </div>
              <div class="progress" role="progressbar" aria-label="${esc(progress.label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${progress.percent}">
                <div class="progress-bar" style="width:${progress.percent}%"></div>
              </div>
              <div class="transfer-meta"><span>${esc(progress.label)}</span></div>
            </li>`;
          })
          .join('')}</ul>`;

  const errorsHtml =
    actionable.length > 0
      ? `<section class="section-block section-block--danger" data-testid="recent-errors-card">
          <div class="section-block-head">
            <div class="section-block-title">
              <span class="section-icon section-icon--danger">${icon('alert-circle')}</span>
              <h2>${t('Action needed')}</h2>
              <span class="badge badge--danger">${actionable.length}</span>
            </div>
            <div class="section-block-actions">
              <button type="button" class="btn btn--ghost btn--small" data-action="dismiss-all-errors" data-testid="dismiss-all-errors">${t('Dismiss all')}</button>
              <button type="button" class="btn btn--small" data-action="go-diagnostics">${t('Run diagnostics')}</button>
            </div>
          </div>
          <ul class="error-list">${actionable
            .slice(0, 8)
            .map((err) => {
              const formatted = formatRecentError(err);
              const key = errorKey(err);
              return `<li class="error-item error-item--dismissible" data-testid="actionable-error-item">
                <span class="badge badge--danger">${esc(formatted.codeLabel)}</span>
                <span class="error-message" ${formatted.rawDetail ? `title="${esc(formatted.rawDetail)}"` : ''}>${esc(formatted.message)}</span>
                <span class="muted small">${esc(formatRelative(err.timestamp, now))}</span>
                <button type="button" class="btn btn--icon btn--ghost" data-action="dismiss-recent-error" data-error-key="${esc(key)}" title="${esc(t('Dismiss'))}" aria-label="${esc(t('Dismiss'))}">${icon('x')}</button>
              </li>`;
            })
            .join('')}</ul>
        </section>`
      : '';

  const resolvedHtml =
    resolved.length > 0
      ? `<details class="resolved-errors" data-testid="resolved-errors">
          <summary>${esc(t('Resolved history ({count})', { count: resolved.length }))}</summary>
          <ul class="error-list">${resolved
            .slice(0, 10)
            .map((err) => {
              const formatted = formatRecentError(err);
              return `<li class="error-item">
                <span class="badge badge--neutral">${esc(formatted.codeLabel)}</span>
                <span class="error-message muted">${esc(formatted.message)}</span>
                <span class="muted small">${esc(formatRelative(err.timestamp, now))}</span>
              </li>`;
            })
            .join('')}</ul>
        </details>`
      : '';

  const timelineHtml =
    events.length > 0
      ? `<ul class="timeline" data-testid="activity-timeline-list">${[...events]
          .reverse()
          .slice(0, 25)
          .map((event) => {
            const formatted = describeRecentEvent(event);
            return `<li class="timeline-item" data-testid="activity-event">
              <span class="timeline-icon timeline-icon--${formatted.tone}">${icon(formatted.icon)}</span>
              <div class="timeline-body">
                <div class="timeline-title">${esc(formatted.title)}</div>
                ${formatted.detail ? `<div class="timeline-detail muted small">${esc(formatted.detail)}</div>` : ''}
              </div>
              <span class="timeline-time muted small">${esc(formatRelative(event.timestamp, now))}</span>
            </li>`;
          })
          .join('')}</ul>`
      : state.last_synced_at !== null && state.link.phase === 'online'
        ? `<ul class="timeline" data-testid="activity-timeline-list">
            <li class="timeline-item" data-testid="activity-baseline">
              <span class="timeline-icon timeline-icon--good">${icon('check-circle')}</span>
              <div class="timeline-body">
                <div class="timeline-title">${t('Catalog synced')}</div>
                <div class="timeline-detail muted small">${esc(
                  tPlural(
                    state.entries.length,
                    '1 file up to date',
                    '{count} files up to date',
                    '共 {count} 个文件已同步',
                  ),
                )}</div>
              </div>
              <span class="timeline-time muted small">${esc(formatRelative(state.last_synced_at, now))}</span>
            </li>
          </ul>`
        : emptyStateHtml(
            'activity',
            t('No recent activity yet'),
            t('Sync activity will appear here as files change.'),
          );

  return `
    <div class="view-header">
      <div class="view-header-title">
        <h1>${t('Activity')}</h1>
        ${activePill}
      </div>
      <div class="view-header-actions">
        <button type="button" class="btn btn--small" data-action="refresh" data-testid="activity-refresh" ${ephemeral.busy ? 'disabled' : ''}>
          ${icon('refresh')}<span>${t('Refresh')}</span>
        </button>
      </div>
    </div>
    <div class="view-scroll">
      <div class="stack-lg">
        ${errorsHtml}
        <section class="section-block" data-testid="transfers-card">
          <div class="section-block-head">
            <h2>${t('Transfers')}</h2>
          </div>
          ${transfersHtml}
        </section>
        <section class="section-block" data-testid="activity-timeline">
          <div class="section-block-head">
            <h2>${t('Recent activity')}</h2>
          </div>
          ${timelineHtml}
        </section>
        ${resolvedHtml}
      </div>
    </div>`;
}
