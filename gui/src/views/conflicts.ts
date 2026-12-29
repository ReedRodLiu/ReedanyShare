import { t } from '../i18n';
import { icon, type IconName } from '../icons';
import { conflictSummary, pathSegments, resolveChoices } from '../state';
import { emptyStateHtml, esc, tPlural, type RenderContext } from './shared';

const CHOICE_ICON: Record<string, IconName> = {
  keep_local: 'laptop',
  keep_remote: 'cloud',
  keep_both: 'layers',
};

export function renderConflicts(ctx: RenderContext): string {
  const { state, ephemeral, online } = ctx;
  const conflicts = state.conflicts;
  const openBadge =
    conflicts.length > 0
      ? `<span class="badge badge--danger">${esc(tPlural(conflicts.length, '1 open', '{count} open', '{count} 项待处理'))}</span>`
      : '';

  const offlineNote = online
    ? ''
    : `<div class="attention-strip attention-strip--warn" role="status" data-testid="conflict-offline">
        <span class="attention-copy">${icon('wifi-off')}<span>${t('Reconnect before resolving conflicts. Decisions are not queued while offline.')}</span></span>
        <button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>
      </div>`;

  const errorNote = ephemeral.conflictError
    ? `<p class="inline-error" role="alert" data-testid="conflict-error">${esc(ephemeral.conflictError)}</p>`
    : '';

  if (conflicts.length === 0) {
    return `
      <div class="view-header">
        <div class="view-header-title"><h1>${t('Conflicts')}</h1></div>
      </div>
      <div class="view-scroll">
        <div class="stack-lg">
          ${errorNote}
          <div class="section-block">
            ${emptyStateHtml(
              'check-circle',
              t('No conflicts'),
              t('Every file has a single resolved version. New conflicts appear here automatically if two edits collide.'),
            )}
          </div>
        </div>
      </div>`;
  }

  const cards = conflicts
    .map((conflict, index) => {
      const path = conflict.relative_path;
      const segments = pathSegments(path);
      const fileName = segments[segments.length - 1] ?? path;
      const parentDir = segments.slice(0, -1).join('/');
      const selected = ephemeral.conflictSelections[path];
      const busy = ephemeral.conflictBusy === path;
      const anyBusy = ephemeral.conflictBusy !== null;
      const disabled = !online || anyBusy;
      const group = `resolve-${index}`;

      const options = resolveChoices()
        .map((option) => {
          const choiceIcon = CHOICE_ICON[option.value] ?? 'file';
          return `<label class="choice">
            <input type="radio" name="${group}" value="${option.value}" data-conflict-choice data-path="${esc(path)}" ${selected === option.value ? 'checked' : ''} ${disabled || busy ? 'disabled' : ''} />
            <span class="choice-icon">${icon(choiceIcon)}</span>
            <span class="choice-body">
              <span class="choice-label">${esc(option.label)}</span>
              <span class="choice-desc">${esc(option.description)}</span>
            </span>
          </label>`;
        })
        .join('');

      const heads =
        conflict.head_record_ids.length > 0
          ? `<details class="conflict-heads-details">
              <summary>${t('Version identifiers ({count})', { count: conflict.head_record_ids.length })}</summary>
              <div class="head-list" aria-label="${esc(t('Conflicting remote heads'))}">
                ${conflict.head_record_ids
                  .map(
                    (id, i) =>
                      `<span class="chip mono" title="${esc(id)}">${esc(t('Version {index} · {id}', { index: i + 1, id: id.slice(0, 12) }))}</span>`,
                  )
                  .join('')}
              </div>
            </details>`
          : '';

      return `<section class="card conflict-card" data-testid="conflict-card" data-conflict-path="${esc(path)}">
        <div class="conflict-head">
          <div class="conflict-file">
            <span class="conflict-file-icon">${icon('alert-triangle')}</span>
            <div class="conflict-file-copy">
              <h3>${esc(fileName)}</h3>
              <p class="muted small">${parentDir ? `${esc(parentDir)} · ` : ''}${esc(conflictSummary(conflict))}</p>
            </div>
          </div>
          <span class="badge badge--danger">${t('Conflict')}</span>
        </div>
        <fieldset class="choice-group" ${disabled ? 'disabled' : ''}>
          <legend>${t('Choose which version to keep for this file:')}</legend>
          ${options}
        </fieldset>
        <div class="conflict-foot">
          ${heads}
          <button type="button" class="btn btn--primary" data-action="resolve-conflict" data-path="${esc(path)}" ${!online || !selected || anyBusy ? 'disabled' : ''}>${busy ? t('Resolving…') : t('Resolve conflict')}</button>
        </div>
      </section>`;
    })
    .join('');

  return `
    <div class="view-header">
      <div class="view-header-title">
        <h1>${t('Conflicts')}</h1>
        ${openBadge}
      </div>
    </div>
    <div class="view-scroll">
      <div class="stack-lg">
        ${offlineNote}
        ${errorNote}
        <div class="conflict-list">${cards}</div>
      </div>
    </div>`;
}
