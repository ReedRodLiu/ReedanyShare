import { activeLanguage, t } from '../i18n';
import { fileIconForPath, icon, stateIconName } from '../icons';
import {
  countEntryStates,
  describeLink,
  directoryExists,
  entryStateMeta,
  filterEntries,
  formatAbsolute,
  formatBytes,
  formatRelative,
  listDirectory,
  normalizeDirectoryPath,
  pathSegments,
  virtualWindow,
  watermarkText,
  FILE_ROW_HEIGHT,
  type DirectoryListing,
  type FolderListingRow,
} from '../state';
import { ENTRY_STATES, type CatalogEntry, type EntryState } from '../types';
import { emptyStateHtml, esc, tPair, tPlural, type RenderContext } from './shared';

type ListRow = { kind: 'folder'; folder: FolderListingRow } | { kind: 'file'; entry: CatalogEntry };

export interface FilesDomCache {
  get(key: string): string | undefined;
  set(key: string, value: string): void;
  delete(key: string): void;
}

export function ensureFilesShell(panel: HTMLElement, cache: FilesDomCache): void {
  if (panel.querySelector('[data-files-scroller]')) return;
  panel.innerHTML = `
    <div class="view-header files-header">
      <div class="files-breadcrumb-wrap" data-slot="files-breadcrumb" data-testid="files-breadcrumb"></div>
      <div class="files-header-actions" data-preserve>
        <label class="search-box">
          <span class="search-box-icon">${icon('search')}</span>
          <span class="sr-only">${t('Search files')}</span>
          <input type="search" data-file-search placeholder="${esc(t('Search files…'))}" autocomplete="off" />
          <kbd class="search-kbd" data-search-kbd aria-hidden="true">⌘K</kbd>
          <button type="button" class="search-clear" data-action="clear-search" aria-label="${esc(t('Clear search'))}" hidden>${icon('x')}</button>
        </label>
        <button type="button" class="btn btn--small" data-action="open-sync-root" data-testid="open-sync-root" title="${esc(t('Open local sync folder'))}">
          ${icon('folder-open')}<span>${t('Open folder')}</span>
        </button>
      </div>
    </div>
    <div data-slot="files-attention"></div>
    <div class="files-toolbar" data-preserve>
      <div class="filter-pills" role="group" aria-label="${esc(t('Filter by sync state'))}" data-slot="files-pills"></div>
      <label class="sort-select">
        <span class="sr-only">${t('Sort')}</span>
        <select data-file-sort aria-label="${esc(t('Sort'))}">
          <option value="path">${t('Name A–Z')}</option>
          <option value="size">${t('Size (largest first)')}</option>
          <option value="state">${t('Sync state')}</option>
        </select>
      </label>
    </div>
    <div class="files-workspace" data-files-workspace>
      <div class="files-pane">
        <div class="file-columns" aria-hidden="true">
          <span>${t('Name')}</span>
          <span>${t('Status')}</span>
          <span class="col-modified">${t('Modified')}</span>
          <span class="col-size">${t('Size')}</span>
          <span></span>
        </div>
        <div class="file-list" data-files-scroller role="list" aria-label="${esc(t('Files'))}" tabindex="0" data-testid="file-list">
          <div class="file-list-inner" data-files-inner></div>
        </div>
        <div class="files-footer" data-slot="files-summary" aria-live="polite"></div>
      </div>
      <aside class="file-inspector" data-slot="files-inspector" data-testid="file-inspector" aria-label="${esc(t('File details'))}" hidden></aside>
    </div>`;
  cache.delete('slot:files-breadcrumb');
  cache.delete('slot:files-attention');
  cache.delete('slot:files-pills');
  cache.delete('slot:files-summary');
  cache.delete('slot:files-inspector');
}

function writeSlot(
  panel: HTMLElement,
  cache: FilesDomCache,
  slotName: string,
  html: string,
): void {
  const el = panel.querySelector<HTMLElement>(`[data-slot="${slotName}"]`);
  if (!el) return;
  const key = `slot:${slotName}`;
  if (cache.get(key) === html) return;
  cache.set(key, html);
  el.innerHTML = html;
}

function renderAttentionHtml(ctx: RenderContext): string {
  const { state, ephemeral, now } = ctx;
  if (state.link.phase === 'degraded') {
    const banner = describeLink(state, now);
    return `<div class="attention-strip attention-strip--danger" role="status" data-testid="attention-strip">
      <span class="attention-copy">${icon('wifi-off')}<span><strong>${esc(banner.title)}</strong> · ${esc(banner.detail)}</span></span>
      <button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>
    </div>`;
  }
  if (state.conflicts.length > 0) {
    const count = state.conflicts.length;
    return `<div class="attention-strip attention-strip--danger" role="status" data-testid="attention-strip">
      <span class="attention-copy">${icon('alert-triangle')}<span>${esc(
        tPlural(count, '1 file has a sync conflict and needs a decision.', '{count} files have sync conflicts and need a decision.', '{count} 个文件存在同步冲突，需要处理。'),
      )}</span></span>
      <button type="button" class="btn btn--small btn--danger-soft" data-action="go-conflicts">${t('Review conflicts')}</button>
    </div>`;
  }
  if (state.paused) {
    return `<div class="attention-strip attention-strip--warn" role="status" data-testid="attention-strip">
      <span class="attention-copy">${icon('pause')}<span>${t('Sync is paused. Local changes will wait until you resume.')}</span></span>
      <button type="button" class="btn btn--small" data-action="toggle-pause" ${ephemeral.busy ? 'disabled' : ''}>${t('Resume sync')}</button>
    </div>`;
  }
  if (state.link.polling_fallback) {
    return `<div class="attention-strip attention-strip--warn" role="status" data-testid="attention-strip">
      <span class="attention-copy">${icon('alert-circle')}<span>${t('Live updates are temporarily unavailable; refreshing periodically.')}</span></span>
      <button type="button" class="btn btn--small" data-action="reconnect" ${ephemeral.busy ? 'disabled' : ''}>${t('Reconnect')}</button>
    </div>`;
  }
  if (state.transfers.length > 0) {
    const count = state.transfers.length;
    return `<div class="attention-strip attention-strip--progress" role="status" data-testid="attention-strip">
      <span class="attention-copy">${icon('download')}<span>${esc(
        tPlural(count, '1 transfer in progress.', '{count} transfers in progress.', '正在进行 {count} 项文件传输。'),
      )}</span></span>
      <button type="button" class="btn btn--small" data-action="go-activity">${t('View activity')}</button>
    </div>`;
  }
  return '';
}

function renderBreadcrumbHtml(
  searching: boolean,
  listing: DirectoryListing,
  query: string,
  stateFilter: EntryState | 'all',
): string {
  if (searching) {
    const scope =
      stateFilter !== 'all'
        ? t('Filtered by: {state}', { state: entryStateMeta(stateFilter).label })
        : t('Search results for “{query}”', { query: query.trim() });
    return `<div class="breadcrumb-bar">
      <span class="mode-chip">${icon('search')}<span>${esc(scope)}</span></span>
      <button type="button" class="btn btn--ghost btn--small" data-action="clear-filters">${t('Reset')}</button>
    </div>`;
  }
  const segments = pathSegments(listing.path);
  const crumbs: string[] = [
    `<button type="button" class="crumb ${segments.length === 0 ? 'crumb--current' : ''}" data-action="open-folder" data-folder-path="" ${segments.length === 0 ? 'aria-current="page"' : ''}>${t('Files')}</button>`,
  ];
  segments.forEach((segment, index) => {
    const path = segments.slice(0, index + 1).join('/');
    const current = index === segments.length - 1;
    crumbs.push(
      `<span class="crumb-sep" aria-hidden="true">${icon('chevron-right')}</span><button type="button" class="crumb ${current ? 'crumb--current' : ''}" data-action="open-folder" data-folder-path="${esc(path)}" ${current ? 'aria-current="page"' : ''}>${esc(segment)}</button>`,
    );
  });
  return `<div class="breadcrumb-bar">
    ${segments.length > 0 ? `<button type="button" class="btn btn--icon btn--ghost folder-up" data-action="folder-up" data-testid="folder-up" title="${esc(t('Go up (Backspace)'))}" aria-label="${esc(t('Go up'))}">${icon('arrow-up')}</button>` : ''}
    <nav class="breadcrumb" aria-label="${esc(t('Folder path'))}">${crumbs.join('')}</nav>
  </div>`;
}

function renderFilterPillsHtml(
  entries: readonly CatalogEntry[],
  activeState: EntryState | 'all',
): string {
  const counts = countEntryStates(entries);
  const pills: string[] = [
    `<button type="button" class="pill ${activeState === 'all' ? 'pill--active' : ''}" data-action="filter-state" data-state-value="all" aria-pressed="${activeState === 'all' ? 'true' : 'false'}">${t('All')} <span class="pill-count">${entries.length}</span></button>`,
  ];
  for (const state of ENTRY_STATES) {
    const count = counts[state];
    if (count === 0 && activeState !== state) continue;
    const meta = entryStateMeta(state);
    const active = activeState === state;
    pills.push(
      `<button type="button" class="pill pill--${meta.tone} ${active ? 'pill--active' : ''}" data-action="filter-state" data-state-value="${state}" aria-pressed="${active ? 'true' : 'false'}">
        <span class="pill-icon">${icon(stateIconName(state))}</span>
        <span>${esc(meta.label)}</span>
        <span class="pill-count">${count}</span>
      </button>`,
    );
  }
  return pills.join('');
}

function renderInspectorHtml(
  entry: CatalogEntry | null,
  syncRoot: string,
  now: number,
): string {
  if (!entry) return '';
  const meta = entryStateMeta(entry.state);
  const segments = pathSegments(entry.relative_path);
  const fileName = segments[segments.length - 1] ?? entry.relative_path;
  const parentDir = segments.slice(0, -1).join('/') || t('Root folder');
  const fileIcon = fileIconForPath(entry.relative_path);

  return `
    <div class="inspector-head">
      <div class="inspector-title-row">
        <span class="inspector-file-icon">${icon(fileIcon)}</span>
        <div class="inspector-title-copy">
          <h3>${esc(fileName)}</h3>
          <p class="muted small">${esc(parentDir)}</p>
        </div>
      </div>
      <button type="button" class="btn btn--icon btn--ghost" data-action="close-inspector" aria-label="${esc(t('Close details'))}" title="${esc(t('Close (Esc)'))}">${icon('x')}</button>
    </div>
    <div class="inspector-status inspector-status--${meta.tone}">
      <span class="badge badge--${meta.tone}">
        <span class="badge-icon">${icon(stateIconName(entry.state))}</span>
        <span>${esc(meta.label)}</span>
      </span>
      <p class="small">${esc(meta.description)}</p>
    </div>
    <div class="inspector-actions">
      <button type="button" class="btn btn--small btn--primary" data-action="reveal-file" data-path="${esc(entry.relative_path)}" data-testid="inspector-reveal" ${syncRoot ? '' : 'disabled'}>
        ${icon('external-link')}<span>${t('Reveal in folder')}</span>
      </button>
      <button type="button" class="btn btn--small" data-action="copy-text" data-copy-value="${esc(entry.relative_path)}" data-testid="inspector-copy-path">
        ${icon('copy')}<span>${t('Copy path')}</span>
      </button>
    </div>
    <dl class="inspector-kv">
      <dt>${t('Path')}</dt><dd class="mono">${esc(entry.relative_path)}</dd>
      <dt>${t('Size')}</dt><dd>${esc(formatBytes(entry.size))}</dd>
      <dt>${t('Modified')}</dt><dd title="${esc(formatAbsolute(entry.mtime))}">${esc(formatRelative(entry.mtime, now))} · <span class="muted">${esc(formatAbsolute(entry.mtime))}</span></dd>
      <dt>${t('Offline pin')}</dt><dd>${entry.pinned ? t('Pinned on this device') : t('Managed automatically')}</dd>
    </dl>
    <details class="inspector-tech" data-testid="inspector-tech">
      <summary>${t('Technical details')}</summary>
      <dl class="inspector-kv inspector-kv--compact">
        ${entry.record_id ? `<dt>${t('Record ID')}</dt><dd class="mono">${esc(entry.record_id)}</dd>` : ''}
        ${entry.sha256 ? `<dt>SHA-256</dt><dd class="mono">${esc(entry.sha256)}</dd>` : ''}
        ${entry.record_name ? `<dt>${t('Record name')}</dt><dd class="mono">${esc(entry.record_name)}</dd>` : ''}
        ${entry.content_name ? `<dt>${t('Content name')}</dt><dd class="mono">${esc(entry.content_name)}</dd>` : ''}
        ${entry.path ? `<dt>${t('Local path')}</dt><dd class="mono">${esc(entry.path)}</dd>` : ''}
      </dl>
    </details>`;
}

export function renderFilesView(
  panel: HTMLElement,
  ctx: RenderContext,
  cache: FilesDomCache,
): void {
  ensureFilesShell(panel, cache);
  const { state, ephemeral, now } = ctx;

  // Sync toolbar inputs without destroying focus.
  const search = panel.querySelector<HTMLInputElement>('[data-file-search]');
  if (search && search.value !== ephemeral.fileFilters.query) {
    search.value = ephemeral.fileFilters.query;
  }
  const kbd = panel.querySelector<HTMLElement>('[data-search-kbd]');
  const clearSearch = panel.querySelector<HTMLButtonElement>('[data-action="clear-search"]');
  const hasQuery = ephemeral.fileFilters.query.trim() !== '';
  if (kbd) kbd.hidden = hasQuery;
  if (clearSearch) clearSearch.hidden = !hasQuery;

  const openRootBtn = panel.querySelector<HTMLButtonElement>('[data-action="open-sync-root"]');
  if (openRootBtn) openRootBtn.disabled = state.sync_root.trim() === '';

  const sortSelect = panel.querySelector<HTMLSelectElement>('[data-file-sort]');
  if (sortSelect && sortSelect.value !== ephemeral.fileFilters.sort) {
    sortSelect.value = ephemeral.fileFilters.sort;
  }

  writeSlot(panel, cache, 'files-attention', renderAttentionHtml(ctx));
  writeSlot(
    panel,
    cache,
    'files-pills',
    renderFilterPillsHtml(state.entries, ephemeral.fileFilters.state),
  );

  renderFileRows(panel, ctx, cache);

  // Sync File Inspector visibility & contents.
  const workspace = panel.querySelector<HTMLElement>('[data-files-workspace]');
  const inspector = panel.querySelector<HTMLElement>('[data-slot="files-inspector"]');
  const selectedEntry = ephemeral.selectedFilePath
    ? state.entries.find((e) => e.relative_path === ephemeral.selectedFilePath) ?? null
    : null;
  if (inspector && workspace) {
    if (!selectedEntry) {
      inspector.hidden = true;
      workspace.classList.remove('files-workspace--inspected');
      writeSlot(panel, cache, 'files-inspector', '');
    } else {
      inspector.hidden = false;
      workspace.classList.add('files-workspace--inspected');
      writeSlot(
        panel,
        cache,
        'files-inspector',
        renderInspectorHtml(selectedEntry, state.sync_root, now),
      );
    }
  }
}

export function renderFileRows(
  panel: HTMLElement,
  ctx: RenderContext,
  cache: FilesDomCache,
): void {
  const { state, ephemeral, now } = ctx;
  const scroller = panel.querySelector<HTMLElement>('[data-files-scroller]');
  const inner = panel.querySelector<HTMLElement>('[data-files-inner]');
  if (!scroller || !inner) return;

  const all = state.entries;
  const searching =
    ephemeral.fileFilters.query.trim() !== '' || ephemeral.fileFilters.state !== 'all';
  if (!searching && ephemeral.currentDir !== '' && !directoryExists(all, ephemeral.currentDir)) {
    ephemeral.currentDir = '';
    ephemeral.fileScrollTop = 0;
  }

  const listing = listDirectory(all, ephemeral.currentDir, ephemeral.fileFilters.sort);
  const filteredFiles = filterEntries(all, ephemeral.fileFilters);
  const rows: ListRow[] = searching
    ? filteredFiles.map((entry) => ({ kind: 'file', entry }))
    : [
        ...listing.folders.map((folder): ListRow => ({ kind: 'folder', folder })),
        ...listing.files.map((entry): ListRow => ({ kind: 'file', entry })),
      ];

  writeSlot(
    panel,
    cache,
    'files-breadcrumb',
    renderBreadcrumbHtml(
      searching,
      listing,
      ephemeral.fileFilters.query,
      ephemeral.fileFilters.state,
    ),
  );

  const viewportHeight =
    scroller.clientHeight > 0 ? scroller.clientHeight : ephemeral.fileViewportHeight;
  const slice = virtualWindow(rows.length, ephemeral.fileScrollTop, viewportHeight, FILE_ROW_HEIGHT);

  let body: string;
  if (all.length === 0) {
    if (state.link.phase === 'connecting') {
      body = emptyStateHtml(
        'refresh',
        t('Loading your files…'),
        t('Waiting for the sync service to finish loading your catalog.'),
      );
    } else if (state.cached || state.last_synced_at !== null) {
      body = emptyStateHtml(
        'wifi-off',
        t('No files in the last synced catalog'),
        t('Reconnect to refresh your file list. Your local folder is never modified while offline.'),
      );
    } else {
      body = emptyStateHtml(
        'folder',
        t('No files synced yet'),
        t('Files added to your ReedAnyshare folder will appear here automatically.'),
      );
    }
  } else if (rows.length === 0) {
    body = searching
      ? emptyStateHtml(
          'search',
          t('No matching files'),
          t('Try another search term or clear the active filter.'),
          `<button type="button" class="btn btn--small" data-action="clear-filters">${t('Clear filters')}</button>`,
        )
      : emptyStateHtml(
          'folder',
          t('This folder is empty'),
          t('There are no files directly in this folder.'),
        );
  } else {
    const renderedRows: string[] = [];
    for (let index = slice.start; index < slice.end; index += 1) {
      const row = rows[index];
      if (row.kind === 'folder') {
        const folder = row.folder;
        const agg = folder.aggregate;
        const aggIcon = agg.tone === 'good' ? 'check-circle' : agg.tone === 'danger' ? 'alert-circle' : agg.tone === 'progress' ? 'arrow-down-circle' : agg.tone === 'warn' ? 'arrow-up-circle' : 'cloud';
        const filePart = tPlural(folder.fileCount, '1 file', '{count} files', '{count} 个文件');
        const detail = `${filePart}${folder.subfolderCount > 0 ? ` · ${tPlural(folder.subfolderCount, '1 subfolder', '{count} subfolders', '{count} 个子文件夹')}` : ''}`;
        renderedRows.push(`<div class="file-row folder-row" role="listitem" data-testid="folder-row" data-folder-path="${esc(folder.path)}" style="top:${index * FILE_ROW_HEIGHT}px;height:${FILE_ROW_HEIGHT}px" aria-label="${esc(`${folder.path}/ — ${agg.label}`)}">
          <button type="button" class="folder-open" data-action="open-folder" data-folder-path="${esc(folder.path)}">
            <span class="folder-icon">${icon('folder-filled')}</span>
            <span class="file-main">
              <span class="file-name folder-name">${esc(folder.name)}</span>
              <span class="file-sub">${esc(detail)}</span>
            </span>
            <span class="badge badge--${agg.tone}" data-state="${esc(agg.tone)}" title="${esc(t('{count} files beneath this folder', { count: folder.fileCount }))}">
              <span class="badge-icon">${icon(aggIcon)}</span>
              <span>${esc(agg.label)}</span>
            </span>
            <span class="col-modified muted small">—</span>
            <span class="col-size muted small">—</span>
            <span class="row-chevron">${icon('chevron-right')}</span>
          </button>
        </div>`);
        continue;
      }

      const entry = row.entry;
      const meta = entryStateMeta(entry.state);
      const segments = pathSegments(entry.relative_path);
      const fileName = segments[segments.length - 1] ?? entry.relative_path;
      const parentDir = segments.slice(0, -1).join('/');
      const selected = ephemeral.selectedFilePath === entry.relative_path;
      const fileIcon = fileIconForPath(entry.relative_path);
      const modifiedRel = entry.mtime > 0 ? formatRelative(entry.mtime, now) : '—';
      const modifiedAbs = entry.mtime > 0 ? formatAbsolute(entry.mtime) : '';

      renderedRows.push(`<div class="file-row ${selected ? 'file-row--selected' : ''}" role="listitem" data-testid="file-row" data-entry-state="${esc(entry.state)}" data-file-path="${esc(entry.relative_path)}" data-action="select-file" data-path="${esc(entry.relative_path)}" style="top:${index * FILE_ROW_HEIGHT}px;height:${FILE_ROW_HEIGHT}px" aria-label="${esc(`${entry.relative_path} — ${meta.label}`)}">
        <span class="file-icon">${icon(fileIcon)}</span>
        <span class="file-main" title="${esc(entry.relative_path)}">
          <span class="file-name">${esc(fileName)}</span>
          ${entry.pinned ? `<span class="file-pin" title="${esc(t('Pinned offline'))}">${icon('pin')}</span>` : ''}
          ${searching && parentDir ? `<span class="file-sub file-sub--path">${esc(parentDir)}</span>` : ''}
        </span>
        <span class="badge badge--${meta.tone}" data-state="${esc(entry.state)}" title="${esc(meta.description)}" aria-label="${esc(t('State: {label}', { label: meta.label }))}">
          <span class="badge-icon">${icon(stateIconName(entry.state))}</span>
          <span>${esc(meta.label)}</span>
        </span>
        <span class="col-modified muted small" title="${esc(modifiedAbs)}">${esc(modifiedRel)}</span>
        <span class="col-size">${esc(formatBytes(entry.size))}</span>
        <button type="button" class="btn btn--icon btn--ghost row-reveal" data-action="reveal-file" data-path="${esc(entry.relative_path)}" title="${esc(t('Reveal in folder'))}" aria-label="${esc(t('Reveal {name} in folder', { name: fileName }))}" ${state.sync_root ? '' : 'disabled'}>${icon('external-link')}</button>
      </div>`);
    }
    body = renderedRows.join('');
  }

  inner.style.height = slice.totalHeight > 0 ? `${slice.totalHeight}px` : 'auto';
  inner.innerHTML = body;

  const summaryText =
    all.length === 0
      ? t('0 files')
      : searching
        ? activeLanguage() === 'zh-CN'
          ? t('共匹配 {shown} / {total} 个文件', { shown: filteredFiles.length, total: all.length })
          : `Showing ${filteredFiles.length} of ${all.length} files`
        : listing.folders.length > 0
          ? tPair(
              listing.folders.length,
              listing.files.length,
              (oneF, oneFi) =>
                `${listing.folders.length} folder${oneF ? '' : 's'} · ${listing.files.length} file${oneFi ? '' : 's'}`,
              '{folders} 个文件夹 · {files} 个文件',
            )
          : tPlural(filteredFiles.length, '1 file', '{count} files', '{count} 个文件');

  const watermark =
    state.cached || state.link.phase !== 'online'
      ? `<span class="muted small">${esc(watermarkText(state, now))}</span>`
      : '';
  writeSlot(
    panel,
    cache,
    'files-summary',
    `<span>${esc(summaryText)}</span>${watermark}`,
  );
  scroller.setAttribute('aria-rowcount', String(rows.length));
}

export function normalizeTargetDir(folderPath: string, entries: readonly CatalogEntry[]): string | null {
  const next = normalizeDirectoryPath(folderPath);
  if (next !== '' && !directoryExists(entries, next)) return null;
  return next;
}
