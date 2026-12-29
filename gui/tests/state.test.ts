import { describe, expect, it } from 'vitest';
import { setActiveLanguage } from '../src/i18n';
import { ENTRY_STATES } from '../src/types';
import {
  accountLabel,
  buildSettingsUpdate,
  classifyRecentErrors,
  compactStatusSummary,
  conflictSummary,
  countEntryStates,
  describeError,
  describeLink,
  describeRecentEvent,
  diagnosticsSummary,
  directoryExists,
  displayServerUrl,
  entryStateMeta,
  errorKey,
  folderAggregate,
  formatAuthMode,
  formatRecentError,
  listDirectory,
  normalizeDirectoryPath,
  pathSegments,
  filterEntries,
  formatAbsolute,
  formatBytes,
  formatRelative,
  loginValidation,
  normalizeState,
  RESOLVE_CHOICES,
  resolveChoiceLabel,
  serverHostLabel,
  settingsDraftFrom,
  transferProgress,
  virtualWindow,
  watermarkText,
  FILE_OVERSCAN,
  FILE_ROW_HEIGHT,
} from '../src/state';
import { entry, makeState } from './fixtures';

describe('six-state mapping', () => {
  it('maps every contract entry state to a distinct, accessible badge', () => {
    expect(ENTRY_STATES).toEqual([
      'online_only',
      'downloading',
      'downloaded',
      'always_keep',
      'pending_upload',
      'conflict',
    ]);
    const labels = ENTRY_STATES.map((state) => entryStateMeta(state).label);
    const tones = ENTRY_STATES.map((state) => entryStateMeta(state).tone);
    const glyphs = ENTRY_STATES.map((state) => entryStateMeta(state).glyph);
    expect(new Set(labels).size).toBe(6);
    expect(new Set(glyphs).size).toBe(6);
    expect(entryStateMeta('conflict')).toMatchObject({ label: 'Conflict', tone: 'danger' });
    expect(entryStateMeta('pending_upload')).toMatchObject({ tone: 'warn' });
    expect(entryStateMeta('downloading')).toMatchObject({ tone: 'progress' });
    expect(tones.every((tone) => tone.length > 0)).toBe(true);
  });

  it('falls back to a neutral badge for unknown states from newer cores', () => {
    const meta = entryStateMeta('archived');
    expect(meta).toMatchObject({ label: 'archived', tone: 'neutral', glyph: '?' });
    expect(entryStateMeta('')).toMatchObject({ label: 'Unknown state', tone: 'neutral' });
  });

  it('counts entries per state and ignores unknown states', () => {
    const counts = countEntryStates([
      entry({ state: 'downloaded' }),
      entry({ state: 'downloaded' }),
      entry({ state: 'conflict' }),
      entry({ state: 'archived' as never }),
    ]);
    expect(counts).toMatchObject({ downloaded: 2, conflict: 1, always_keep: 0, downloading: 0 });
  });
});

describe('normalizeState', () => {
  it('produces a safe connecting state from garbage input', () => {
    const state = normalizeState(null);
    expect(state.link.phase).toBe('connecting');
    expect(state.link.retry_attempt).toBe(0);
    expect(state.entries).toEqual([]);
    expect(state.conflicts).toEqual([]);
    expect(state.settings).toBeNull();
    expect(state.account).toMatchObject({ authenticated: false, configured: true });
  });

  it('keeps valid snake_case state untouched and drops malformed list items', () => {
    const raw = makeState({
      cached: true,
      entries: [entry({ relative_path: 'a.txt', state: 'always_keep' })],
      conflicts: [
        { relative_path: 'a.txt', head_record_ids: ['h1', 'h2'] },
        { relative_path: '', head_record_ids: [] },
      ],
      transfers: [{ id: 't1', path: 'a.txt', direction: 'download', bytes_done: 5, bytes_total: 10, state: 'active' }],
      recent_errors: [{ code: 'offline', message: 'no network', timestamp: 10 }],
    });
    const state = normalizeState(raw);
    expect(state.link.phase).toBe('online');
    expect(state.cached).toBe(true);
    expect(state.entries[0]).toMatchObject({ relative_path: 'a.txt', state: 'always_keep' });
    expect(state.conflicts).toEqual([{ relative_path: 'a.txt', head_record_ids: ['h1', 'h2'] }]);
    expect(state.transfers).toHaveLength(1);
    expect(state.recent_errors).toHaveLength(1);
    expect(state.recent_events).toEqual([]);
    expect(state.settings).toEqual({
      sync_root: '/Users/alice/ReedAnyshare',
      autostart: false,
      catalog_refresh_secs: 30,
    });
  });
});

describe('file filtering and virtualization', () => {
  const entries = [
    entry({ relative_path: 'b/notes.txt', state: 'downloaded', size: 300 }),
    entry({ relative_path: 'a/report.pdf', state: 'conflict', size: 900 }),
    entry({ relative_path: 'c/big.iso', state: 'online_only', size: 5000 }),
  ];

  it('filters by search text and state, then sorts', () => {
    expect(filterEntries(entries, { query: '', state: 'all', sort: 'path' }).map((e) => e.relative_path)).toEqual([
      'a/report.pdf',
      'b/notes.txt',
      'c/big.iso',
    ]);
    expect(filterEntries(entries, { query: 'REPORT', state: 'all', sort: 'path' })).toHaveLength(1);
    expect(filterEntries(entries, { query: '', state: 'downloaded', sort: 'path' }).map((e) => e.relative_path)).toEqual([
      'b/notes.txt',
    ]);
    expect(filterEntries(entries, { query: '', state: 'all', sort: 'size' }).map((e) => e.size)).toEqual([
      5000, 900, 300,
    ]);
    expect(filterEntries(entries, { query: '', state: 'all', sort: 'state' })[0].state).toBe('online_only');
  });

  it('computes bounded windows for large catalogs', () => {
    const top = virtualWindow(10_000, 0, 560);
    expect(top).toMatchObject({
      start: 0,
      end: Math.ceil(560 / FILE_ROW_HEIGHT) + FILE_OVERSCAN,
      totalHeight: 10_000 * FILE_ROW_HEIGHT,
    });
    expect(top.end - top.start).toBeLessThan(30);

    const middle = virtualWindow(10_000, FILE_ROW_HEIGHT * 1000, 560);
    expect(middle.start).toBe(1000 - FILE_OVERSCAN);
    expect(middle.end).toBe(1000 + Math.ceil(560 / FILE_ROW_HEIGHT) + FILE_OVERSCAN);
    expect(middle.start * FILE_ROW_HEIGHT).toBeLessThanOrEqual(FILE_ROW_HEIGHT * 1000);

    const end = virtualWindow(10_000, FILE_ROW_HEIGHT * 100_000, 560);
    expect(end.end).toBe(10_000);
    expect(end.end - end.start).toBeLessThanOrEqual(
      Math.ceil(560 / FILE_ROW_HEIGHT) + FILE_OVERSCAN + 1,
    );

    expect(virtualWindow(0, 0, 560)).toEqual({ start: 0, end: 0, offsetTop: 0, totalHeight: 0, count: 0 });
    expect(virtualWindow(5, -50, 560).start).toBe(0);
  });
});

describe('degradation and watermark copy', () => {
  const now = 1_700_001_000;

  it('formats the last-synced watermark for cached and never-synced states', () => {
    const last_synced_at = now - 600;
    const cached = makeState({ cached: true, last_synced_at });
    const live = makeState({ last_synced_at });
    expect(watermarkText(cached, now)).toBe(
      `Last synced 10m ago (cached catalog · ${formatAbsolute(last_synced_at)})`,
    );
    expect(watermarkText(live, now)).toBe(`Last synced 10m ago (${formatAbsolute(last_synced_at)})`);
    expect(watermarkText({ cached: false, last_synced_at: null }, now)).toBe('Never synced');
  });

  it('describes healthy, polling, degraded and connecting links', () => {
    const online = describeLink(makeState(), now);
    expect(online).toMatchObject({ tone: 'good', phaseLabel: 'Connected', canReconnect: true });

    const polling = describeLink(
      makeState({
        link: { ...makeState().link, polling_fallback: true, reason: 'SSE stream failed' },
      }),
      now,
    );
    expect(polling).toMatchObject({ tone: 'warn', phaseLabel: 'Snapshot polling' });
    expect(polling.detail).toContain('SSE stream failed');

    const last_synced_at = now - 600;
    const degraded = describeLink(
      makeState({
        cached: true,
        last_synced_at,
        link: {
          ...makeState().link,
          phase: 'degraded',
          reason: 'token rejected (401)',
          code: 'unauthorized',
          retry_attempt: 1,
          next_retry_in_ms: 4200,
        },
      }),
      now,
    );
    expect(degraded).toMatchObject({
      tone: 'danger',
      phaseLabel: 'Degraded',
      title: 'Core unavailable — showing last synced catalog',
      canReconnect: true,
    });
    expect(degraded.detail).toContain('token rejected (401)');
    expect(degraded.detail).toContain('Retrying in 5s (attempt 2).');
    expect(degraded.detail).toContain('Read-only until the core reconnects');
    expect(degraded.watermark).toContain('cached catalog');

    const emptyDegraded = describeLink(
      makeState({
        cached: false,
        last_synced_at: null,
        link: { ...makeState().link, phase: 'degraded', reason: null, next_retry_in_ms: null },
      }),
      now,
    );
    expect(emptyDegraded.title).toBe('Core unavailable — waiting to connect');
    expect(emptyDegraded.detail).not.toContain('Read-only');

    const connecting = describeLink(
      makeState({ link: { ...makeState().link, phase: 'connecting' } }),
      now,
    );
    expect(connecting).toMatchObject({ tone: 'info', phaseLabel: 'Connecting', canReconnect: false });
  });
});

describe('formatting helpers', () => {
  it('formats bytes, relative times and absolute times', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(999)).toBe('999 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(15 * 1024 * 1024)).toBe('15 MB');
    expect(formatRelative(100, 101)).toBe('just now');
    expect(formatRelative(100, 130)).toBe('30s ago');
    expect(formatRelative(100, 100 + 600)).toBe('10m ago');
    expect(formatRelative(100, 100 + 7200)).toBe('2h ago');
    expect(formatRelative(100, 100 + 3 * 86400)).toBe('3d ago');
    expect(formatAbsolute(0)).toBe('unknown time');
    expect(formatAbsolute(1_700_000_000)).toMatch(/^2023-11-14 \d{2}:\d{2}:\d{2} UTC$/);
  });

  it('summarizes accounts, transfers, conflicts, errors and diagnostics', () => {
    expect(accountLabel({ authenticated: false, configured: false, username: null, account: null, server_url: null, auth_mode: null })).toBe('Not configured');
    expect(accountLabel({ authenticated: false, configured: true, username: null, account: null, server_url: null, auth_mode: null })).toBe('Not signed in');
    expect(accountLabel({ authenticated: true, configured: true, username: null, account: 'bob', server_url: null, auth_mode: null })).toBe('bob');

    expect(transferProgress({ id: 't', path: 'p', direction: 'upload', bytes_done: 512, bytes_total: 1024, state: 'active' })).toMatchObject({
      percent: 50,
      label: 'Uploading 512 B of 1.0 KB (50%)',
    });
    expect(transferProgress({ id: 't', path: 'p', direction: 'download', bytes_done: 10, bytes_total: 0, state: 'active' })).toMatchObject({
      percent: 0,
      label: 'Downloading 10 B',
    });

    expect(conflictSummary({ relative_path: 'a', head_record_ids: [] })).toBe('Multiple versions reported');
    expect(conflictSummary({ relative_path: 'a', head_record_ids: ['h1'] })).toBe('1 remote head in conflict');
    expect(conflictSummary({ relative_path: 'a', head_record_ids: ['h1', 'h2'] })).toBe('2 remote heads in conflict');
    expect(RESOLVE_CHOICES.map((c) => c.value)).toEqual(['keep_local', 'keep_remote', 'keep_both']);
    expect(resolveChoiceLabel('keep_both')).toBe('Keep both');
    expect(resolveChoiceLabel('custom')).toBe('custom');

    expect(describeError({ code: 'unauthorized', message: 'token rejected', status: 401, unauthorized: true })).toBe('token rejected (unauthorized)');
    expect(describeError({ code: 'error', message: 'boom' })).toBe('boom');

    expect(diagnosticsSummary({})).toBe('core · no checks reported');
    expect(
      diagnosticsSummary({
        core_version: '0.1.0',
        contract_version: '1',
        checks: [{ ok: true }, { ok: false }, { ok: true }],
      }),
    ).toBe('core 0.1.0 · contract 1 · 2/3 checks passing');
  });
});

describe('login and settings request shaping', () => {
  const original = { sync_root: '/Users/alice/ReedAnyshare', autostart: false, catalog_refresh_secs: 30 };

  it('validates login input before invoking the core', () => {
    expect(loginValidation('  ', 'pw')).toBe('Enter your ReedAnyshare username.');
    expect(loginValidation('alice', '')).toBe('Enter your password.');
    expect(loginValidation('alice', 'pw')).toBeNull();
  });

  it('returns an empty update when nothing changed', () => {
    const result = buildSettingsUpdate(original, settingsDraftFrom(original));
    expect(result).toEqual({ ok: true, dirty: false, update: {}, errors: {} });
  });

  it('sends only changed fields and trims the sync root', () => {
    const result = buildSettingsUpdate(original, {
      sync_root: '  /Users/alice/NewRoot  ',
      autostart: true,
      catalog_refresh_secs: '30',
    });
    expect(result.ok).toBe(true);
    expect(result.dirty).toBe(true);
    expect(result.update).toEqual({ sync_root: '/Users/alice/NewRoot', autostart: true });
    expect(Object.keys(result.update).sort()).toEqual(['autostart', 'sync_root']);

    const onlySecs = buildSettingsUpdate(original, {
      sync_root: original.sync_root,
      autostart: false,
      catalog_refresh_secs: '120',
    });
    expect(onlySecs.update).toEqual({ catalog_refresh_secs: 120 });
  });

  it('rejects empty sync roots and out-of-range intervals', () => {
    for (const bad of ['', '   ']) {
      const result = buildSettingsUpdate(original, {
        sync_root: bad,
        autostart: false,
        catalog_refresh_secs: '30',
      });
      expect(result.ok).toBe(false);
      expect(result.errors.sync_root).toBe('Sync root cannot be empty.');
      expect(result.update).not.toHaveProperty('sync_root');
    }
    for (const bad of ['0', '-5', '1.5', 'abc', '86401', '']) {
      const result = buildSettingsUpdate(original, {
        sync_root: original.sync_root,
        autostart: false,
        catalog_refresh_secs: bad,
      });
      expect(result.ok, bad).toBe(false);
      expect(result.errors.catalog_refresh_secs).toContain('1 and 86400');
      expect(result.update).not.toHaveProperty('catalog_refresh_secs');
    }
    const boundary = buildSettingsUpdate(original, {
      sync_root: original.sync_root,
      autostart: false,
      catalog_refresh_secs: '86400',
    });
    expect(boundary.ok).toBe(true);
    expect(boundary.update).toEqual({ catalog_refresh_secs: 86400 });
  });
});

describe('directory browser projection', () => {
  const entries = [
    entry({ relative_path: 'root.txt', state: 'downloaded', size: 10 }),
    entry({ relative_path: 'Work/plan.docx', state: 'downloaded', size: 300 }),
    entry({ relative_path: 'Work/notes/todo.md', state: 'pending_upload', size: 20 }),
    entry({ relative_path: 'Work/notes/conflict.txt', state: 'conflict', size: 50 }),
    entry({ relative_path: 'Archive/old.zip', state: 'online_only', size: 900 }),
  ];

  it('normalizes and validates directory paths', () => {
    expect(pathSegments('/Work//notes/')).toEqual(['Work', 'notes']);
    expect(normalizeDirectoryPath('/Work//notes/')).toBe('Work/notes');
    expect(normalizeDirectoryPath('')).toBe('');
    expect(directoryExists(entries, '')).toBe(true);
    expect(directoryExists(entries, 'Work')).toBe(true);
    expect(directoryExists(entries, 'Work/notes')).toBe(true);
    expect(directoryExists(entries, 'Archive/deep')).toBe(false);
    expect(directoryExists(entries, 'Missing')).toBe(false);
  });

  it('projects root folders with recursive counts and aggregate states', () => {
    const listing = listDirectory(entries, '');
    expect(listing.path).toBe('');
    expect(listing.folders.map((folder) => folder.name)).toEqual(['Archive', 'Work']);
    const work = listing.folders[1];
    expect(work.fileCount).toBe(3);
    expect(work.folderCount).toBe(1);
    expect(work.subfolderCount).toBe(1);
    expect(work.aggregate).toEqual({ tone: 'danger', label: 'Conflict', glyph: '!' });
    expect(listing.folders[0].aggregate).toEqual({ tone: 'info', label: 'Online only', glyph: '☁' });
    expect(listing.files.map((item) => item.relative_path)).toEqual(['root.txt']);
    expect(listing.recursiveFileCount).toBe(5);
  });

  it('lists only direct files for a nested folder and aggregates states in priority order', () => {
    const work = listDirectory(entries, '/Work/');
    expect(work.path).toBe('Work');
    expect(work.folders.map((folder) => folder.path)).toEqual(['Work/notes']);
    expect(work.folders[0].aggregate.label).toBe('Conflict');
    expect(work.files.map((item) => item.relative_path)).toEqual(['Work/plan.docx']);
    const notes = listDirectory(entries, 'Work/notes', 'size');
    expect(notes.folders).toEqual([]);
    expect(notes.files.map((item) => item.relative_path)).toEqual([
      'Work/notes/conflict.txt',
      'Work/notes/todo.md',
    ]);
    expect(listDirectory(entries, 'Missing').folders).toEqual([]);
    expect(listDirectory(entries, 'Missing').files).toEqual([]);
  });

  it('maps folder aggregates by severity', () => {
    expect(folderAggregate({ ...countEntryStates([]), downloading: 1 }, 2).label).toBe('Downloading');
    expect(folderAggregate({ ...countEntryStates([]), pending_upload: 1 }, 2).label).toBe('Pending upload');
    expect(folderAggregate({ ...countEntryStates([]), online_only: 1, downloaded: 1 }, 2).label).toBe('Partially local');
    expect(folderAggregate({ ...countEntryStates([]), downloaded: 2 }, 2).label).toBe('Synced');
  });
});

describe('compact status, recent events, and server host formatting', () => {
  const now = 1_700_001_000;

  it('summarizes healthy, syncing, paused, conflict, polling, and degraded states', () => {
    expect(compactStatusSummary(makeState(), now)).toMatchObject({
      tone: 'good',
      label: 'Up to date',
      syncing: false,
    });
    expect(compactStatusSummary(makeState({ paused: true }), now)).toMatchObject({
      tone: 'warn',
      label: 'Sync paused',
    });
    expect(
      compactStatusSummary(
        makeState({
          transfers: [
            { id: 't1', path: 'a.pdf', direction: 'upload', bytes_done: 50, bytes_total: 100, state: 'active' },
          ],
        }),
        now,
      ),
    ).toMatchObject({ tone: 'progress', label: 'Syncing 1 item…', sublabel: '50% complete', syncing: true });
    expect(
      compactStatusSummary(
        makeState({ conflicts: [{ relative_path: 'a.txt', head_record_ids: ['h1'] }] }),
        now,
      ),
    ).toMatchObject({ tone: 'danger', label: '1 conflict' });
    expect(
      compactStatusSummary(
        makeState({
          cached: true,
          link: { ...makeState().link, phase: 'degraded' },
        }),
        now,
      ),
    ).toMatchObject({ tone: 'danger', label: 'Offline · Cached' });
  });

  it('maps contract recent_events to readable titles and handles unknown future events', () => {
    expect(
      describeRecentEvent({ id: 1, event_type: 'catalog.updated', timestamp: 100, summary: '4 files' }),
    ).toMatchObject({ title: 'Catalog updated', detail: '4 files', tone: 'good' });
    expect(
      describeRecentEvent({ id: 2, event_type: 'conflict.detected', timestamp: 101, summary: 'doc.md' }),
    ).toMatchObject({ title: 'Conflict detected', tone: 'danger' });
    expect(
      describeRecentEvent({ id: 3, event_type: 'future.event', timestamp: 102, summary: 'x' }),
    ).toMatchObject({ title: 'future.event', tone: 'neutral' });
  });

  it('normalizes recent_events and extracts clean server hostnames', () => {
    const normalized = normalizeState({
      recent_events: [
        { id: 10, event_type: 'sync.resumed', timestamp: 50, summary: 'resumed' },
        { id: 11, event_type: '', timestamp: 51, summary: 'invalid' },
      ],
    });
    expect(normalized.recent_events).toEqual([
      { id: 10, event_type: 'sync.resumed', timestamp: 50, summary: 'resumed' },
    ]);
    expect(serverHostLabel('https://eac.example:8443/path')).toBe('eac.example:8443');
    expect(serverHostLabel(null)).toBe('');
  });

  it('classifies actionable vs resolved errors and localizes error codes and messages', () => {
    const authErr = { code: 'unauthorized', message: 'ReedAnyshare credentials were rejected', timestamp: 90 };
    const netErr = { code: 'endpoint_unreachable', message: 'connection refused', timestamp: 95 };
    const oldWrappedTimeout = {
      code: 'validation_failed',
      message: 'request timed out after 15s',
      timestamp: 80,
    };
    const newerPinErr = { code: 'tls_pin_failed', message: 'certificate pin mismatch', timestamp: 120 };

    // When not authenticated, unauthorized stays actionable even if timestamp <= last_synced_at.
    const unauthState = makeState({
      account: { authenticated: false, configured: true, username: null, account: null, server_url: null, auth_mode: null },
      recent_errors: [oldWrappedTimeout, authErr, netErr, newerPinErr],
      last_synced_at: 100,
    });
    const beforeLogin = classifyRecentErrors(unauthState);
    expect(beforeLogin.actionable.map((e) => e.code)).toEqual([
      'tls_pin_failed',
      'endpoint_unreachable',
      'unauthorized',
      'validation_failed',
    ]);

    // A local-only catalog refresh (last_synced_at=100) must not mask an
    // ongoing connection failure when no newer remote success was observed.
    const offlineButRefreshing = makeState({
      recent_errors: [oldWrappedTimeout, authErr, netErr, newerPinErr],
      last_synced_at: 100,
    });
    expect(classifyRecentErrors(offlineButRefreshing).actionable.map((e) => e.code)).toEqual([
      'tls_pin_failed',
      'endpoint_unreachable',
    ]);
    expect(compactStatusSummary(offlineButRefreshing, 130)).toMatchObject({
      tone: 'danger',
      label: '2 sync issues',
    });

    // Once authenticated and online with a newer remote catalog update, ALL
    // older errors (including the connection error) move to resolved.
    const authedState = makeState({
      recent_errors: [oldWrappedTimeout, authErr, netErr, newerPinErr],
      last_synced_at: 100,
      recent_events: [
        { id: 99, event_type: 'catalog.updated', timestamp: 98, summary: 'catalog updated' },
      ],
    });
    const afterLogin = classifyRecentErrors(authedState);
    expect(afterLogin.actionable.map((e) => e.code)).toEqual(['tls_pin_failed']);
    expect(afterLogin.resolved.map((e) => e.code)).toEqual([
      'endpoint_unreachable',
      'unauthorized',
      'validation_failed',
    ]);

    // Sidebar summary stays consistent with actionable errors (never says "Up to date" when an actionable error exists).
    expect(compactStatusSummary(authedState, 130)).toMatchObject({
      tone: 'danger',
      label: '1 sync issue',
      sublabel: 'Check Activity for details',
    });

    // Dismissing the remaining actionable error makes both Activity and Sidebar report healthy!
    const dismissedKeys = new Set([errorKey(newerPinErr)]);
    expect(classifyRecentErrors(authedState, dismissedKeys).actionable).toEqual([]);
    expect(compactStatusSummary(authedState, 130, dismissedKeys)).toMatchObject({
      tone: 'good',
      label: 'Up to date',
    });

    // Localization in zh-CN infers semantic code labels (e.g. Timeout instead of Invalid request for wrapped timeouts).
    setActiveLanguage('zh-CN');
    expect(formatRecentError(oldWrappedTimeout)).toMatchObject({
      codeLabel: '请求超时',
      message: '服务器响应超时，同步将自动重试。',
    });
    expect(formatRecentError(authErr)).toMatchObject({
      codeLabel: '身份验证',
      message: 'ReedAnyshare 账号或密码有误',
    });
    expect(formatRecentError(netErr)).toMatchObject({
      codeLabel: '网络连接',
      message: '无法连接到服务器，请检查网络或 VPN 连接。',
    });
    expect(formatRecentError(newerPinErr)).toMatchObject({
      codeLabel: '证书安全',
      message: '服务器 TLS 证书校验未通过，请检查网络连接安全性。',
    });
    expect(formatAuthMode('web_oauth')).toBe('网页授权登录');
    setActiveLanguage('en');
  });

  it('formats NAT display server URL using connect_to_host and SAN port', () => {
    expect(
      displayServerUrl(
        { server_url: 'https://192.0.2.10:43443', connect_to_host: '198.51.100.12' },
        'https://fallback.example:443',
      ),
    ).toBe('https://198.51.100.12:43443');
    expect(
      displayServerUrl(
        { server_url: 'https://as.example.edu', connect_to_host: null },
        'https://fallback.example:443',
      ),
    ).toBe('https://as.example.edu');
    expect(displayServerUrl(null, 'https://fallback.example:8443')).toBe(
      'https://fallback.example:8443',
    );
  });
});
