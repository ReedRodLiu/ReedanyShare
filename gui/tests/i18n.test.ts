import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GuiApp } from '../src/app';
import type { CoreBridge } from '../src/bridge';
import {
  activeLanguage,
  DEFAULT_LANGUAGE_CHOICE,
  LANGUAGE_PREFERENCE_KEY,
  languageOptions,
  readLanguageChoice,
  resolveLanguage,
  saveLanguageChoice,
  setActiveLanguage,
  t,
} from '../src/i18n';
import { makeState } from './fixtures';

const flush = async (): Promise<void> => {
  await Promise.resolve();
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
};

function bridge(): CoreBridge {
  const state = makeState();
  return {
    getState: vi.fn(async () => state),
    onState: vi.fn(async () => () => undefined),
    updateInfo: vi.fn(async () => ({
      current_version: '0.1.0',
      latest_version: null,
      platform: 'macos',
      platform_managed: false,
      phase: 'idle',
      can_install: false,
      message: 'No status yet.',
      error: null,
      checked_at: null,
    })),
    checkUpdate: vi.fn(async () => {
      throw new Error('unused');
    }),
    installUpdate: vi.fn(async () => {
      throw new Error('unused');
    }),
  } as unknown as CoreBridge;
}

const mounted: GuiApp[] = [];
const roots: HTMLElement[] = [];

beforeEach(() => {
  window.localStorage.clear();
  setActiveLanguage('en');
});

afterEach(() => {
  for (const app of mounted.splice(0)) app.unmount();
  for (const root of roots.splice(0)) root.remove();
  document.body.innerHTML = '';
  window.localStorage.clear();
  setActiveLanguage('en');
});

describe('i18n', () => {
  it('defaults fresh installs to Simplified Chinese and resolves auto from system languages', () => {
    expect(DEFAULT_LANGUAGE_CHOICE).toBe('zh-CN');
    expect(readLanguageChoice()).toBe('zh-CN');
    expect(resolveLanguage('auto', ['zh-CN', 'en-US'])).toBe('zh-CN');
    expect(resolveLanguage('auto', ['zh-Hans-CN'])).toBe('zh-CN');
    expect(resolveLanguage('auto', ['en-US', 'zh-CN'])).toBe('en');
    expect(resolveLanguage('en', ['zh-CN'])).toBe('en');
    expect(resolveLanguage('zh-CN', ['en-US'])).toBe('zh-CN');
  });

  it('persists a valid preference and ignores an invalid stored value', () => {
    saveLanguageChoice('en');
    expect(readLanguageChoice()).toBe('en');
    window.localStorage.setItem(LANGUAGE_PREFERENCE_KEY, 'fr');
    expect(readLanguageChoice()).toBe('zh-CN');
  });

  it('translates keys and interpolates variables, falling back to English source', () => {
    setActiveLanguage('en');
    expect(t('Sync & Storage')).toBe('Sync & Storage');
    expect(t('{count} files have sync conflicts and need a decision.', { count: 3 })).toBe(
      '3 files have sync conflicts and need a decision.',
    );
    expect(languageOptions().map((option) => option.label)).toEqual([
      'Auto',
      'English',
      '简体中文',
    ]);
    setActiveLanguage('zh-CN');
    expect(t('Sync & Storage')).toBe('同步与存储');
    expect(t('{count} files have sync conflicts and need a decision.', { count: 3 })).toBe(
      '有 3 个文件存在同步冲突，需要你决定保留方式。',
    );
    expect(
      t('Sign-in failed: {message}', { message: t('ReedAnyshare credentials were rejected') }),
    ).toBe('登录失败：ReedAnyshare 账号或密码有误');
    expect(languageOptions()[0].label).toBe('自动');
  });

  it('renders the GUI in Chinese by default and switches languages immediately', async () => {
    const root = document.createElement('div');
    document.body.appendChild(root);
    roots.push(root);
    const app = new GuiApp(root, { bridge: bridge(), now: () => 1_700_001_000 });
    mounted.push(app);
    await app.mount();
    await flush();

    expect(activeLanguage()).toBe('zh-CN');
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('已是最新');
    expect(root.querySelector('#tab-files')?.textContent).toContain('文件');
    expect(root.querySelector('#tab-activity')?.textContent).toContain('动态');

    root.querySelector<HTMLButtonElement>('#tab-settings')?.click();
    await flush();
    const select = root.querySelector<HTMLSelectElement>('[data-language-select]');
    expect(select).not.toBeNull();
    expect(select?.value).toBe('zh-CN');
    expect(select?.options.length).toBe(3);
    expect(root.querySelector('[data-testid="language-card"]')?.textContent).toContain('立即应用于当前界面');

    select!.value = 'en';
    select!.dispatchEvent(new Event('change', { bubbles: true }));
    await flush();
    expect(readLanguageChoice()).toBe('en');
    expect(activeLanguage()).toBe('en');
    expect(root.querySelector('#tab-settings')?.textContent).toContain('Settings');
    expect(root.querySelector<HTMLSelectElement>('[data-language-select]')?.value).toBe('en');

    root.querySelector<HTMLButtonElement>('#tab-files')?.click();
    await flush();
    expect(root.querySelector('[data-testid="sidebar-status"]')?.textContent).toContain('Up to date');
  });
});
