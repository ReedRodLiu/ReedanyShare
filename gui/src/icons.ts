// Crisp, unified 16px/18px inline SVG icons for the ReedAnyshare desktop shell.
// Every icon uses a shared 24x24 viewBox and consistent stroke geometry so
// macOS and Windows render identically without platform emoji variance.

export type IconName =
  | 'folder'
  | 'folder-filled'
  | 'folder-open'
  | 'file'
  | 'file-text'
  | 'file-image'
  | 'file-archive'
  | 'file-code'
  | 'activity'
  | 'alert-triangle'
  | 'alert-circle'
  | 'settings'
  | 'cloud'
  | 'pin'
  | 'check-circle'
  | 'check'
  | 'arrow-down-circle'
  | 'arrow-up-circle'
  | 'arrow-up'
  | 'search'
  | 'x'
  | 'chevron-right'
  | 'chevron-left'
  | 'chevron-down'
  | 'external-link'
  | 'copy'
  | 'pause'
  | 'play'
  | 'refresh'
  | 'wifi-off'
  | 'user'
  | 'log-out'
  | 'download'
  | 'stethoscope'
  | 'info'
  | 'shield'
  | 'laptop'
  | 'layers';

const PATHS: Record<IconName, string> = {
  folder:
    '<path d="M3 7a2 2 0 0 1 2-2h4.2a2 2 0 0 1 1.5.7L12 7h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>',
  'folder-filled':
    '<path fill="currentColor" stroke="none" d="M4.5 4.5A2.5 2.5 0 0 0 2 7v10a2.5 2.5 0 0 0 2.5 2.5h15A2.5 2.5 0 0 0 22 17V9a2.5 2.5 0 0 0-2.5-2.5h-6.85l-1.48-1.48A1.75 1.75 0 0 0 9.93 4.5H4.5z"/>',
  'folder-open':
    '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v1"/><path d="M3 10h16.5a1.5 1.5 0 0 1 1.45 1.88l-1.35 5.4A2 2 0 0 1 17.66 19H5a2 2 0 0 1-2-2v-7z"/>',
  file:
    '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  'file-text':
    '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/>',
  'file-image':
    '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 16-4.5-4.5L9 19"/>',
  'file-archive':
    '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M10 11h1"/><path d="M10 14h1"/><path d="M10 17h2"/>',
  'file-code':
    '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="m10 13-2 2 2 2"/><path d="m14 13 2 2-2 2"/>',
  activity: '<path d="M3 12h4l2.5-6 5 12 2.5-6H21"/>',
  'alert-triangle':
    '<path d="M10.3 3.9 2.4 17.6A1.8 1.8 0 0 0 4 20h16a1.8 1.8 0 0 0 1.6-2.4L13.7 3.9a1.9 1.9 0 0 0-3.4 0z"/><path d="M12 9v4"/><circle cx="12" cy="16.5" r="0.6" fill="currentColor"/>',
  'alert-circle':
    '<circle cx="12" cy="12" r="9"/><path d="M12 8v4.5"/><circle cx="12" cy="16" r="0.6" fill="currentColor"/>',
  settings:
    '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  cloud: '<path d="M17.5 18H7a4 4 0 0 1-.4-7.98A5.5 5.5 0 0 1 17.3 9.2 3.8 3.8 0 0 1 17.5 18z"/>',
  pin: '<path d="m14.5 4.5 5 5"/><path d="m15 5-5.5 5.5L6 10l4 4-4.5 4.5"/><path d="m14 14-.5-3.5L19 5"/>',
  'check-circle': '<circle cx="12" cy="12" r="9"/><path d="m8.8 12.2 2.2 2.2 4.3-4.6"/>',
  check: '<path d="m5 12.5 4.2 4.2L19 7"/>',
  'arrow-down-circle': '<circle cx="12" cy="12" r="9"/><path d="M12 8v8"/><path d="m8.5 12.5 3.5 3.5 3.5-3.5"/>',
  'arrow-up-circle': '<circle cx="12" cy="12" r="9"/><path d="M12 16V8"/><path d="m8.5 11.5 3.5-3.5 3.5 3.5"/>',
  'arrow-up': '<path d="M12 19V5"/><path d="m6 11 6-6 6 6"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/>',
  x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  'chevron-right': '<path d="m9 6 6 6-6 6"/>',
  'chevron-left': '<path d="m15 18-6-6 6-6"/>',
  'chevron-down': '<path d="m6 9 6 6 6-6"/>',
  'external-link':
    '<path d="M14 5h5v5"/><path d="M10 14 19 5"/><path d="M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  pause: '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>',
  play: '<path d="M7 5.5v13l11-6.5z"/>',
  refresh:
    '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.3 4.9L20 16"/><path d="M20 20v-4h-4"/>',
  'wifi-off':
    '<path d="M2 2 22 22"/><path d="M8.5 16.5a5 5 0 0 1 7 0"/><path d="M5 13a10 10 0 0 1 5.2-2.6"/><path d="M14.5 10.6A10 10 0 0 1 19 13"/><circle cx="12" cy="19.5" r="0.8" fill="currentColor"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M5 20a7 7 0 0 1 14 0"/>',
  'log-out': '<path d="M10 17l5-5-5-5"/><path d="M15 12H3"/><path d="M15 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/>',
  download: '<path d="M12 4v11"/><path d="m7.5 11.5 4.5 4.5 4.5-4.5"/><path d="M4 19h16"/>',
  stethoscope:
    '<path d="M4 4v5a5 5 0 0 0 10 0V4"/><path d="M9 14v2a5 5 0 0 0 10 0v-3"/><circle cx="19" cy="11" r="2"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11.5v4.5"/><circle cx="12" cy="8" r="0.6" fill="currentColor"/>',
  shield: '<path d="M12 3 4 6.5v5.3c0 5 3.4 8.8 8 10.2 4.6-1.4 8-5.2 8-10.2V6.5z"/>',
  laptop: '<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 19h20"/>',
  layers: '<path d="m12 3 9 4.5-9 4.5-9-4.5z"/><path d="m3 12 9 4.5 9-4.5"/><path d="m3 16.5 9 4.5 9-4.5"/>',
};

export function icon(name: IconName, className = ''): string {
  const cls = className ? `icon ${className}` : 'icon';
  return `<svg class="${cls}" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[name]}</svg>`;
}

export function fileIconForPath(relativePath: string): IconName {
  const dot = relativePath.lastIndexOf('.');
  if (dot < 0) return 'file';
  const ext = relativePath.slice(dot + 1).toLowerCase();
  if (['pdf', 'doc', 'docx', 'md', 'txt', 'rtf', 'csv', 'xlsx', 'xls', 'ppt', 'pptx'].includes(ext)) {
    return 'file-text';
  }
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'heic', 'bmp', 'ico'].includes(ext)) {
    return 'file-image';
  }
  if (['zip', 'tar', 'gz', 'tgz', '7z', 'rar', 'dmg'].includes(ext)) {
    return 'file-archive';
  }
  if (['ts', 'tsx', 'js', 'jsx', 'rs', 'py', 'json', 'toml', 'yaml', 'yml', 'css', 'html', 'sh', 'sql'].includes(ext)) {
    return 'file-code';
  }
  return 'file';
}

export function stateIconName(state: string): IconName {
  switch (state) {
    case 'online_only':
      return 'cloud';
    case 'always_keep':
      return 'pin';
    case 'downloaded':
      return 'check-circle';
    case 'downloading':
      return 'arrow-down-circle';
    case 'pending_upload':
      return 'arrow-up-circle';
    case 'conflict':
      return 'alert-circle';
    default:
      return 'info';
  }
}
