import './styles.css';
import { GuiApp } from './app';
import { createBridge } from './bridge';

declare global {
  interface Window {
    __guiApp?: GuiApp;
  }
}

const root = document.getElementById('app');
if (root) {
  const app = new GuiApp(root, { bridge: createBridge() });
  window.__guiApp = app;
  void app.mount();
}
