'use strict';

/**
 * Remembers the size of the main window for the next start. It is saved once
 * the pulling has stopped, and when the window goes away. When the settings
 * file cannot be written just now (on Windows a virus scanner may hold it),
 * only the size is not remembered: an error here would end the app, and the
 * tunnel with it.
 */
function rememberSize(win, { store, log, delay = 400 }) {
  let timer = null;
  const save = () => {
    if (!timer) return;
    clearTimeout(timer);
    timer = null;
    if (win.isDestroyed()) return;
    try {
      const [width, height] = win.getSize();
      store.set({ 'app.windowWidth': width, 'app.windowHeight': height });
    } catch (err) {
      log.warn(`The size of the window was not saved: ${err.message}`);
    }
  };
  win.on('resize', () => {
    clearTimeout(timer);
    timer = setTimeout(save, delay);
  });
  win.on('hide', save);
  win.on('close', save);
}

module.exports = { rememberSize };
