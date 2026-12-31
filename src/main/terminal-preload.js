/**
 * GateControl -- preload of the SSH terminal window (./terminal.js)
 *
 * Exposes only the terminal's channels (window.gcTerm): its bytes and states, what is typed, the size, the answers
 * to the host key and the recording hint, the font size, the clipboard. And the files of the device (window.gcFiles,
 * ./terminal-files.js): numbers and names, never a path. No Node, no other channel.
 */

'use strict';

const { contextBridge, ipcRenderer, webUtils } = require('electron');

const on = (ch, cb) => ipcRenderer.on(ch, (_e, payload) => cb(payload));

contextBridge.exposeInMainWorld('gcTerm', {
  ready: () => ipcRenderer.invoke('term:ready'),
  input: (id, data) => ipcRenderer.invoke('term:input', id, data),
  resize: (id, cols, rows) => ipcRenderer.invoke('term:resize', id, cols, rows),
  trust: (id, yes) => ipcRenderer.invoke('term:trust', id, yes === true),
  reconnect: (id) => ipcRenderer.invoke('term:reconnect', id),
  close: (id) => ipcRenderer.invoke('term:close', id),
  closeAll: () => ipcRenderer.invoke('term:close-all'),
  confirm: (pendingId, yes) => ipcRenderer.invoke('term:confirm', pendingId, yes === true),
  font: (px) => ipcRenderer.invoke('term:font', px),
  askPaste: (on) => ipcRenderer.invoke('term:ask-paste', on === true),
  clipRead: () => ipcRenderer.invoke('term:clip-read'),
  clipWrite: (text) => ipcRenderer.invoke('term:clip-write', text),
  select: (id) => ipcRenderer.invoke('term:select', id),
  add: () => ipcRenderer.invoke('term:add'),
  onStatus: (cb) => on('term:status', cb),
  onData: (cb) => on('term:data', cb),
  onPending: (cb) => on('term:pending', cb),
  onClosing: (cb) => on('term:closing', cb),
  onFocus: (cb) => on('term:focus', cb),
});

/** { ok } → its value; { error } → rejected with { code, at, left, wait } (a plain object, an Error would lose them) */
const call = (ch, ...a) => ipcRenderer.invoke(ch, ...a).then((r) => { if (r.error) throw r.error; return r.ok; });

contextBridge.exposeInMainWorld('gcFiles', {
  open: (tab, confirm) => call('files:open', tab, confirm === true),
  act: (tab, body) => call('files:act', tab, body),
  pick: (tab, folder) => call('files:pick', tab, folder === true),
  // the paths of what was dropped: read here from the real File objects and handed on, the page does not see them
  drop: (tab, files) => call('files:drop', tab, Array.from(files, (f) => webUtils.getPathForFile(f)).filter(Boolean)),
  send: (tab, id, o) => call('files:send', tab, id, o),
  sendBytes: (tab, key, o) => call('files:send-bytes', tab, key, o),
  finish: (tab, o) => call('files:finish', tab, o),
  save: (tab, key, o) => call('files:save', tab, key, o),
  show: (tab, key) => call('files:show', tab, key),
  picture: (tab, key, o) => call('files:picture', tab, key, o),
  stop: (tab, key) => call('files:stop', tab, key),
  onProgress: (cb) => on('files:progress', cb),
  onTab: (cb) => on('files:tab', cb),
});
