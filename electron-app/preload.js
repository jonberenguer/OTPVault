'use strict';

/**
 * preload.js — context bridge
 *
 * Exposes two namespaces to the renderer:
 *   window.vault   — all OTP / crypto operations (IPC to main)
 *   window.win     — window controls (minimize / maximize / close)
 *
 * The renderer has no access to Node or Electron APIs directly.
 * Every call goes through ipcRenderer.invoke / ipcRenderer.send.
 */

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('vault', {
  /** { hasVerifier: bool, accountCount: number } */
  status:   ()       => ipcRenderer.invoke('vault:status'),

  /**
   * Unlock the vault. Returns array of account objects with live TOTP codes.
   * Throws { message, code } on wrong password or tampered file.
   */
  unlock:   (pw)     => ipcRenderer.invoke('vault:unlock', pw),

  /** Add an account. Throws on bad base32, wrong password, or tampered file. */
  add:      (data)   => ipcRenderer.invoke('vault:add', data),

  /** Delete account by id. Requires current password. */
  remove:   (id, pw) => ipcRenderer.invoke('vault:delete', { id, password: pw }),

  /** Parse an otpauth:// URI into { name, issuer, secret, digits, period }. */
  parseUri: (uri)    => ipcRenderer.invoke('vault:parse-uri', uri),

  /** Absolute path to the JSON database file (for "show in finder" / info). */
  dbPath:   ()       => ipcRenderer.invoke('vault:db-path'),
});

contextBridge.exposeInMainWorld('win', {
  platform: process.platform,
  minimize: () => ipcRenderer.send('win:minimize'),
  maximize: () => ipcRenderer.send('win:maximize'),
  close:    () => ipcRenderer.send('win:close'),
});
