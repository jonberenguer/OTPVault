/**
 * OTP Vault — Electron main process
 *
 * All sensitive work (crypto, TOTP, file I/O) lives here behind IPC.
 * The renderer has nodeIntegration:false and contextIsolation:true —
 * it can only call the surface exposed in preload.js.
 *
 * Crypto stack (Node built-ins only, zero npm deps):
 *   Key derivation : PBKDF2-SHA256, 200 000 iterations
 *   Encryption     : AES-256-GCM  (authenticated)
 *   Verifier       : HMAC-SHA256 of a fixed sentinel, own salt
 *   Comparison     : crypto.timingSafeEqual
 */

'use strict';

const {
  app, BrowserWindow, ipcMain, nativeTheme, shell, dialog,
} = require('electron');
const path   = require('path');
const fs     = require('fs');
const crypto = require('crypto');

// ── Always dark ────────────────────────────────────────────────────────────
nativeTheme.themeSource = 'dark';

// ── DB path — persists in OS user-data dir ─────────────────────────────────
const DB_PATH = path.join(app.getPath('userData'), 'otp-accounts.json');

// ── Crypto constants ───────────────────────────────────────────────────────
const PBKDF2_ITERATIONS = 200_000;
const PBKDF2_KEYLEN     = 32;
const PBKDF2_DIGEST     = 'sha256';
const SALT_BYTES        = 16;
const IV_BYTES          = 12;
const VERIFIER_SENTINEL = 'OTPVault-v1-verifier';

// ── Key derivation ─────────────────────────────────────────────────────────

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(
    password, salt,
    PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST,
  );
}

// ── Verifier ───────────────────────────────────────────────────────────────

function buildVerifier(password) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const key  = deriveKey(password, salt);
  const hmac = crypto.createHmac('sha256', key).update(VERIFIER_SENTINEL).digest();
  return { salt: salt.toString('base64'), hmac: hmac.toString('base64') };
}

/**
 * Returns 'ok' | 'wrong' | 'missing'
 * Uses timingSafeEqual to prevent timing side-channel leaks.
 */
function checkVerifier(password, verifier) {
  if (!verifier?.salt || !verifier?.hmac) return 'missing';
  const salt     = Buffer.from(verifier.salt, 'base64');
  const stored   = Buffer.from(verifier.hmac, 'base64');
  const key      = deriveKey(password, salt);
  const computed = crypto.createHmac('sha256', key).update(VERIFIER_SENTINEL).digest();
  if (stored.length !== computed.length) return 'wrong';
  return crypto.timingSafeEqual(stored, computed) ? 'ok' : 'wrong';
}

// ── AES-256-GCM ────────────────────────────────────────────────────────────

function encrypt(plaintext, password) {
  const salt   = crypto.randomBytes(SALT_BYTES);
  const iv     = crypto.randomBytes(IV_BYTES);
  const key    = deriveKey(password, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data   = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    salt: salt.toString('base64'),
    iv:   iv.toString('base64'),
    tag:  cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

function decrypt(enc, password) {
  const key      = deriveKey(password, Buffer.from(enc.salt, 'base64'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(enc.tag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(enc.data, 'base64')),
    decipher.final(),
  ]).toString('utf8');
}

// ── TOTP — RFC 6238 / RFC 4226 ─────────────────────────────────────────────

function base32Decode(base32) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = base32.toUpperCase().replace(/\s/g, '').replace(/=+$/, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alpha.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid base32 character: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}

function hotp(key, counter, digits = 6) {
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const off  = hmac[hmac.length - 1] & 0x0f;
  const code = (
    ((hmac[off]     & 0x7f) << 24) |
    ((hmac[off + 1] & 0xff) << 16) |
    ((hmac[off + 2] & 0xff) <<  8) |
     (hmac[off + 3] & 0xff)
  ) % (10 ** digits);
  return String(code).padStart(digits, '0');
}

function totp(secret, digits = 6, period = 30) {
  const key     = base32Decode(secret);
  const counter = Math.floor(Date.now() / 1000 / period);
  return {
    code:      hotp(key, counter, digits),
    remaining: period - (Math.floor(Date.now() / 1000) % period),
    period,
  };
}

function parseOtpAuthUri(uri) {
  const m = uri.match(/^otpauth:\/\/(totp|hotp)\/([^?]+)\?(.+)$/i);
  if (!m) throw new Error('Invalid otpauth URI');
  const params = Object.fromEntries(new URLSearchParams(m[3]));
  if (!params.secret) throw new Error('Missing secret in URI');
  let issuer = params.issuer || '';
  let name   = decodeURIComponent(m[2]);
  if (name.includes(':')) {
    const [a, b] = name.split(':');
    issuer = issuer || a.trim();
    name   = b.trim();
  }
  return {
    name, issuer,
    secret: params.secret.replace(/\s/g, '').toUpperCase(),
    digits: parseInt(params.digits || '6',  10),
    period: parseInt(params.period || '30', 10),
  };
}

// ── Database ───────────────────────────────────────────────────────────────

function loadDB() {
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify({ verifier: null, accounts: [] }, null, 2));
  }
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}

function saveDB(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

// ── Central password check ─────────────────────────────────────────────────
// Returns null on success or throws an Error with a .code property.

function verifyPassword(db, password) {
  if (!db.verifier && db.accounts.length === 0) return; // new vault

  const result = checkVerifier(password, db.verifier);

  if (result === 'missing') {
    const e = new Error(
      'Vault integrity check failed — the accounts file appears to have been ' +
      'replaced or tampered with. The verifier record is missing.',
    );
    e.code = 'TAMPERED';
    throw e;
  }
  if (result === 'wrong') {
    const e = new Error('Wrong master password.');
    e.code = 'WRONG_PASSWORD';
    throw e;
  }
}

// ── IPC handlers ───────────────────────────────────────────────────────────

ipcMain.handle('vault:status', () => {
  const db = loadDB();
  return { hasVerifier: !!db.verifier, accountCount: db.accounts.length };
});

ipcMain.handle('vault:unlock', (_, password) => {
  if (!password) throw Object.assign(new Error('Password required'), { code: 'NO_PASSWORD' });
  const db = loadDB();
  verifyPassword(db, password);               // throws on failure
  if (db.accounts.length === 0) return [];

  return db.accounts.map(acc => {
    let code = null, remaining = null, error = null;
    try {
      const secret = decrypt(acc.secret, password);
      const r      = totp(secret, acc.digits || 6, acc.period || 30);
      code      = r.code;
      remaining = r.remaining;
    } catch (e) { error = e.message; }
    return {
      id: acc.id, name: acc.name, issuer: acc.issuer,
      digits: acc.digits || 6, period: acc.period || 30,
      code, remaining, error,
    };
  });
});

ipcMain.handle('vault:add', (_, { password, name, issuer, secret, digits, period }) => {
  if (!password)        throw new Error('Password required');
  if (!name || !secret) throw new Error('name and secret are required');
  base32Decode(secret);                        // throws on invalid base32

  const db = loadDB();
  verifyPassword(db, password);

  if (!db.verifier) db.verifier = buildVerifier(password);

  db.accounts.push({
    id:     crypto.randomUUID(),
    name,
    issuer: issuer || '',
    secret: encrypt(secret.replace(/\s/g, '').toUpperCase(), password),
    digits: digits || 6,
    period: period || 30,
  });
  saveDB(db);
  return { success: true };
});

ipcMain.handle('vault:delete', (_, { id, password }) => {
  if (!password) throw new Error('Password required');
  const db = loadDB();
  verifyPassword(db, password);

  const before = db.accounts.length;
  db.accounts  = db.accounts.filter(a => a.id !== id);
  if (db.accounts.length === before) throw new Error('Account not found');
  saveDB(db);
  return { success: true };
});

ipcMain.handle('vault:parse-uri', (_, uri) => parseOtpAuthUri(uri));

ipcMain.handle('vault:db-path', () => DB_PATH);

// ── Window controls ────────────────────────────────────────────────────────
ipcMain.on('win:minimize', () => win?.minimize());
ipcMain.on('win:maximize', () => win?.isMaximized() ? win.unmaximize() : win.maximize());
ipcMain.on('win:close',    () => win?.close());

// ── Browser window ─────────────────────────────────────────────────────────

let win;

function createWindow() {
  win = new BrowserWindow({
    width:           820,
    height:          640,
    minWidth:        440,
    minHeight:       500,
    frame:           false,          // custom titlebar
    titleBarStyle:   process.platform === 'darwin' ? 'hiddenInset' : 'hidden',
    backgroundColor: '#0a0a0f',
    webPreferences: {
      preload:          path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration:  false,
      sandbox:          false,       // needed for preload to use require
    },
  });

  win.loadFile(path.join(__dirname, 'index.html'));

  // Open external links in the system browser, not inside the app
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
