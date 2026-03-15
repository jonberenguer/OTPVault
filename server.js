#!/usr/bin/env node

/**
 * OTP Vault (Encrypted) — Zero dependency TOTP authenticator
 *
 * Secrets:   AES-256-GCM, key derived via PBKDF2-SHA256 (200k iterations)
 * Verifier:  HMAC-SHA256 of a fixed sentinel string, keyed with the
 *            PBKDF2-derived key. Stored in the JSON with its own dedicated
 *            salt so it is fully self-contained and reproducible.
 *
 * On every unlock the verifier is checked FIRST, producing three
 * distinct, unambiguous outcomes:
 *
 *   'ok'      → password correct, proceed to decrypt secrets
 *   'wrong'   → HMAC mismatch → user typed the wrong password
 *   'missing' → verifier field absent → file was replaced / tampered
 *
 * The master password is NEVER written to disk in any form.
 */

const http   = require('http');
const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');
const url    = require('url');

const PORT    = process.env.PORT || 7700;
const DB_PATH = path.join(__dirname, 'otp-accounts.json');

// ── Crypto constants ───────────────────────────────────────────────────────
const PBKDF2_ITERATIONS = 200_000;
const PBKDF2_KEYLEN     = 32;          // 256-bit key
const PBKDF2_DIGEST     = 'sha256';
const SALT_BYTES        = 16;
const IV_BYTES          = 12;          // 96-bit IV for AES-GCM

// Public constant — not a secret. Its only role is to give HMAC a fixed,
// known input so we can reproduce and compare the output on every unlock.
const VERIFIER_SENTINEL = 'OTPVault-v1-verifier';

// ── Key derivation ─────────────────────────────────────────────────────────

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(
    password, salt,
    PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST
  );
}

// ── Verifier ───────────────────────────────────────────────────────────────

/**
 * buildVerifier(password)
 *
 * Creates a verifier record to embed in otp-accounts.json.
 * Called exactly once — when the very first account is saved.
 *
 * Stored structure:
 *   {
 *     "salt": "<base64 — 16 random bytes, permanent for the vault's lifetime>",
 *     "hmac": "<base64 — HMAC-SHA256(key=PBKDF2(password,salt), data=sentinel)>"
 *   }
 *
 * Why a dedicated salt separate from the per-secret salts?
 *   Per-secret salts are ephemeral — regenerated on every write.
 *   The verifier salt must be stable so we can recompute the same HMAC
 *   on every unlock attempt without ever storing the derived key.
 */
function buildVerifier(password) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const key  = deriveKey(password, salt);
  const hmac = crypto.createHmac('sha256', key)
                     .update(VERIFIER_SENTINEL)
                     .digest();
  return {
    salt: salt.toString('base64'),
    hmac: hmac.toString('base64'),
  };
}

/**
 * checkVerifier(password, verifier)
 *
 * Returns one of three string literals:
 *   'ok'      — password matches
 *   'wrong'   — password does not match (HMAC mismatch)
 *   'missing' — verifier field is absent or malformed (file integrity issue)
 *
 * Uses crypto.timingSafeEqual so the comparison time is constant regardless
 * of how many bytes match, preventing timing side-channel attacks.
 */
function checkVerifier(password, verifier) {
  if (!verifier || !verifier.salt || !verifier.hmac) return 'missing';

  const salt     = Buffer.from(verifier.salt, 'base64');
  const stored   = Buffer.from(verifier.hmac, 'base64');
  const key      = deriveKey(password, salt);
  const computed = crypto.createHmac('sha256', key)
                         .update(VERIFIER_SENTINEL)
                         .digest();

  if (stored.length !== computed.length) return 'wrong';
  return crypto.timingSafeEqual(stored, computed) ? 'ok' : 'wrong';
}

// ── AES-256-GCM helpers ────────────────────────────────────────────────────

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

// ── TOTP (RFC 6238 / RFC 4226) ─────────────────────────────────────────────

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

// ── Central password verification ─────────────────────────────────────────
// Returns null on success, or an error descriptor { status, error, code }.

function verifyPassword(db, password) {
  // Brand-new vault: no verifier, no accounts → any password is accepted
  if (!db.verifier && db.accounts.length === 0) return null;

  const result = checkVerifier(password, db.verifier);

  if (result === 'missing') {
    return {
      status: 409,
      code:   'TAMPERED',
      error:  'Vault integrity check failed — the accounts file appears to have been replaced or tampered with. The verifier record is missing.',
    };
  }

  if (result === 'wrong') {
    return {
      status: 401,
      code:   'WRONG_PASSWORD',
      error:  'Wrong master password.',
    };
  }

  return null; // 'ok'
}

// ── HTTP helpers ───────────────────────────────────────────────────────────

function send(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); }
      catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

// ── Routes ─────────────────────────────────────────────────────────────────

async function handleRequest(req, res) {
  const { pathname } = url.parse(req.url, true);
  const method = req.method;

  // ── Serve UI
  if (method === 'GET' && pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8'));
  }

  // ── GET /api/status
  //    Returns vault metadata so the UI can tailor the lock screen prompt.
  if (method === 'GET' && pathname === '/api/status') {
    const db = loadDB();
    return send(res, 200, {
      hasVerifier:  !!db.verifier,
      accountCount: db.accounts.length,
    });
  }

  // ── POST /api/unlock  { password }
  if (method === 'POST' && pathname === '/api/unlock') {
    const { password } = await readBody(req);
    if (!password) return send(res, 400, { error: 'Password required' });

    const db  = loadDB();
    const err = verifyPassword(db, password);
    if (err) return send(res, err.status, { error: err.error, code: err.code });

    if (db.accounts.length === 0) return send(res, 200, { accounts: [] });

    const accounts = db.accounts.map(acc => {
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

    return send(res, 200, { accounts });
  }

  // ── POST /api/accounts  { password, name, issuer, secret, digits, period }
  if (method === 'POST' && pathname === '/api/accounts') {
    const { password, name, issuer, secret, digits = 6, period = 30 } = await readBody(req);
    if (!password)        return send(res, 400, { error: 'Password required' });
    if (!name || !secret) return send(res, 400, { error: 'name and secret are required' });

    try { base32Decode(secret); }
    catch (e) { return send(res, 400, { error: 'Invalid base32 secret: ' + e.message }); }

    const db  = loadDB();
    const err = verifyPassword(db, password);
    if (err) return send(res, err.status, { error: err.error, code: err.code });

    // First account ever — mint the verifier and store it permanently
    if (!db.verifier) {
      db.verifier = buildVerifier(password);
    }

    db.accounts.push({
      id:     crypto.randomUUID(),
      name,
      issuer: issuer || '',
      secret: encrypt(secret.replace(/\s/g, '').toUpperCase(), password),
      digits,
      period,
    });
    saveDB(db);
    return send(res, 201, { success: true });
  }

  // ── DELETE /api/accounts/:id   body: { password }
  if (method === 'DELETE' && pathname.startsWith('/api/accounts/')) {
    const id = pathname.replace('/api/accounts/', '');
    const { password } = await readBody(req);
    if (!password) return send(res, 400, { error: 'Password required' });

    const db  = loadDB();
    const err = verifyPassword(db, password);
    if (err) return send(res, err.status, { error: err.error, code: err.code });

    const before   = db.accounts.length;
    db.accounts    = db.accounts.filter(a => a.id !== id);
    if (db.accounts.length === before) return send(res, 404, { error: 'Account not found' });
    saveDB(db);
    return send(res, 200, { success: true });
  }

  // ── POST /api/parse-uri  { uri }  — no auth needed, pure text parsing
  if (method === 'POST' && pathname === '/api/parse-uri') {
    const { uri } = await readBody(req);
    try { return send(res, 200, parseOtpAuthUri(uri)); }
    catch (e) { return send(res, 400, { error: e.message }); }
  }

  res.writeHead(404); res.end('Not found');
}

// ── Start ──────────────────────────────────────────────────────────────────

http.createServer(async (req, res) => {
  try { await handleRequest(req, res); }
  catch (err) {
    console.error(err);
    send(res, 500, { error: 'Internal server error' });
  }
}).listen(PORT, () => {
  console.log(`\n  🔐 OTP Vault → http://localhost:${PORT}`);
  console.log(`  DB: ${DB_PATH}\n`);
});
