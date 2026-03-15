#!/usr/bin/env node

/**
 * embed-fonts.js
 *
 * Downloads JetBrains Mono and Syne from Google Fonts (woff2),
 * then rewrites index.html to inline them as base64 data URIs.
 *
 * Run once:  node embed-fonts.js
 * Result:    index.html becomes fully self-contained — no network needed.
 *
 * Fonts used:
 *   JetBrains Mono  400, 600, 700  (code / OTP digits)
 *   Syne            400, 500, 700, 800  (UI labels, headings)
 *
 * Both fonts are open-source under the SIL Open Font License 1.1.
 */

const https  = require('https');
const http   = require('http');
const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');

// ── Font definitions ───────────────────────────────────────────────────────
// Google Fonts CSS2 API URLs — one per weight so we get clean, targeted CSS.
// The User-Agent selects woff2 (modern, smallest format).

const FONT_REQUESTS = [
  // JetBrains Mono
  { family: 'JetBrains Mono', weight: 400, style: 'normal' },
  { family: 'JetBrains Mono', weight: 600, style: 'normal' },
  { family: 'JetBrains Mono', weight: 700, style: 'normal' },
  // Syne
  { family: 'Syne', weight: 400, style: 'normal' },
  { family: 'Syne', weight: 500, style: 'normal' },
  { family: 'Syne', weight: 700, style: 'normal' },
  { family: 'Syne', weight: 800, style: 'normal' },
];

const GOOGLE_FONTS_UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// ── Helpers ────────────────────────────────────────────────────────────────

function fetch(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const options = { headers: { 'User-Agent': GOOGLE_FONTS_UA, ...headers } };
    mod.get(url, options, res => {
      // Follow redirects
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetch(res.headers.location, headers).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        return reject(new Error(`HTTP ${res.statusCode} for ${url}`));
      }
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end',  () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    }).on('error', reject);
  });
}

function googleFontsUrl(family, weight) {
  const f = encodeURIComponent(family);
  return `https://fonts.googleapis.com/css2?family=${f}:wght@${weight}&display=swap`;
}

// Extract all woff2 URLs from a Google Fonts CSS response
function extractWoff2Urls(css) {
  const urls = [];
  const re = /url\((https:\/\/fonts\.gstatic\.com\/[^)]+\.woff2)\)/g;
  let m;
  while ((m = re.exec(css)) !== null) urls.push(m[1]);
  return [...new Set(urls)];
}

// ── Main ───────────────────────────────────────────────────────────────────

async function main() {
  const indexPath = path.join(__dirname, 'index.html');
  if (!fs.existsSync(indexPath)) {
    console.error('❌  index.html not found in', __dirname);
    process.exit(1);
  }

  console.log('\n🔤  OTP Vault — Font Embedder\n');

  // Step 1: Fetch CSS from Google Fonts to discover woff2 URLs
  const fontFaces = [];  // { family, weight, style, url, b64 }

  for (const req of FONT_REQUESTS) {
    const cssUrl = googleFontsUrl(req.family, req.weight);
    process.stdout.write(`  Fetching CSS  ${req.family} ${req.weight} … `);
    const css = (await fetch(cssUrl)).toString('utf8');
    const urls = extractWoff2Urls(css);
    if (!urls.length) {
      console.log('⚠  no woff2 URLs found');
      continue;
    }
    console.log(`found ${urls.length} URL(s)`);
    for (const url of urls) {
      fontFaces.push({ ...req, url, b64: null });
    }
  }

  // Step 2: Download each woff2 file
  console.log('');
  for (const f of fontFaces) {
    process.stdout.write(`  Downloading   ${f.family} ${f.weight} … `);
    const buf = await fetch(f.url);
    f.b64 = buf.toString('base64');
    console.log(`${(buf.length / 1024).toFixed(1)} KB`);
  }

  // Step 3: Build @font-face CSS block with inline data URIs
  const fontFaceBlock = fontFaces.map(f => `
@font-face {
  font-family: '${f.family}';
  font-style:  ${f.style};
  font-weight: ${f.weight};
  font-display: swap;
  src: url('data:font/woff2;base64,${f.b64}') format('woff2');
}`).join('\n');

  // Step 4: Rewrite index.html
  let html = fs.readFileSync(indexPath, 'utf8');

  // Remove the Google Fonts <link> tags
  html = html
    .replace(/<link rel="preconnect" href="https:\/\/fonts\.googleapis\.com"[^>]*>\s*/g, '')
    .replace(/<link rel="preconnect" href="https:\/\/fonts\.gstatic\.com"[^>]*>\s*/g, '')
    .replace(/<link href="https:\/\/fonts\.googleapis\.com\/css2\?[^"]*"[^>]*>\s*/g, '');

  // Inject the @font-face block at the top of the first <style> tag
  html = html.replace('<style>', `<style>\n/* ── Self-hosted fonts (embedded base64 woff2) ── */${fontFaceBlock}\n`);

  // Write output — keep a backup of the original
  const backupPath = indexPath.replace('.html', '.original.html');
  if (!fs.existsSync(backupPath)) {
    fs.copyFileSync(indexPath, backupPath);
    console.log(`\n  Backup saved → ${path.basename(backupPath)}`);
  }

  fs.writeFileSync(indexPath, html);

  const sizeBefore = fs.statSync(backupPath).size;
  const sizeAfter  = fs.statSync(indexPath).size;
  console.log(`\n✅  Done!`);
  console.log(`   index.html  ${(sizeBefore/1024).toFixed(1)} KB → ${(sizeAfter/1024).toFixed(1)} KB (fonts embedded)`);
  console.log(`   The app now works fully offline.\n`);
}

main().catch(err => {
  console.error('\n❌ Error:', err.message);
  process.exit(1);
});
