// Images d'ADZERO produites depuis le logo (SVG) : icônes de l'application
// iOS, du site (PWA), écrans de démarrage iPhone et iPad, carte de partage
// et captures pour l'installation. Les fichiers produits sont versionnés ;
// relancer après un changement du logo ou du site :
//
//   node design/render.js [dist]     (Playwright et Chromium requis)
//
// Les captures du site demandent qu'il soit construit : site/build.sh dist
// (dist/ à la racine du dépôt par défaut, ou le dossier donné).
// La carte de partage ne promet que ce que dit le site : appareils « en test ».
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const http = require('http');

const root = path.resolve(__dirname, '..');
const navy = '#1e3a5f';

// Le bouclier et le zéro barré, dans un carré de 48.
const shield = (fill, stroke) => `
  <path fill="${fill}" d="M24 2l18 7v13c0 12-8 20-18 24C14 42 6 34 6 22V9z"/>
  <path fill="none" stroke="${stroke}" stroke-width="4" stroke-linecap="round"
        d="M24 13c5 0 7 5 7 10s-2 10-7 10-7-5-7-10 2-10 7-10zM18 31l12-16"/>`;

// Icône pleine (iOS, PWA, maskable) : fond plein, bouclier dans la zone sûre.
const icon = (size, scale = 0.6) => `
  <svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 48 48">
    <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#2b5688"/><stop offset="1" stop-color="#15304f"/></linearGradient></defs>
    <rect width="48" height="48" fill="url(#g)"/>
    <g transform="translate(24 24.4) scale(${scale}) translate(-24 -24)">${shield('#ffffff', navy)}</g>
  </svg>`;

const bareShield = (size) => `
  <svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 48 48">${shield('#ffffff', navy)}</svg>`;

// Écran de démarrage (PWA sur iOS) : fond de la marque, bouclier, nom.
const splash = (w, h) => `
  <div style="width:${w}px;height:${h}px;display:grid;place-items:center;
              background:#1e3a5f;font-family:Inter,system-ui,sans-serif">
    <div style="display:grid;justify-items:center;gap:${Math.round(w * 0.04)}px">
      ${bareShield(Math.round(Math.min(w, h) * 0.26))}
      <div style="color:#fff;font-weight:800;letter-spacing:.08em;font-size:${Math.round(Math.min(w, h) * 0.075)}px">ADZERO</div>
    </div>
  </div>`;

// Carte de partage (Open Graph, 1200 × 630).
const card = (version) => `
  <div style="width:1200px;height:630px;box-sizing:border-box;padding:72px 80px;display:flex;
              align-items:center;justify-content:space-between;gap:48px;color:#fff;
              background:radial-gradient(circle at 85% 20%,#3a6aa3 0,transparent 45%),linear-gradient(160deg,#21456f,#0f2238);
              font-family:Inter,system-ui,sans-serif">
    <div style="max-width:720px">
      <div style="display:flex;align-items:center;gap:16px;font-weight:800;letter-spacing:.08em;font-size:34px">
        ${bareShield(52)} ADZERO</div>
      <div style="margin-top:36px;font-size:64px;line-height:1.08;font-weight:800;letter-spacing:-.02em">
        Moins de publicités et de traqueurs, sans tricher.</div>
      <div style="margin-top:28px;font-size:28px;color:#c9d8ea">
        Local · sans compte · aucune donnée de visionnage</div>
      <div style="margin-top:36px;display:inline-block;padding:8px 18px;border:2px solid #6f93bd;border-radius:999px;
                  font-size:22px;color:#dbe7f5">Passerelle locale · iPhone, iPad, Android en test · v${version}</div>
    </div>
    <div style="filter:drop-shadow(0 24px 48px rgba(0,0,0,.35))">${bareShield(300)}</div>
  </div>`;

// Écrans de démarrage d'iOS : taille en points, échelle.
const devices = [
  [440, 956, 3], [402, 874, 3], [430, 932, 3], [393, 852, 3], [428, 926, 3], [390, 844, 3],
  [375, 812, 3], [414, 896, 3], [414, 896, 2], [414, 736, 3], [375, 667, 2],
  [1024, 1366, 2], [834, 1194, 2], [820, 1180, 2], [810, 1080, 2], [744, 1133, 2],
];

async function shot(page, html, file, width, height, transparent = false) {
  await page.setViewportSize({ width, height });
  await page.setContent(`<html><body style="margin:0;background:transparent">${html}</body></html>`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  await page.screenshot({ path: file, omitBackground: transparent, clip: { x: 0, y: 0, width, height } });
}

(async () => {
  const version = /^version = "([0-9.]+)"/m.exec(fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8'))[1];
  const browser = await chromium.launch();
  const page = await browser.newPage({ deviceScaleFactor: 1 });

  // Application iOS.
  const assets = path.join(root, 'apps/ios/App/Assets.xcassets');
  await shot(page, icon(1024), path.join(assets, 'AppIcon.appiconset/icon-1024.png'), 1024, 1024);
  for (const scale of [2, 3]) {
    await shot(page, bareShield(96 * scale), path.join(assets, `LaunchShield.imageset/shield@${scale}x.png`),
      96 * scale, 96 * scale, true);
  }

  // Site (PWA).
  const icons = path.join(root, 'site/icons');
  await shot(page, icon(192), path.join(icons, 'icon-192.png'), 192, 192);
  await shot(page, icon(512), path.join(icons, 'icon-512.png'), 512, 512);
  await shot(page, icon(512, 0.5), path.join(icons, 'maskable-512.png'), 512, 512);
  await shot(page, icon(180), path.join(icons, 'apple-touch-icon.png'), 180, 180);
  await shot(page, card(version), path.join(icons, 'og.png'), 1200, 630);
  for (const [w, h, s] of devices) {
    await shot(page, splash(w * s, h * s), path.join(icons, `splash-${w * s}x${h * s}.png`), w * s, h * s);
  }

  // Captures pour la fenêtre d'installation (site construit dans dist/).
  const dist = path.resolve(process.argv[2] || path.join(root, 'dist'));
  if (fs.existsSync(path.join(dist, 'index.html'))) {
    const server = http.createServer((req, res) => {
      const file = path.join(dist, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html'));
      fs.readFile(file, (err, data) => {
        res.writeHead(err ? 404 : 200, { 'Content-Type': file.endsWith('.css') ? 'text/css' : file.endsWith('.svg') ? 'image/svg+xml' : 'text/html' });
        res.end(data);
      });
    }).listen(0, '127.0.0.1');
    await new Promise((r) => server.on('listening', r));
    const base = `http://127.0.0.1:${server.address().port}/`;
    for (const [name, width, height, scale] of [['narrow', 390, 844, 2], ['wide', 1280, 800, 1]]) {
      const shotPage = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: scale });
      await shotPage.goto(base);
      await shotPage.screenshot({ path: path.join(icons, `screenshot-${name}.png`) });
      await shotPage.close();
    }
    server.close();
  } else {
    console.log(`${dist} sans index.html : captures non refaites (site/build.sh dist)`);
  }
  await browser.close();
  console.log('images produites');
})();
