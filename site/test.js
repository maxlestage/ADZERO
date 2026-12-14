// Le site public en PWA, dans un vrai Chromium, servi sous /ADZERO/ comme sur
// GitHub Pages : installabilité (diagnostic de Chrome), service worker,
// lecture hors ligne, mise à jour, explication de l'installation sur iPhone,
// aucune requête extérieure.
//
//   site/build.sh dist && node site/test.js dist      (Playwright requis)
const { chromium, devices } = require('playwright');
const http = require('http'), fs = require('fs'), path = require('path');
const dist = require('path').resolve(process.argv[2] || 'dist');
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
let extra = '';
const server = http.createServer((req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (!p.startsWith('/ADZERO/')) { res.writeHead(404); return res.end(); }
  p = p.slice('/ADZERO/'.length) || 'index.html';
  if (p.endsWith('/')) p += 'index.html';
  fs.readFile(path.join(dist, p), (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/html' }); return res.end(fs.readFileSync(path.join(dist, '404.html'))); }
    let body = data;
    if (p === 'sw.js' && extra) body = Buffer.from(data.toString() + extra);
    res.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(body);
  });
}).listen(0, '127.0.0.1');
const ok = (c, m) => { if (!c) { console.log('ÉCHEC : ' + m); process.exitCode = 1; } else console.log('ok : ' + m); };

(async () => {
  await new Promise((resolve) => server.listening ? resolve() : server.on('listening', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const base = `${origin}/ADZERO/`;
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const errors = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('request', (r) => { if (!r.url().startsWith(origin + '/')) errors.push('externe ' + r.url()); });
  await page.goto(base);
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  ok(await page.evaluate(() => !!navigator.serviceWorker.controller), 'service worker actif et maître de la page');

  const cdp = await context.newCDPSession(page);
  const manifest = await cdp.send('Page.getAppManifest');
  ok(manifest.errors.length === 0, 'manifeste sans erreur ' + JSON.stringify(manifest.errors));
  const install = await cdp.send('Page.getInstallabilityErrors');
  ok(install.installabilityErrors.length === 0, 'installable (Chrome) ' + JSON.stringify(install.installabilityErrors));
  ok(await page.isVisible('#share'), 'bouton Partager visible');
  ok(await page.isHidden('#ios-install'), "pas d'explication iOS sur ordinateur");
  ok(await page.isHidden('#offline'), 'pas de bandeau hors ligne en ligne');

  // Hors ligne : la page et sa feuille de style viennent du cache.
  await context.setOffline(true);
  await page.reload();
  ok((await page.title()).startsWith('ADZERO'), 'accueil lisible hors ligne');
  ok(await page.evaluate(() => getComputedStyle(document.querySelector('.hero')).backgroundImage.startsWith('linear')), 'style appliqué hors ligne');
  await page.waitForSelector('#offline:not([hidden])', { timeout: 5000 }).catch(() => {});
  ok(await page.isVisible('#offline'), 'bandeau « hors ligne » affiché');
  await page.goto(base + 'jamais-vue');
  ok((await page.textContent('h1')).includes('Hors ligne') || (await page.title()).startsWith('ADZERO'), 'page inconnue hors ligne : page de repli');
  await context.setOffline(false);

  // Mise à jour : nouveau service worker → bandeau, puis rechargement accepté.
  await page.goto(base);
  extra = '\n// nouvelle version\n';
  await page.evaluate(async () => (await navigator.serviceWorker.getRegistration()).update());
  await page.waitForSelector('#update:not([hidden])', { timeout: 10000 });
  ok(true, 'bandeau « nouvelle version » affiché');
  await Promise.all([page.waitForEvent('load'), page.click('#reload')]);
  ok(await page.isHidden('#update'), 'rechargé sur la nouvelle version');

  // iPhone (Safari) : explication de l'installation, rendu et encoche.
  const phone = await browser.newContext({ ...devices['iPhone 13'] });
  const ip = await phone.newPage();
  await ip.goto(base);
  ok(await ip.isVisible('#ios-install'), 'explication « Partager → Sur l’écran d’accueil » sur iPhone');
  if (process.env.SCREENSHOT) await ip.screenshot({ path: process.env.SCREENSHOT });
  ok(errors.length === 0, 'aucune erreur ni requête extérieure ' + JSON.stringify(errors));
  await browser.close();
  server.close();
})();
