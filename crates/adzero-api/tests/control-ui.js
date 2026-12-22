// Le centre de contrôle dans un vrai Chromium au format iPhone, servi par une
// vraie passerelle (`adzero serve --api`) : appairage, état, pause, blocages
// réels (requêtes DNS), faux positif, appareils, liste blanche, codes
// d'appairage, installabilité, service worker, lecture hors ligne,
// déconnexion ; aucune requête extérieure, aucune erreur.
//
//   cargo build -p adzero-cli
//   node crates/adzero-api/tests/control-ui.js target/debug/adzero [capture.png]
// (Playwright requis.)
const { chromium } = require('playwright');
const { execFileSync, spawn } = require('child_process');
const dgram = require('dgram'), fs = require('fs'), net = require('net'), os = require('os'), path = require('path');

const bin = path.resolve(process.argv[2] || 'target/debug/adzero');
const shot = process.argv[3];
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adzero-ui-'));
const db = path.join(dir, 'adzero.db');
const ok = (c, m) => { if (!c) { console.log('ÉCHEC : ' + m); process.exitCode = 1; } else console.log('ok : ' + m); };
const cli = (...args) => execFileSync(bin, ['--db', db, ...args], { encoding: 'utf8' }).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

/** Une adresse IPv4 privée de cette machine (réseau local), s'il y en a une. */
function lanAddress() {
  const all = Object.values(os.networkInterfaces()).flat();
  const lan = all.find((a) => a.family === 'IPv4' && !a.internal && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address));
  return lan ? lan.address : null;
}

/** Une requête DNS A pour `name`, et la réponse (code de retour) ; envoyée
 * depuis l'adresse `from` si elle est donnée (un « appareil du réseau »). */
function dnsQuery(port, name, from) {
  const labels = name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  const packet = Buffer.concat([Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), ...labels, Buffer.from([0, 0, 1, 0, 1])]);
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => { socket.close(); resolve(null); }, 3000);
    socket.on('message', (msg) => { clearTimeout(timer); socket.close(); resolve(msg[3] & 0x0f); });
    const send = () => socket.send(packet, port, '127.0.0.1');
    if (from) socket.bind({ address: from }, send); else send();
  });
}

(async () => {
  fs.writeFileSync(path.join(dir, 'pubs.txt'), 'pubs.exemple.com\ntraqueur.exemple.net\n');
  cli('init');
  const [dnsPort, apiPort] = [await freePort(), await freePort()];
  const gateway = spawn(bin, ['--db', db, 'serve', '--catalog', 'false', '--listen', `127.0.0.1:${dnsPort}`, '--upstream', '127.0.0.1:9',
    '--ads', path.join(dir, 'pubs.txt'), '--api', `127.0.0.1:${apiPort}`, '--update-hours', '0'], { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  gateway.stdout.on('data', (d) => { out += d; });
  for (let i = 0; i < 50 && !out.includes('API locale'); i++) await sleep(100);
  ok(out.includes(`API locale sur http://127.0.0.1:${apiPort}`), 'passerelle démarrée avec son API');

  // Deux blocages réels, enregistrés par la passerelle (toutes les 5 s).
  ok(await dnsQuery(dnsPort, 'pubs.exemple.com') !== null, 'requête DNS bloquée servie');
  await dnsQuery(dnsPort, 'traqueur.exemple.net');
  // Un appareil du réseau local (adresse privée de la machine) : noté par la passerelle.
  const lan = lanAddress();
  if (lan) await dnsQuery(dnsPort, 'pubs.exemple.com', lan);
  await sleep(6000);

  const origin = `http://127.0.0.1:${apiPort}`;
  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true,
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1',
  });
  const page = await context.newPage();
  // ADZERO_UI_SLOW=6 : processeur 6 fois plus lent (courses entre requêtes).
  if (process.env.ADZERO_UI_SLOW) {
    const slow = await context.newCDPSession(page);
    await slow.send('Emulation.setCPUThrottlingRate', { rate: Number(process.env.ADZERO_UI_SLOW) });
  }
  const errors = [];
  let offline = false;
  page.on('console', (m) => { if (m.type() === 'error' && !offline && !/401|403/.test(m.text())) errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('request', (r) => { if (!r.url().startsWith(origin + '/')) errors.push('externe ' + r.url()); });
  // Confirmations acceptées ; une question (prompt) reçoit `promptAnswer`.
  let promptAnswer = '';
  page.on('dialog', (d) => d.accept(d.type() === 'prompt' ? promptAnswer : undefined));
  // Attend une notification contenant `text` (une précédente peut être encore affichée).
  const toast = async (text) => {
    await page.waitForFunction((t) => { const el = document.querySelector('#toast'); return !el.hidden && el.textContent.includes(t); }, text, { timeout: 10000 }).catch(() => {});
    return page.textContent('#toast');
  };

  await page.goto(origin + '/');
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  ok(await page.evaluate(() => !!navigator.serviceWorker.controller), 'service worker actif');
  ok(await page.isVisible('#view-pair') && await page.isHidden('#tabs'), "écran d'appairage d'abord");
  ok(await page.isVisible('#install-hint'), "iPhone dans Safari : explication « Sur l'écran d'accueil »");
  ok(await page.inputValue('#pair-name') === 'iPhone', "nom proposé : iPhone");

  const cdp = await context.newCDPSession(page);
  const manifest = await cdp.send('Page.getAppManifest');
  ok(manifest.errors.length === 0, 'manifeste sans erreur ' + JSON.stringify(manifest.errors));
  const install = await cdp.send('Page.getInstallabilityErrors');
  ok(install.installabilityErrors.length === 0, 'installable ' + JSON.stringify(install.installabilityErrors));

  // Appairage : un mauvais code, puis le bon (créé sur la passerelle).
  const code = cli('api', 'pair');
  await page.fill('#pair-code', 'ZZZZ-ZZZZ');
  await page.click('#pair-form button[type=submit]');
  await page.waitForSelector('#pair-error:not([hidden])');
  ok((await page.textContent('#pair-error')).includes('invalide'), 'mauvais code refusé, message clair');
  await page.fill('#pair-code', code.toLowerCase());
  await page.fill('#pair-name', 'iPhone de test');
  await page.click('#pair-form button[type=submit]');
  await page.waitForSelector('#tabs:not([hidden])');
  ok(await page.evaluate(() => (localStorage.getItem('adzero.token') || '').length === 64), 'appairé : jeton de cet appareil gardé');
  ok(cli('api', 'clients').includes('iPhone de test'), 'la passerelle connaît le nouvel appareil');

  // Accueil : état, statistiques, derniers blocages.
  await page.waitForSelector('#status.on');
  ok((await page.textContent('#status-title')) === 'Protection active', 'protection active');
  await page.waitForSelector('#recent li');
  ok((await page.textContent('#recent')).includes('pubs.exemple.com'), 'blocage réel affiché');
  ok((await page.textContent('#stats')).includes('Traqueurs bloqués'), 'statistiques affichées');
  if (shot) await page.screenshot({ path: shot.replace(/\.png$/, '-accueil.png') });

  await page.click('[data-pause="15"]');
  await page.waitForSelector('#status.paused');
  ok((await page.textContent('#status-detail')).includes('Reprise automatique'), 'pause de 15 min, reprise annoncée');
  ok(cli('status').includes('pause'), 'la passerelle est en pause');
  await page.click('#resume');
  await page.waitForSelector('#status.on');
  ok(true, 'protection reprise');

  // Historique : débloquer un domaine (faux positif).
  await page.click('[data-tab=history]');
  ok(await page.evaluate(() => document.activeElement.id === 'title'), 'changement d\'onglet annoncé (focus sur le titre)');
  await page.waitForSelector('#history li button');
  await page.click('#history li button[aria-label="Débloquer pubs.exemple.com"]');
  ok((await toast("n'est plus bloqué")).includes("pubs.exemple.com n'est plus bloqué"), 'faux positif : domaine débloqué');
  ok(cli('allow', 'list').includes('pubs.exemple.com'), 'domaine sur la liste blanche de la passerelle');

  // Appareils : ajout, exclusion, codes d'appairage.
  await page.click('[data-tab=devices]');
  await page.click('#view-devices summary');
  await page.fill('#device-form [name=name]', 'Télé du salon');
  await page.selectOption('#device-form [name=kind]', 'tizen');
  await page.fill('#device-form [name=address]', '192.168.1.42');
  await page.click('#device-form button[type=submit]');
  await page.waitForSelector('#devices li .title');
  ok((await page.textContent('#devices')).includes('Smart TV Tizen · 192.168.1.42'), 'appareil ajouté avec son adresse');
  await page.click('#devices .switch input');
  ok((await toast("n'est plus filtré")).includes("Télé du salon n'est plus filtré"), 'appareil exclu du filtrage');
  ok(cli('device', 'list').includes('exclu'), "exclusion enregistrée par la passerelle");
  ok(await page.waitForFunction(() => document.querySelector('#devices li .sub').textContent.includes('non filtré'), null, { timeout: 5000 })
    .then(() => true, () => false), 'la ligne suit l\'interrupteur (« non filtré »)');
  promptAnswer = 'Télé de la chambre';
  await page.click('#devices button[aria-label="Renommer Télé du salon"]');
  ok((await toast("s'appelle maintenant")).includes('Télé de la chambre'), 'appareil renommé depuis le centre de contrôle');
  await page.waitForFunction(() => document.querySelector('#devices li .title').textContent === 'Télé de la chambre');
  ok(cli('device', 'list').includes('Télé de la chambre'), 'nouveau nom enregistré par la passerelle');
  ok((await page.textContent('#clients')).includes('cet appareil'), 'cet appareil reconnu parmi les accès');
  if (lan) {
    ok((await page.textContent('#seen')).includes(lan), `appareil vu sur le réseau (${lan})`);
    await page.click(`#seen button[aria-label="Déclarer ${lan}"]`);
    ok((await toast('déclaré')).includes('déclaré'), 'appareil vu déclaré d\'un geste');
    await page.waitForFunction((a) => document.querySelector('#devices').textContent.includes(a), lan);
    ok(cli('device', 'list').includes(lan), 'appareil déclaré sur la passerelle, avec son adresse');
    ok((await page.textContent('#seen')).includes('Aucun nouvel appareil'), 'plus rien à déclarer');
  } else {
    console.log("sauté : aucune adresse privée sur cette machine (appareils vus sur le réseau)");
  }
  await page.click('#new-code');
  await page.waitForSelector('#code-card:not([hidden])');
  ok(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(await page.textContent('#code')), 'code pour un autre appareil');
  ok((await page.textContent('#code-expiry')).includes('Valable encore 9 min') || (await page.textContent('#code-expiry')).includes('Valable encore 10 min'), 'durée du code affichée');

  // Réglages : liste blanche, plateformes, journal.
  await page.click('[data-tab=settings]');
  await page.fill('#allow-domain', 'Exemple.FR');
  await page.click('#allow-form button');
  ok((await toast('ne sera plus bloqué')).includes('exemple.fr ne sera plus bloqué'), 'domaine ajouté à la liste blanche');
  await page.waitForFunction(() => document.querySelector('#allowlist').textContent.includes('exemple.fr'));
  ok((await page.$$('#platforms li')).length > 5, 'plateformes listées');
  ok((await page.textContent('#events')).length > 0, 'journal de sécurité');
  const diagnostic = await page.textContent('#diagnostics');
  ok(diagnostic.includes('1 liste locale (fichiers)') && diagnostic.includes('La protection est active'), 'diagnostic affiché');
  // Chaque point à surveiller ou à corriger dit quoi faire ; un point en ordre, non.
  const problems = (await page.$$('#diagnostics li.warning, #diagnostics li.error')).length;
  ok((await page.$$('#diagnostics li.warning .sub, #diagnostics li.error .sub')).length === problems
    && (await page.$$('#diagnostics li.ok .sub')).length === 0, 'diagnostic : quoi faire pour chaque point à surveiller');
  if (shot) await page.screenshot({ path: shot.replace(/\.png$/, '-reglages.png'), fullPage: true });

  // Hors ligne : l'interface et les dernières données restent lisibles.
  await page.click('[data-tab=home]');
  await page.waitForSelector('#recent li');
  offline = true;
  await context.setOffline(true);
  await page.reload();
  // Le délai de l'interface (10 s) borne l'attente même si la requête reste pendante.
  await page.waitForSelector('#offline:not([hidden])', { timeout: 15000 }).catch(() => {});
  ok(await page.isVisible('#offline'), 'hors ligne : bandeau « passerelle injoignable »');
  ok((await page.textContent('#recent')).includes('pubs.exemple.com'), 'hors ligne : dernières données affichées');
  ok(await page.evaluate(() => getComputedStyle(document.querySelector('.tabs')).position === 'fixed'), 'hors ligne : style appliqué');
  await context.setOffline(false);
  offline = false;

  // Déconnexion : le jeton est révoqué sur la passerelle.
  await page.reload();
  await page.click('[data-tab=settings]');
  await page.click('#logout');
  await page.waitForSelector('#view-pair:not([hidden])');
  ok(await page.evaluate(() => !localStorage.getItem('adzero.token')), 'déconnecté : jeton oublié');
  ok(!cli('api', 'clients').includes('iPhone de test'), 'déconnecté : accès révoqué sur la passerelle');

  ok(errors.length === 0, 'aucune erreur ni requête extérieure ' + JSON.stringify(errors));
  await browser.close();
  gateway.kill('SIGTERM');
  await new Promise((r) => gateway.on('exit', r));
  fs.rmSync(dir, { recursive: true, force: true });
})().catch((e) => { console.log('ÉCHEC : ' + e.stack); process.exit(1); });
