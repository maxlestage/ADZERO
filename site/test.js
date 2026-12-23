// Le site public en PWA, dans un vrai Chromium, servi sous /ADZERO/ comme sur
// GitHub Pages : installabilité (diagnostic de Chrome), service worker,
// lecture hors ligne, mise à jour (même avec le cache HTTP de GitHub Pages,
// max-age=600, et dans deux onglets), page 404, bandeaux (encoche comptée une
// fois, ancres sous l’en-tête réel), textes publics,
// pied de page de chaque page, explication de l'installation sur iPhone,
// aucune requête extérieure.
//
//   site/build.sh dist && node site/test.js dist      (Playwright requis)
const { chromium, devices } = require('playwright');
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
const { execFileSync } = require('child_process');
const dist = require('path').resolve(process.argv[2] || 'dist');
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
// Nouvelle version publiée : nom du cache et script changent, comme après site/build.sh.
let next = false;
const server = http.createServer((req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (!p.startsWith('/ADZERO/')) { res.writeHead(404); return res.end(); }
  p = p.slice('/ADZERO/'.length) || 'index.html';
  if (p.endsWith('/')) p += 'index.html';
  fs.readFile(path.join(dist, p), (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/html' }); return res.end(fs.readFileSync(path.join(dist, '404.html'))); }
    let body = data;
    if (next && p === 'sw.js') body = Buffer.from(data.toString().replace(/const CACHE = '([^']+)'/, "const CACHE = '$1-v2'"));
    if (next && p === 'app.js') body = Buffer.from(data.toString() + '\nwindow.adzeroNext = true;\n');
    // Comme GitHub Pages : chaque fichier reste dix minutes dans le cache HTTP.
    res.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream', 'Cache-Control': 'max-age=600' });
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
  // L'identité se lit depuis l'origine, commune à tous les sites de l'auteur : elle dit le dossier.
  const identity = JSON.parse(manifest.data).id;
  ok(new URL(identity, origin).href === base, 'identité de l’application propre au site ' + identity);
  const install = await cdp.send('Page.getInstallabilityErrors');
  ok(install.installabilityErrors.length === 0, 'installable (Chrome) ' + JSON.stringify(install.installabilityErrors));
  ok(await page.isVisible('#share'), 'bouton Partager visible');
  ok(await page.isHidden('#ios-install'), "pas d'explication iOS sur ordinateur");
  ok(await page.isHidden('#offline'), 'pas de bandeau hors ligne en ligne');

  // Textes publics : rien n'est promis sans test (AGENTS.md, D5.6).
  const states = await page.$$eval('#appareils .state.ok', (els) => els.map((e) => e.closest('tr').textContent));
  ok(states.length === 1 && states[0].includes('passerelle Linux'), 'seule la passerelle Linux est annoncée « Fonctionne » ' + JSON.stringify(states));
  const descriptions = await page.evaluate(async () => [
    ...[...document.querySelectorAll('meta[name="description"], meta[property="og:description"], meta[name="twitter:description"]')].map((m) => m.content),
    document.querySelector('.lead').textContent,
    (await (await fetch('manifest.webmanifest')).json()).description,
  ]);
  const unproven = descriptions.filter((d) => /iPhone|iPad|Android|Smart TV|téléviseur|téléphone|tablette/i.test(d) && !/en test/i.test(d));
  ok(descriptions.length === 5 && unproven.length === 0, 'descriptions : applications non essayées annoncées « en test » ' + JSON.stringify(unproven));
  const text = (await page.textContent('main')).replace(/\s+/g, ' ');
  const never = text.split(/(?<=[.!?])\s+/).filter((t) => /jamais bloqués|protégés d’office/.test(t));
  ok(never.length > 0 && never.every((t) => t.includes('portail captif')), 'domaines protégés : seulement ceux de la connexion ' + JSON.stringify(never));
  const how = await page.textContent('#fonctionnement');
  ok(!how.includes('introuvable') && how.includes('0.0.0.0'), 'réponse de blocage : 0.0.0.0, pas « introuvable »');
  const backup = await page.$$eval('#vie-privee li', (els) => els.map((e) => e.textContent).filter((t) => /sauvegarde/i.test(t)));
  // La base iOS porte isExcludedFromBackup, Android interdit la sauvegarde
  // (allowBackup="false") : aucune exception à annoncer, mais rien de plus.
  ok(backup.length === 1 && /exclue de la sauvegarde iCloud/.test(backup[0]) && /Android/.test(backup[0])
    && !/peut encore/.test(backup[0]), 'sauvegarde : Android et iCloud exclus ' + JSON.stringify(backup));
  const faq = (await page.textContent('#questions')).replace(/\s+/g, ' ');
  ok(faq.includes('ajoutées d’office') && !faq.includes('Vous choisissez'), 'listes : catalogue ajouté d’office');
  ok(!/\b35 Mo/.test(faq) && /\b50 Mo/.test(faq), 'mémoire de la passerelle : celle du catalogue complet');

  // Page 404 : feuille de style et lien de retour, à toute profondeur.
  const seen = errors.length;
  await page.goto(base + 'a/b');
  ok(await page.evaluate(() => getComputedStyle(document.body).marginTop === '0px'), 'page 404 avec sa feuille de style');
  ok(await page.evaluate(() => document.querySelector('main a').href) === base, 'page 404 : retour à l’accueil');
  // Le 404 de cette navigation est attendu ; toute autre erreur reste comptée.
  errors.splice(seen, errors.length - seen, ...errors.slice(seen).filter((e) => !e.includes('status of 404')));
  // Sur un domaine personnalisé (site à la racine), les chemins suivent SITE_URL.
  const rooted = fs.mkdtempSync(path.join(os.tmpdir(), 'adzero-site-'));
  try {
    execFileSync('sh', [path.join(__dirname, 'build.sh'), rooted], { env: { ...process.env, SITE_URL: 'https://adzero.example' }, stdio: 'ignore' });
    const pages = ['404.html', 'offline.html'].map((f) => fs.readFileSync(path.join(rooted, f), 'utf8'));
    ok(pages.every((h) => h.includes('href="/style.css"') && !h.includes('="/ADZERO/')), 'SITE_URL à la racine : 404 et page hors ligne pointent vers /');
  } finally {
    fs.rmSync(rooted, { recursive: true, force: true });
  }
  await page.goto(base);

  // Pied de page : le même sur chaque page, avec des liens justes à toute profondeur.
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const [name, title] of [['', 'ADZERO —'], ['mentions-legales.html', 'Mentions légales'], ['offline.html', 'Hors ligne'], ['404.html', 'Page introuvable']]) {
    await page.goto(base + name);
    const foot = await page.evaluate(() => {
      const element = document.querySelector('footer.foot');
      return {
        text: element.textContent.replace(/\s+/g, ' '),
        headings: [...element.querySelectorAll('nav')].map((nav) => document.getElementById(nav.getAttribute('aria-labelledby'))?.textContent),
        inside: [...element.querySelectorAll('nav a')].map((a) => a.href).filter((href) => href.startsWith(location.origin)),
      };
    });
    const wanted = ['© 2026 Maxime Nathan Lestage. Tous droits réservés.',
      'ADZERO est un projet indépendant, sans lien avec Apple, Google ou Samsung. Les noms et marques cités appartiennent à leurs propriétaires.',
      'Conçu et développé par Maxime Nathan Lestage', 'Sur l’écran d’accueil', 'Installer l’application'];
    const missing = wanted.filter((t) => !foot.text.replace(/\u00a0/g, ' ').includes(t));
    ok((await page.title()).startsWith(title) && missing.length === 0, `pied de page complet : ${title} ` + JSON.stringify(missing));
    ok(foot.headings.join('|') === 'Le produit|Ressources|Du même auteur|Informations légales'
      && foot.inside.length === 7 && foot.inside.every((href) => href.startsWith(base)), `pied de page : colonnes et liens du site : ${title}`);
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    await page.click('.foot-up');
    await page.waitForFunction(() => window.scrollY === 0, null, { timeout: 5000 }).catch(() => {});
    ok(await page.evaluate(() => window.scrollY === 0), `retour en haut de la page : ${title}`);
  }
  await page.emulateMedia({ reducedMotion: null });
  // Bouton d'installation du pied : montré seulement quand le navigateur le propose.
  await page.goto(base + 'mentions-legales.html');
  await page.evaluate(() => {
    const event = new Event('beforeinstallprompt', { cancelable: true });
    event.prompt = () => { window.adzeroPrompted = true; };
    event.userChoice = Promise.resolve({ outcome: 'accepted' });
    window.dispatchEvent(event);
  });
  await page.click('.foot [data-install]');
  await page.waitForSelector('.foot [data-install]', { state: 'hidden', timeout: 5000 });
  ok(await page.evaluate(() => window.adzeroPrompted === true), 'pied de page : bouton d’installation');
  // Les sites de l'auteur partagent l'origine, donc les caches : ceux des autres restent.
  await page.evaluate(() => caches.open('autre-site'));
  await page.goto(base);

  // Hors ligne : la page et sa feuille de style viennent du cache.
  await context.setOffline(true);
  await page.reload();
  ok((await page.title()).startsWith('ADZERO'), 'accueil lisible hors ligne');
  ok(await page.evaluate(() => getComputedStyle(document.querySelector('.hero')).backgroundImage.startsWith('linear')), 'style appliqué hors ligne');
  await page.waitForSelector('#offline:not([hidden])', { timeout: 5000 }).catch(() => {});
  ok(await page.isVisible('#offline'), 'bandeau « hors ligne » affiché');
  // Le bandeau ne recouvre pas la navigation, même après défilement.
  await page.evaluate(() => window.scrollTo({ top: 1500, behavior: 'instant' }));
  await page.waitForTimeout(200);
  ok(await page.evaluate(() => {
    const link = document.querySelector('nav a');
    const box = link.getBoundingClientRect();
    return document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)?.closest('nav a') === link;
  }), 'bandeau affiché : liens de navigation cliquables');
  // Encoche (iPhone installé, viewport-fit=cover) : Chromium ne la simule pas,
  // on la fixe par --safe-top. Elle doit être comptée une seule fois, quel que
  // soit le nombre de bandeaux affichés, et prise par le premier bandeau visible.
  const notch = await page.evaluate(async () => {
    const root = document.documentElement, header = document.querySelector('header.top');
    const update = document.getElementById('update'), offline = document.getElementById('offline');
    const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    root.style.setProperty('--safe-top', '47px');
    const states = [];
    for (const [u, o] of [[false, false], [false, true], [true, true], [true, false]]) {
      update.hidden = !u; offline.hidden = !o;
      await frame();
      const banners = [update, offline].filter((b) => !b.hidden);
      const total = parseFloat(getComputedStyle(header).paddingTop)
        + banners.reduce((sum, b) => sum + parseFloat(getComputedStyle(b).paddingTop) - 8, 0);
      const top = banners.length ? banners[0].getBoundingClientRect().top - header.getBoundingClientRect().top : 0;
      states.push({ update: u, offline: o, total, top });
    }
    update.hidden = true; offline.hidden = false;
    root.style.removeProperty('--safe-top');
    return states;
  });
  ok(notch.every((s) => s.total === 47 && s.top === 0), 'encoche comptée une seule fois, bandeau sous la barre d’état ' + JSON.stringify(notch));
  // Ancres : elles s'arrêtent sous l'en-tête réel, même avec deux bandeaux
  // sur deux lignes chacun (écran étroit).
  await page.setViewportSize({ width: 360, height: 740 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const anchor = await page.evaluate(async () => {
    const header = document.querySelector('header.top');
    document.getElementById('update').hidden = false;
    const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    await frame();
    window.scrollTo(0, 0);
    window.location.hash = '#appareils';
    await frame();
    const result = {
      header: header.getBoundingClientRect().bottom,
      // Le haut de la section elle-même (sa marge intérieure cacherait l'erreur).
      title: document.getElementById('appareils').getBoundingClientRect().top,
    };
    document.getElementById('update').hidden = true;
    return result;
  });
  ok(anchor.header > 168 && anchor.title >= anchor.header, 'ancre sous un en-tête de deux bandeaux sur écran étroit ' + JSON.stringify(anchor));
  await page.emulateMedia({ reducedMotion: null });
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(base + '?source=pwa');
  ok((await page.title()).startsWith('ADZERO'), 'accueil hors ligne depuis l’application installée (?source=pwa)');
  await page.goto(base + 'mentions-legales.html');
  ok((await page.textContent('h1')).includes('Mentions légales'), 'mentions légales lisibles hors ligne');
  await page.goto(base + 'jamais-vue');
  ok((await page.textContent('h1')).includes('Hors ligne'), 'page inconnue hors ligne : page de repli');
  await page.goto(base + 'a/b');
  ok((await page.textContent('h1')).includes('Hors ligne')
    && await page.evaluate(() => getComputedStyle(document.body).marginTop === '0px'), 'page imbriquée hors ligne : page de repli avec sa feuille de style');
  await context.setOffline(false);

  // Mise à jour : nouveau service worker → bandeau, puis rechargement accepté.
  // Deux onglets ; le script est encore frais dans le cache HTTP (max-age).
  await page.goto(base);
  const other = await context.newPage();
  await other.goto(base);
  ok(await other.evaluate(() => !!navigator.serviceWorker.controller), 'second onglet sous le service worker');
  next = true;
  await page.evaluate(async () => (await navigator.serviceWorker.getRegistration()).update());
  await page.waitForSelector('#update:not([hidden])', { timeout: 10000 });
  ok(true, 'bandeau « nouvelle version » affiché');
  await other.waitForSelector('#update:not([hidden])', { timeout: 10000 });
  await Promise.all([page.waitForEvent('load'), page.click('#reload')]);
  ok(await page.isHidden('#update'), 'rechargé sur la nouvelle version');
  ok(await page.evaluate(() => window.adzeroNext === true), 'nouvelle version : nouveau script, pas celui du cache HTTP');
  // Acceptée dans le premier onglet : « Recharger » fonctionne encore dans l'autre.
  const reloaded = await Promise.all([other.waitForEvent('load', { timeout: 5000 }), other.click('#reload')]).then(() => true, () => false);
  ok(reloaded && await other.evaluate(() => window.adzeroNext === true), 'second onglet : « Recharger » mène à la nouvelle version');
  await other.close();
  const caches = await page.evaluate(() => window.caches.keys());
  ok(caches.includes('autre-site') && caches.filter((key) => key.startsWith('adzero-')).length === 1,
    'ancien cache effacé, caches des autres sites gardés ' + JSON.stringify(caches));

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
