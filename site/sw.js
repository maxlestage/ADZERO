// Service worker du site public d'ADZERO : lecture hors ligne et mises à jour.
// Les pages viennent du réseau d'abord (toujours à jour), du cache sinon ;
// les fichiers statiques du cache d'abord. Le nom du cache change avec le
// contenu du site (site/build.sh) : l'ancien est effacé à l'activation.
// Les fichiers d'une nouvelle version sont pris sur le serveur, jamais dans le
// cache HTTP du navigateur (GitHub Pages sert tout avec max-age=600) : sinon le
// cache tout neuf recevrait l'ancien script et l'ancienne feuille de style.
const CACHE = 'adzero-{{CACHE}}';
const PRECACHE = [
  './',
  'mentions-legales.html',
  'offline.html',
  'style.css',
  'app.js',
  'favicon.svg',
  'manifest.webmanifest',
  'icons/icon-192.png',
  'icons/icon-512.png',
  'icons/maskable-512.png',
  'icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE)
    .then((cache) => cache.addAll(PRECACHE.map((url) => new Request(url, { cache: 'reload' })))));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key.startsWith('adzero-') && key !== CACHE)
        .map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

// La page demande d'activer la nouvelle version quand l'utilisateur l'accepte.
self.addEventListener('message', (event) => {
  if (event.data === 'skipWaiting') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET' || new URL(request.url).origin !== self.location.origin) return;

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(request, copy));
          }
          return response;
        })
        .catch(async () => {
          // Servie depuis l'appareil : la page l'indique (navigator.onLine ne
          // suffit pas, il reste vrai quand seul le serveur est injoignable).
          event.waitUntil(tellOffline(event.resultingClientId));
          // L'accueil n'est servi que pour sa propre adresse : sous une autre,
          // ses liens relatifs ne mèneraient à rien. Sinon, la page de repli.
          return (await caches.match(request, { ignoreSearch: true }))
            || (isHome(request.url) && await caches.match('./'))
            || caches.match('offline.html');
        }),
    );
    return;
  }

  event.respondWith(
    caches.match(request).then((hit) => hit || fetch(request, { cache: 'no-cache' }).then((response) => {
      if (response.ok && response.type === 'basic') {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(request, copy));
      }
      return response;
    })),
  );
});

// Adresse de l'accueil : ./, ./index.html, quels que soient les paramètres (?source=pwa).
function isHome(url) {
  const home = new URL('./', self.location.href).pathname;
  const path = new URL(url).pathname;
  return path === home || path === `${home}index.html`;
}

// La page n'existe qu'une fois la navigation engagée : on l'attend un peu.
async function tellOffline(id) {
  for (let attempt = 0; attempt < 30 && id; attempt += 1) {
    const client = await self.clients.get(id);
    if (client) {
      client.postMessage('offline');
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}
