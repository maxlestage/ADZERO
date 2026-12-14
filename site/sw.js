// Service worker du site public d'ADZERO : lecture hors ligne et mises à jour.
// Les pages viennent du réseau d'abord (toujours à jour), du cache sinon ;
// les fichiers statiques du cache d'abord. Le nom du cache change avec le
// contenu du site (site/build.sh) : l'ancien est effacé à l'activation.
const CACHE = 'adzero-{{CACHE}}';
const PRECACHE = [
  './',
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
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(PRECACHE)));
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
          return (await caches.match(request, { ignoreSearch: true }))
            || (await caches.match('./'))
            || caches.match('offline.html');
        }),
    );
    return;
  }

  event.respondWith(
    caches.match(request).then((hit) => hit || fetch(request).then((response) => {
      if (response.ok && response.type === 'basic') {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(request, copy));
      }
      return response;
    })),
  );
});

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
