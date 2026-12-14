// ADZERO — service worker du centre de contrôle : l'interface s'ouvre même
// quand la passerelle est injoignable. Les réponses de l'API ne sont jamais
// mises en cache ici (elles portent le jeton de l'appareil).
"use strict";

const CACHE = "adzero-control-{{CACHE}}";
const PRECACHE = ["./", "{{PRECACHE}}"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(PRECACHE)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith("adzero-control-") && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

self.addEventListener("message", (event) => {
  if (event.data === "skip-waiting") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;
  if (request.mode === "navigate") {
    // Page : le réseau d'abord (version à jour), sinon la copie.
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response.ok && url.pathname === "/") {
          const cache = await caches.open(CACHE);
          await cache.put("./", response.clone());
        }
        return response;
      } catch {
        return (await caches.match("./")) || Response.error();
      }
    })());
    return;
  }
  // Fichiers : la copie d'abord, sinon le réseau (et on garde la copie).
  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    const response = await fetch(request);
    if (response.ok) {
      const cache = await caches.open(CACHE);
      await cache.put(request, response.clone());
    }
    return response;
  })());
});
