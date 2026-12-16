/* AppLock by Biplop Remote service worker.
   Caches only the static shell for instant open / installability.
   API and hub traffic is always network-only: device state and
   commands must never be served from cache. */
const CACHE = "sal-remote-shell-v5";
const SHELL = ["/", "/index.html", "/app.css", "/app.js",
  "/manifest.webmanifest", "/icon.svg", "/icon-192.png", "/icon-512.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" ||
      url.origin !== self.location.origin ||
      url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/ws/") ||
      url.pathname.startsWith("/hubs/")) {
    return; // network only
  }
  event.respondWith(
    fetch(event.request)
      .then((response) => {
        if (response.ok && SHELL.includes(url.pathname)) {
          const copy = response.clone();
          caches.open(CACHE).then((cache) => cache.put(event.request, copy));
        }
        return response;
      })
      .catch(async () => {
        const cached = await caches.match(event.request);
        if (cached) return cached;
        // Offline fallback to the shell only for page navigations;
        // never mask a missing asset/API with HTML.
        if (event.request.mode === "navigate") {
          return (await caches.match("/index.html")) ||
            new Response("Offline.", { status: 503 });
        }
        return new Response("Offline.", { status: 503 });
      }));
});
