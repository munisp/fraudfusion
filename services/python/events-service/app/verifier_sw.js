/* FraudFusion Verifier service worker (Round 63).
   Cache-first for the app shell so the verifier works fully offline;
   network-first for public keys so revoked keys propagate fast, with the
   cached set as offline fallback. */
const SHELL = "ff-verifier-v1";
const ASSETS = ["/verifier", "/verifier.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(ASSETS)));
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((names) => Promise.all(
    names.filter((n) => n !== SHELL).map((n) => caches.delete(n)))));
  self.clients.claim();
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.pathname === "/v1/public/keys") {
    // network-first: key revocations must reach devices quickly
    e.respondWith(fetch(e.request).then((r) => {
      const copy = r.clone();
      caches.open(SHELL).then((c) => c.put(e.request, copy));
      return r;
    }).catch(() => caches.match(e.request)));
    return;
  }
  if (ASSETS.includes(url.pathname)) {
    e.respondWith(caches.match(e.request).then((r) => r || fetch(e.request)));
    return;
  }
  // live verification calls: never cached — state must be fresh
});
