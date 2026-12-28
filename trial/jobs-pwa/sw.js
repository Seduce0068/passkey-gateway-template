self.addEventListener("install", function() {
  self.skipWaiting();
});
self.addEventListener("activate", function(e) {
  e.waitUntil(self.clients.claim());
});
self.addEventListener("fetch", function(e) {
  if (e.request.method !== "GET" || e.request.mode === "navigate") return;
  e.respondWith(fetch(e.request));
});
