// 오프라인 안내만 제공합니다. 보호 자료(API 응답)와 토큰은 캐시하지 않습니다.
const OFFLINE = '/offline.html';
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open('offline-v1').then((cache) => cache.add(OFFLINE)));
});
self.addEventListener('fetch', (event) => {
  if (event.request.mode !== 'navigate') return;
  event.respondWith(fetch(event.request).catch(() => caches.match(OFFLINE)));
});
