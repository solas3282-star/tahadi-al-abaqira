/* تحدي العباقرة: تثبيت كتطبيق + تنبيهات. الشبكة أولًا (عشان النسخة الجديدة تظهر فورًا)، ولو مفيش نت يفتح آخر نسخة اتفتحت */
var C = 'tahadi-shell-v1';
self.addEventListener('install', function (e) { self.skipWaiting(); });
self.addEventListener('activate', function (e) { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', function (e) {
  var r = e.request;
  if (r.method !== 'GET' || r.mode !== 'navigate') return;
  e.respondWith(fetch(r).then(function (res) { var cp = res.clone(); caches.open(C).then(function (c) { c.put('/', cp); }); return res; }).catch(function () { return caches.match('/'); }));
});
self.addEventListener('push', function (e) {
  e.waitUntil(self.registration.showNotification('طلب اشتراك جديد 🔔', { body: 'فيه طالب بعت طلب اشتراك. افتحي لوحة ميس سالي.', icon: '/icon-192.png', badge: '/icon-192.png', tag: 'sub-req', renotify: true, data: { url: '/' } }));
});
self.addEventListener('notificationclick', function (e) {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (cl) { if (cl.length) return cl[0].focus(); return self.clients.openWindow('/'); }));
});
