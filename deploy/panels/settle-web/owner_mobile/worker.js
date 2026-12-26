self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.mode !== 'navigate' || !request.url.startsWith(self.registration.scope)) return;
  event.respondWith(fetch(request,{cache:'no-store'}).catch(() => new Response(
    '<meta charset=utf-8><meta name="viewport" content="width=device-width"><body dir="rtl" style="background:#0d1b32;color:white;text-align:center;padding:25vh 5vw;font-family:sans-serif"><p>اتصال اینترنت قطع است.</p><button style="padding:14px" onclick="location.reload()">تلاش دوباره</button>',
    {headers:{'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store'}})));
});