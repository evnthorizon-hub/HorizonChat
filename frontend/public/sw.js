const CACHE_NAME = 'horizonchat-v2';
const APP_SHELL = [
  '/',
  '/index.html',
  '/manifest.webmanifest',
  '/icons/icon.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon-180.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== 'GET' ||
    url.origin !== self.location.origin ||
    url.pathname === '/sw.js' ||
    url.pathname.startsWith('/api') ||
    url.pathname.startsWith('/ws')
  ) {
    return;
  }

  event.respondWith(
    fetch(event.request)
      .then((response) => {
        if (response && response.status === 200 && response.type === 'basic') {
          const cloned = response.clone();
          caches
            .open(CACHE_NAME)
            .then((cache) => cache.put(event.request, cloned))
            .catch(() => {});
        }
        return response;
      })
      .catch(() =>
        caches.match(event.request).then((cached) => {
          if (cached) return cached;
          if (event.request.mode === 'navigate') {
            return caches.match('/index.html').then(
              (shell) =>
                shell ||
                new Response('Offline', {
                  status: 503,
                  statusText: 'Offline',
                  headers: { 'Content-Type': 'text/plain; charset=utf-8' },
                })
            );
          }
          return Response.error();
        })
      )
  );
});

// Privacy-preserving Web Push handler: always displays a generic content-free notification
// ('HorizonChat' / 'New message') and wakes open client windows to fetch & decrypt via E2EE.
self.addEventListener('push', (event) => {
  const showGenericNotification = self.registration.showNotification('HorizonChat', {
    body: 'New message',
    tag: 'horizonchat_new_message',
    renotify: true,
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
    data: {
      event: 'new_message',
      url: '/',
    },
  });

  const notifyClients = self.clients
    .matchAll({ type: 'window', includeUncontrolled: true })
    .then((windowClients) => {
      for (const client of windowClients) {
        try {
          client.postMessage({
            type: 'HORIZONCHAT_PUSH_RECEIVED',
            event: 'new_message',
          });
        } catch {
          // Ignore postMessage failure on closing tab
        }
      }
    });

  event.waitUntil(Promise.all([showGenericNotification, notifyClients]));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();

  const focusOrOpenClient = self.clients
    .matchAll({ type: 'window', includeUncontrolled: true })
    .then(async (windowClients) => {
      for (const client of windowClients) {
        if (client.url && 'focus' in client) {
          try {
            await client.focus();
          } catch {
            // Focus may be restricted on some platforms
          }
          try {
            client.postMessage({
              type: 'HORIZONCHAT_PUSH_CLICK',
              event: 'new_message',
            });
          } catch {
            // Ignore postMessage errors
          }
          return;
        }
      }
      if (self.clients.openWindow) {
        await self.clients.openWindow('/');
      }
    });

  event.waitUntil(focusOrOpenClient);
});

self.addEventListener('pushsubscriptionchange', (event) => {
  const handleSubscriptionChange = (async () => {
    let resubscribed = null;
    try {
      if (event.newSubscription) {
        resubscribed = event.newSubscription;
      } else if (
        self.registration &&
        self.registration.pushManager &&
        event.oldSubscription &&
        event.oldSubscription.options
      ) {
        resubscribed = await self.registration.pushManager.subscribe(
          event.oldSubscription.options
        );
      }
    } catch {
      resubscribed = null;
    }

    const windowClients = await self.clients.matchAll({
      type: 'window',
      includeUncontrolled: true,
    });
    const serialized =
      resubscribed && typeof resubscribed.toJSON === 'function'
        ? resubscribed.toJSON()
        : null;
    for (const client of windowClients) {
      try {
        client.postMessage({
          type: 'HORIZONCHAT_PUSH_SUBSCRIPTION_CHANGED',
          subscription: serialized,
        });
      } catch {
        // Ignore postMessage errors
      }
    }
  })();

  event.waitUntil(handleSubscriptionChange);
});
