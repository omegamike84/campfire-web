/**
 * Campfire Service Worker — caches static app shell ONLY.
 *
 * SECURITY INVARIANT:
 * Strictly bypasses /api/*, /livekit/*, auth/WS endpoints, non-GET requests,
 * and cross-origin requests. Never caches API responses or E2EE blobs.
 */

const CACHE_NAME = "campfire-shell-v0.15.0";
export const APP_SHELL_ASSETS = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icon.svg",
  "/src/styles.css",
  "/src/app_dom.js",
  "/src/app_media_helpers.js",
  "/src/app_domain_models.js",
  "/src/app_auth_session.js",
  "/src/app_messaging.js",
  "/src/app_calls_media.js",
  "/src/app_federation_discovery.js",
  "/src/app_tabletop_toys.js",
  "/src/app_views.js",
  "/src/app.js",
  "/src/themes.js",
  "/src/crypto.js",
  "/src/pq_wasm_loader.js",
  "/src/pq_worker.js",
  "/src/e2ee_protocol.js",
  "/src/ratchet.js",
  "/src/treekem.js",
  "/assets/campfire_pq.wasm",
  "/src/cache.js",
  "/src/sanitize.js",
  "/src/virtual_list.js",
  "/src/api.js",
  "/src/ws.js",
  "/src/livekit_adapter.js",
  "/src/p2p_file_transfer.js",
  "/src/avatar_crop.js",
  "/src/qr_svg.js",
  "/src/toys.js",
  "/src/campsite.js",
  "/src/wasm_cartridge_host.js",
];

const APP_SHELL_SET = new Set(APP_SHELL_ASSETS);
const BYPASS_PREFIXES = [
  "/api/v1/community/",
  "/api/v1/keeper/",
  "/api/",
  "/api",
  "/livekit/",
  "/livekit",
  "/ws/",
  "/ws",
  "/healthz",
];

/**
 * Delete all Campfire app shell caches for the current origin.
 * Used during verified Phase 15 domain migration to prevent stale origin cache poisoning.
 */
export async function purgeOriginCaches(cachesApi = globalThis.caches) {
  if (!cachesApi || typeof cachesApi.keys !== "function" || typeof cachesApi.delete !== "function") {
    return [];
  }
  const keys = await cachesApi.keys();
  const deleted = [];
  for (const key of keys) {
    if (typeof key === "string" && key.startsWith("campfire-shell-")) {
      const removed = await cachesApi.delete(key);
      if (removed !== false) {
        deleted.push(key);
      }
    }
  }
  return deleted;
}

export const ZERO_METADATA_WAKEUP_TITLE = "Campfire";
export const ZERO_METADATA_WAKEUP_BODY = "Activity at the hearth — open to decrypt.";
export const ZERO_METADATA_WAKEUP_TAG = "campfire-wakeup";
export const ZERO_METADATA_WAKEUP_URL = "/";

/**
 * Parse an incoming push wakeup event while strictly guaranteeing zero external
 * metadata leakage. The raw relay payload is NEVER inspected, echoed, or surfaced.
 */
export function parsePushWakeupEvent(_rawText) {
  return {
    title: ZERO_METADATA_WAKEUP_TITLE,
    body: ZERO_METADATA_WAKEUP_BODY,
    tag: ZERO_METADATA_WAKEUP_TAG,
    url: ZERO_METADATA_WAKEUP_URL,
  };
}

export function isAppShellAsset(urlOrPath, sameOrigin = "https://localhost") {
  let parsed;
  try {
    parsed = new URL(urlOrPath, sameOrigin);
  } catch {
    return false;
  }
  if (parsed.origin !== new URL(sameOrigin).origin) return false;
  if (parsed.search !== "") return false;
  return APP_SHELL_SET.has(parsed.pathname);
}

export function shouldBypassCache(urlOrPath, method = "GET", sameOrigin = "https://localhost") {
  if (String(method).toUpperCase() !== "GET") return true;
  let parsed;
  try {
    parsed = new URL(urlOrPath, sameOrigin);
  } catch {
    return true;
  }
  if (parsed.protocol === "ws:" || parsed.protocol === "wss:") return true;
  if (parsed.origin !== new URL(sameOrigin).origin) return true;
  const p = parsed.pathname;
  for (const prefix of BYPASS_PREFIXES) {
    if (p === prefix || (prefix.endsWith("/") && p.startsWith(prefix))) {
      return true;
    }
  }
  if (p.includes("/auth/") || p.endsWith("/ws")) return true;
  if (!APP_SHELL_SET.has(p)) return true;
  return false;
}

function isLoopbackOriginHost(hostname) {
  const h = String(hostname ?? "").trim().toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function sanitizeMigrationOrigin(rawOrigin) {
  if (typeof rawOrigin !== "string" || !rawOrigin.trim()) return null;
  try {
    const parsed = new URL(rawOrigin.trim());
    const host = String(parsed.hostname || "").trim().toLowerCase();
    if (
      parsed.protocol === "https:" ||
      (parsed.protocol === "http:" && isLoopbackOriginHost(host))
    ) {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
}

if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
  self.addEventListener("install", (event) => {
    event.waitUntil(
      caches
        .open(CACHE_NAME)
        .then((cache) => cache.addAll(APP_SHELL_ASSETS))
        .then(() => self.skipWaiting()),
    );
  });

  self.addEventListener("activate", (event) => {
    event.waitUntil(
      caches
        .keys()
        .then((keys) =>
          Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
        )
        .then(() => self.clients.claim()),
    );
  });

  self.addEventListener("fetch", (event) => {
    const { request } = event;
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      return;
    }
    if (shouldBypassCache(request.url, request.method, self.location.origin)) {
      return;
    }
    event.respondWith(
      caches.match(request).then((cached) => {
        if (cached) return cached;
        return fetch(request).then((response) => {
          if (
            response.ok &&
            !response.redirected &&
            response.type === "basic" &&
            isAppShellAsset(request.url, self.location.origin)
          ) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return response;
        });
      }),
    );
  });

  self.addEventListener("message", (event) => {
    const data = event?.data;
    if (!data || typeof data !== "object") return;
    if (data.type === "campfire_domain_migration") {
      const safeOrigin = sanitizeMigrationOrigin(data.newOrigin);
      const work = purgeOriginCaches(typeof caches !== "undefined" ? caches : null).then(
        (deletedCaches) => {
          const ack = {
            type: "campfire_domain_migration_ack",
            ok: true,
            newOrigin: safeOrigin,
            deletedCaches,
          };
          try {
            if (event.ports && event.ports[0] && typeof event.ports[0].postMessage === "function") {
              event.ports[0].postMessage(ack);
            } else if (event.source && typeof event.source.postMessage === "function") {
              event.source.postMessage(ack);
            }
          } catch {
            // Ignore postMessage errors on closing tabs.
          }
          return deletedCaches;
        },
      );
      if (typeof event.waitUntil === "function") {
        event.waitUntil(work);
      }
    }
  });

  self.addEventListener("push", (event) => {
    let rawText = "";
    try {
      if (event?.data && typeof event.data.text === "function") {
        rawText = event.data.text();
      }
    } catch {
      rawText = "";
    }
    const wakeup = parsePushWakeupEvent(rawText);
    const work = self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((clients) => {
        let hasFocused = false;
        for (const client of clients) {
          if (client && client.focused) {
            hasFocused = true;
          }
          try {
            client.postMessage({ type: "campfire_push_wakeup", ts: Date.now() });
          } catch {
            // Ignore postMessage errors on closing tabs.
          }
        }
        if (!hasFocused && self.registration && typeof self.registration.showNotification === "function") {
          return self.registration.showNotification(wakeup.title, {
            body: wakeup.body,
            tag: wakeup.tag,
            data: { url: wakeup.url },
          });
        }
        return undefined;
      });
    event.waitUntil(work);
  });

  self.addEventListener("notificationclick", (event) => {
    if (event?.notification && typeof event.notification.close === "function") {
      event.notification.close();
    }
    const targetUrl = ZERO_METADATA_WAKEUP_URL;
    const work = self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((clients) => {
        const origin = self.location?.origin || "";
        for (const client of clients) {
          if (client && typeof client.focus === "function") {
            if (!origin || !client.url || client.url.startsWith(origin)) {
              return client.focus();
            }
          }
        }
        if (typeof self.clients.openWindow === "function") {
          return self.clients.openWindow(targetUrl);
        }
        return undefined;
      });
    event.waitUntil(work);
  });
}
