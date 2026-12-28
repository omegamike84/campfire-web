/**
 * AES-256-GCM encrypted IndexedDB cache for Campfire Web.
 *
 * SECURITY INVARIANT:
 * - Only `{ iv, ciphertext, ts, size }` (opaque numbers + ciphertext) are written to disk.
 * - Zero plaintext message strings, search queries, or user secrets are ever persisted.
 * - Supports a non-extractable AES-GCM `CryptoKey` directly (or 32-byte `keyBytes`,
 *   lazily imported non-extractable and zeroed immediately).
 * - Enforces LRU quota eviction on `maxEntries` and `maxBytes`.
 * - `wipe()` destroys the entire store on logout.
 */

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromBase64,
  importAesKey,
  toBase64,
  utf8Decode,
  utf8Encode,
} from "./crypto.js";

const DEFAULT_DB_NAME = "campfire_e2ee_cache_v1";
const STORE_NAME = "blobs";
const DEFAULT_MAX_ENTRIES = 256;
const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;
export const TOFU_PINS_CACHE_KEY = "tofu_pins_v1";
export const DM_RATCHETS_CACHE_KEY = "dm_ratchets_v1";
const PINNED_CACHE_KEYS = new Set([TOFU_PINS_CACHE_KEY, DM_RATCHETS_CACHE_KEY]);
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;

function normalizeRecord(record) {
  return {
    iv: String(record.iv),
    ciphertext: String(record.ciphertext),
    ts: typeof record.ts === "number" && Number.isFinite(record.ts) ? record.ts : 0,
    size: typeof record.size === "number" && Number.isFinite(record.size) && record.size >= 0
      ? record.size
      : 0,
  };
}

export function createMemoryStoreAdapter() {
  const map = new Map();
  return {
    async put(key, record) {
      map.set(key, normalizeRecord(record));
    },
    async get(key) {
      const rec = map.get(key);
      return rec ? { iv: rec.iv, ciphertext: rec.ciphertext, ts: rec.ts, size: rec.size } : null;
    },
    async delete(key) {
      map.delete(key);
    },
    async clear() {
      map.clear();
    },
    async keys() {
      return Array.from(map.keys());
    },
    _dumpRaw() {
      const out = {};
      for (const [k, v] of map.entries()) {
        out[k] = { iv: v.iv, ciphertext: v.ciphertext, ts: v.ts, size: v.size };
      }
      return out;
    },
  };
}

function openIndexedDb(dbName) {
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB cache."));
  });
}

function createIndexedDbAdapter(dbName = DEFAULT_DB_NAME) {
  let dbPromise = null;
  function getDb() {
    if (!dbPromise) dbPromise = openIndexedDb(dbName);
    return dbPromise;
  }
  return {
    async put(key, record) {
      const db = await getDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).put(normalizeRecord(record), key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error("IndexedDB put failed."));
      });
    },
    async get(key) {
      const db = await getDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readonly");
        const req = tx.objectStore(STORE_NAME).get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => reject(req.error ?? new Error("IndexedDB get failed."));
      });
    },
    async delete(key) {
      const db = await getDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error("IndexedDB delete failed."));
      });
    },
    async clear() {
      const db = await getDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error("IndexedDB clear failed."));
      });
    },
    async keys() {
      const db = await getDb();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readonly");
        const req = tx.objectStore(STORE_NAME).getAllKeys();
        req.onsuccess = () => resolve(req.result ?? []);
        req.onerror = () => reject(req.error ?? new Error("IndexedDB getAllKeys failed."));
      });
    },
  };
}

export class EncryptedCache {
  constructor({
    cryptoKey = null,
    keyBytes = null,
    adapter = null,
    dbName = DEFAULT_DB_NAME,
    maxEntries = DEFAULT_MAX_ENTRIES,
    maxBytes = DEFAULT_MAX_BYTES,
  } = {}) {
    if (cryptoKey !== null && cryptoKey !== undefined) {
      if (typeof cryptoKey !== "object" || cryptoKey.algorithm?.name !== "AES-GCM") {
        throw new TypeError("EncryptedCache cryptoKey must be an AES-GCM CryptoKey.");
      }
      if (cryptoKey.extractable !== false) {
        throw new TypeError("EncryptedCache cryptoKey must be non-extractable (extractable: false).");
      }
      this._cryptoKey = cryptoKey;
      this._keyBytes = null;
    } else if (keyBytes instanceof Uint8Array && keyBytes.byteLength === 32) {
      this._cryptoKey = null;
      this._keyBytes = new Uint8Array(keyBytes);
    } else {
      throw new TypeError(
        "EncryptedCache requires a non-extractable AES-GCM CryptoKey or a 32-byte keyBytes.",
      );
    }
    this._adapter =
      adapter ?? (globalThis.indexedDB ? createIndexedDbAdapter(dbName) : createMemoryStoreAdapter());
    this._maxEntries =
      Number.isFinite(maxEntries) && maxEntries > 0 ? Math.floor(maxEntries) : DEFAULT_MAX_ENTRIES;
    this._maxBytes =
      Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : DEFAULT_MAX_BYTES;
    this._lastTs = 0;
    this._wiped = false;
  }

  _assertActive() {
    if (this._wiped) {
      throw new Error("EncryptedCache has been wiped on logout.");
    }
  }

  _nextTs(minExistingTs = 0) {
    const base = Math.max(Date.now(), this._lastTs + 1, minExistingTs + 1);
    this._lastTs = base;
    return base;
  }

  async _getCryptoKey() {
    this._assertActive();
    if (this._cryptoKey) return this._cryptoKey;
    if (!this._keyBytes) {
      throw new Error("EncryptedCache key is unavailable.");
    }
    const key = await importAesKey(this._keyBytes, ["encrypt", "decrypt"]);
    this._cryptoKey = key;
    this._keyBytes.fill(0);
    this._keyBytes = null;
    return key;
  }

  async _evictIfNeeded() {
    if (typeof this._adapter.keys !== "function") return;
    const keys = await this._adapter.keys();
    if (keys.length === 0) return;
    const entries = [];
    let totalBytes = 0;
    for (const rawKey of keys) {
      const key = String(rawKey);
      const rec = await this._adapter.get(key);
      if (!rec) continue;
      const size =
        typeof rec.size === "number" && Number.isFinite(rec.size) && rec.size >= 0
          ? rec.size
          : typeof rec.ciphertext === "string"
            ? rec.ciphertext.length
            : 0;
      const ts = typeof rec.ts === "number" && Number.isFinite(rec.ts) ? rec.ts : 0;
      entries.push({ key, ts, size });
      totalBytes += size;
    }
    if (entries.length <= this._maxEntries && totalBytes <= this._maxBytes) {
      return;
    }
    // Evict oldest entries first (lowest ts); deterministic tie-break by key.
    entries.sort((a, b) => a.ts - b.ts || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    let remainingCount = entries.length;
    for (const entry of entries) {
      if (remainingCount <= this._maxEntries && totalBytes <= this._maxBytes) {
        break;
      }
      if (PINNED_CACHE_KEYS.has(entry.key)) {
        continue;
      }
      await this._adapter.delete(entry.key);
      remainingCount -= 1;
      totalBytes -= entry.size;
    }
  }

  async setJson(entryKey, value) {
    const key = await this._getCryptoKey();
    const keyStr = String(entryKey);
    const aad = utf8Encode(`campfire-cache-v1:${keyStr}`);
    const payload = utf8Encode(JSON.stringify(value));
    const { iv, ciphertext } = await aesGcmEncrypt(key, payload, aad);
    const ivB64 = toBase64(iv);
    const ctB64 = toBase64(ciphertext);
    // Persist strictly { iv, ciphertext, ts, size } — zero plaintext metadata.
    await this._adapter.put(keyStr, {
      iv: ivB64,
      ciphertext: ctB64,
      ts: this._nextTs(),
      size: ctB64.length,
    });
    await this._evictIfNeeded();
  }

  async getJson(entryKey) {
    const key = await this._getCryptoKey();
    const keyStr = String(entryKey);
    const record = await this._adapter.get(keyStr);
    if (!record) return null;
    const aad = utf8Encode(`campfire-cache-v1:${keyStr}`);
    const pt = await aesGcmDecrypt(
      key,
      fromBase64(record.iv),
      fromBase64(record.ciphertext),
      aad,
    );
    const parsed = JSON.parse(utf8Decode(pt));
    if (typeof this._adapter.put === "function") {
      const existingTs =
        typeof record.ts === "number" && Number.isFinite(record.ts) ? record.ts : 0;
      const size =
        typeof record.size === "number" && Number.isFinite(record.size) && record.size >= 0
          ? record.size
          : record.ciphertext.length;
      await this._adapter.put(keyStr, {
        iv: record.iv,
        ciphertext: record.ciphertext,
        ts: this._nextTs(existingTs),
        size,
      });
    }
    return parsed;
  }

  async delete(entryKey) {
    this._assertActive();
    await this._adapter.delete(String(entryKey));
  }

  async listKeys() {
    this._assertActive();
    if (typeof this._adapter.keys !== "function") return [];
    const keys = await this._adapter.keys();
    return Array.isArray(keys) ? keys.map((k) => String(k)) : [];
  }

  async purgeUnreadable() {
    const key = await this._getCryptoKey();
    if (typeof this._adapter.keys !== "function") return 0;
    const keys = await this._adapter.keys();
    let removed = 0;
    for (const rawKey of keys) {
      const entryKey = String(rawKey);
      const record = await this._adapter.get(entryKey);
      if (!record || typeof record.iv !== "string" || typeof record.ciphertext !== "string") {
        await this._adapter.delete(entryKey);
        removed += 1;
        continue;
      }
      try {
        const aad = utf8Encode(`campfire-cache-v1:${entryKey}`);
        await aesGcmDecrypt(
          key,
          fromBase64(record.iv),
          fromBase64(record.ciphertext),
          aad,
        );
      } catch {
        await this._adapter.delete(entryKey);
        removed += 1;
      }
    }
    return removed;
  }

  async wipe() {
    await this._adapter.clear();
    if (this._keyBytes) {
      this._keyBytes.fill(0);
      this._keyBytes = null;
    }
    this._cryptoKey = null;
    this._wiped = true;
  }

  async saveTofuPins(pinsMapOrObj) {
    const clean = Object.create(null);
    const entries =
      pinsMapOrObj instanceof Map
        ? pinsMapOrObj.entries()
        : pinsMapOrObj && typeof pinsMapOrObj === "object"
          ? Object.entries(pinsMapOrObj)
          : [];
    for (const [rawKey, rawFp] of entries) {
      const key = String(rawKey ?? "").trim();
      const fp = String(rawFp ?? "").trim().toLowerCase();
      if (!key || !HEX_SHA384_LOWER_RE.test(fp)) continue;
      clean[key] = fp;
    }
    await this.setJson(TOFU_PINS_CACHE_KEY, clean);
  }

  async loadTofuPins() {
    const raw = await this.getJson(TOFU_PINS_CACHE_KEY);
    const out = new Map();
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return out;
    }
    for (const [rawKey, rawFp] of Object.entries(raw)) {
      const key = String(rawKey ?? "").trim();
      const fp = String(rawFp ?? "").trim().toLowerCase();
      if (!key || !HEX_SHA384_LOWER_RE.test(fp)) continue;
      out.set(key, fp);
    }
    return out;
  }
}
