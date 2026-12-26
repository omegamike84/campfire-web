/**
 * AES-256-GCM encrypted IndexedDB cache for Campfire Web.
 *
 * SECURITY INVARIANT:
 * - Only `{ iv, ciphertext }` binary/base64 envelopes are written to disk.
 * - Zero plaintext message strings, search queries, or user secrets are ever persisted.
 * - `wipe()` destroys the entire store on logout.
 */

import { aesGcmDecrypt, aesGcmEncrypt, fromBase64, toBase64, utf8Decode, utf8Encode } from "./crypto.js";

const DEFAULT_DB_NAME = "campfire_e2ee_cache_v1";
const STORE_NAME = "blobs";

export function createMemoryStoreAdapter() {
  const map = new Map();
  return {
    async put(key, record) {
      map.set(key, { iv: String(record.iv), ciphertext: String(record.ciphertext) });
    },
    async get(key) {
      const rec = map.get(key);
      return rec ? { iv: rec.iv, ciphertext: rec.ciphertext } : null;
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
      return Object.fromEntries(map.entries());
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
        tx.objectStore(STORE_NAME).put({ iv: record.iv, ciphertext: record.ciphertext }, key);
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
  constructor({ keyBytes, adapter = null, dbName = DEFAULT_DB_NAME } = {}) {
    if (!(keyBytes instanceof Uint8Array) || keyBytes.byteLength !== 32) {
      throw new TypeError("EncryptedCache requires a 32-byte AES-256-GCM key.");
    }
    this._keyBytes = new Uint8Array(keyBytes);
    this._adapter =
      adapter ?? (globalThis.indexedDB ? createIndexedDbAdapter(dbName) : createMemoryStoreAdapter());
    this._wiped = false;
  }

  _assertActive() {
    if (this._wiped) {
      throw new Error("EncryptedCache has been wiped on logout.");
    }
  }

  async setJson(entryKey, value) {
    this._assertActive();
    const aad = utf8Encode(`campfire-cache-v1:${entryKey}`);
    const payload = utf8Encode(JSON.stringify(value));
    const { iv, ciphertext } = await aesGcmEncrypt(this._keyBytes, payload, aad);
    // Persist strictly { iv, ciphertext } — zero plaintext metadata.
    await this._adapter.put(String(entryKey), {
      iv: toBase64(iv),
      ciphertext: toBase64(ciphertext),
    });
  }

  async getJson(entryKey) {
    this._assertActive();
    const record = await this._adapter.get(String(entryKey));
    if (!record) return null;
    const aad = utf8Encode(`campfire-cache-v1:${entryKey}`);
    const pt = await aesGcmDecrypt(
      this._keyBytes,
      fromBase64(record.iv),
      fromBase64(record.ciphertext),
      aad,
    );
    return JSON.parse(utf8Decode(pt));
  }

  async delete(entryKey) {
    this._assertActive();
    await this._adapter.delete(String(entryKey));
  }

  async purgeUnreadable() {
    this._assertActive();
    if (typeof this._adapter.keys !== "function") return 0;
    const keys = await this._adapter.keys();
    let removed = 0;
    for (const key of keys) {
      const entryKey = String(key);
      const record = await this._adapter.get(entryKey);
      if (!record || typeof record.iv !== "string" || typeof record.ciphertext !== "string") {
        await this._adapter.delete(entryKey);
        removed += 1;
        continue;
      }
      try {
        const aad = utf8Encode(`campfire-cache-v1:${entryKey}`);
        await aesGcmDecrypt(
          this._keyBytes,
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
    this._keyBytes.fill(0);
    this._wiped = true;
  }
}
