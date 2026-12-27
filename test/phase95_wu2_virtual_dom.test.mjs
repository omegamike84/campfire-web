import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import { CampfireApp, RENDER_REGIONS } from "../src/app.js";
import {
  BASE64_CHUNK_BYTES,
  fromBase64,
  toBase64,
  toHex,
} from "../src/crypto.js";
import {
  clearMarkdownCache,
  getMarkdownCacheStats,
  MAX_MARKDOWN_CACHE_ENTRIES,
  MAX_MARKDOWN_CACHE_ENTRY_CHARS,
  MAX_MARKDOWN_CACHE_TOTAL_CHARS,
  parseMarkdownLinesCached,
  renderMarkdownHtml,
  renderMarkdownToFragment,
} from "../src/sanitize.js";
import { isAppShellAsset } from "../src/sw.js";
import { buildTimerEvent } from "../src/toys.js";
import {
  ESTIMATED_ROW_HEIGHT,
  MAX_CACHED_CHANNELS,
  MAX_HEIGHTS_PER_CHANNEL,
  MAX_MOUNTED_ROWS,
  VirtualMessageList,
} from "../src/virtual_list.js";

function createRichDomEnv({ trackMutations = false, withStyle = true, clientHeight = 600 } = {}) {
  const stats = {
    mutations: 0,
    mutationLog: [],
    styleAttrWrites: 0,
    spacerPropertyWrites: 0,
  };

  function recordMutation(node, op, detail = "") {
    if (!trackMutations) return;
    stats.mutations += 1;
    stats.mutationLog.push({ node, op, detail });
  }

  class FakeStyle {
    constructor(node) {
      this._node = node;
      this._props = new Map();
    }
    setProperty(name, value) {
      recordMutation(this._node, "style.setProperty", `${name}=${value}`);
      if (name === "--cf-spacer-h") stats.spacerPropertyWrites += 1;
      this._props.set(String(name), String(value));
    }
    getPropertyValue(name) {
      return this._props.get(String(name)) ?? "";
    }
  }

  class FakeNode {
    constructor(tag = "#text", text = "") {
      this.tagName = tag.toUpperCase();
      this.nodeType = tag === "#text" ? 3 : tag === "#fragment" ? 11 : 1;
      this._text = String(text);
      this.childNodes = [];
      this.attrs = new Map();
      this._className = "";
      this.listeners = new Map();
      this.disabled = false;
      this.checked = false;
      this.value = "";
      this.scrollTop = 0;
      this.clientHeight = clientHeight;
      this.width = 640;
      this.height = 300;
      if (withStyle) {
        this.style = new FakeStyle(this);
      }
    }
    get className() {
      return this._className;
    }
    set className(v) {
      const s = String(v ?? "");
      if (this._className !== s) recordMutation(this, "className", s);
      this._className = s;
    }
    get textContent() {
      if (this.nodeType === 3) return this._text;
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      const s = String(v ?? "");
      recordMutation(this, "textContent", s);
      if (this.nodeType === 3) {
        this._text = s;
      } else {
        this.childNodes = s ? [new FakeNode("#text", s)] : [];
      }
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      recordMutation(this, "appendChild", child.tagName);
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.childNodes.push(c);
        child.childNodes = [];
      } else {
        this.childNodes.push(child);
      }
      return child;
    }
    insertBefore(newNode, refNode) {
      recordMutation(this, "insertBefore", newNode.tagName);
      const existingIdx = this.childNodes.indexOf(newNode);
      if (existingIdx >= 0) this.childNodes.splice(existingIdx, 1);
      if (!refNode) {
        this.childNodes.push(newNode);
      } else {
        const refIdx = this.childNodes.indexOf(refNode);
        if (refIdx >= 0) {
          this.childNodes.splice(refIdx, 0, newNode);
        } else {
          this.childNodes.push(newNode);
        }
      }
      return newNode;
    }
    removeChild(child) {
      recordMutation(this, "removeChild", child.tagName);
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    setAttribute(k, v) {
      recordMutation(this, "setAttribute", `${k}=${v}`);
      if (String(k).toLowerCase() === "style") stats.styleAttrWrites += 1;
      const s = String(v);
      this.attrs.set(k, s);
      if (k === "value") this.value = s;
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    getContext() {
      return null;
    }
    querySelector() {
      return null;
    }
    querySelectorAll() {
      return [];
    }
  }

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLocalStorage = globalThis.localStorage;
  const prevWs = globalThis.WebSocket;
  const prevRaf = globalThis.requestAnimationFrame;
  const prevCaf = globalThis.cancelAnimationFrame;

  const storage = new Map();
  const root = new FakeNode("div");
  root.id = "app";

  const fakeDoc = {
    documentElement: {
      dataset: {},
      style: { setProperty() {} },
      setAttribute() {},
    },
    body: new FakeNode("body"),
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", text),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: (id) => (id === "app" ? root : null),
  };

  globalThis.document = fakeDoc;
  globalThis.window = {
    location: { protocol: "https:", host: "campfire.example", origin: "https://campfire.example" },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };
  // Force synchronous scroll handling in VirtualMessageList tests unless overridden.
  globalThis.requestAnimationFrame = undefined;
  globalThis.cancelAnimationFrame = undefined;
  globalThis.WebSocket = class MockWs {
    constructor() {
      this.readyState = 0;
    }
    addEventListener() {}
    send() {}
    close() {}
  };

  function collectText(node) {
    if (!node) return "";
    if (node.nodeType === 3) return String(node._text || "");
    return node.childNodes.map(collectText).join("");
  }

  function findAll(node, pred, out = []) {
    if (!node) return out;
    if (pred(node)) out.push(node);
    for (const c of node.childNodes) findAll(c, pred, out);
    return out;
  }

  function hasClass(node, cls) {
    if (!node || !node.className) return false;
    return node.className.split(/\s+/).includes(cls);
  }

  return {
    FakeNode,
    doc: fakeDoc,
    root,
    stats,
    resetMutations() {
      stats.mutations = 0;
      stats.mutationLog.length = 0;
    },
    collectText,
    findAll,
    hasClass,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.localStorage = prevLocalStorage;
      globalThis.WebSocket = prevWs;
      globalThis.requestAnimationFrame = prevRaf;
      globalThis.cancelAnimationFrame = prevCaf;
    },
  };
}

function makeMessages(count, prefix = "m") {
  const out = new Array(count);
  for (let i = 0; i < count; i += 1) {
    out[i] = {
      id: `${prefix}-${i}`,
      author: i % 2 === 0 ? "maya" : "devon",
      isBot: false,
      time: "12:00",
      text: `Message **#${i}** with \`code-${i % 17}\``,
      reactions: [],
    };
  }
  return out;
}

function makeDeterministicBytes(len, seed = 37) {
  const out = new Uint8Array(len);
  let x = seed >>> 0;
  for (let i = 0; i < len; i += 1) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = (x >>> 24) & 0xff;
  }
  return out;
}

async function sha384Hex(bytes) {
  const digest = await webcrypto.subtle.digest("SHA-384", bytes);
  return toHex(new Uint8Array(digest)).toLowerCase();
}

// =============================================================================
// 1. toBase64 32 KiB chunking (src/crypto.js)
// =============================================================================

test("toBase64 32 KiB chunking matches Buffer across boundary and large sizes", () => {
  assert.equal(BASE64_CHUNK_BYTES, 32768);
  assert.equal(typeof globalThis.btoa, "function", "Expected chunked btoa path in Node runtime");

  const lengths = [0, 1, 32767, 32768, 32769, 262144, 1048576];
  for (const len of lengths) {
    const bytes = makeDeterministicBytes(len, 100 + len);
    const actual = toBase64(bytes);
    const expected = Buffer.from(bytes).toString("base64");
    assert.equal(actual, expected, `Base64 mismatch for length=${len}`);

    const decoded = fromBase64(actual);
    assert.equal(decoded.byteLength, bytes.byteLength, `Decoded length mismatch for length=${len}`);
    assert.deepEqual(decoded, bytes, `Round-trip mismatch for length=${len}`);
  }
});

test("toBase64 handles non-zero byteOffset subarray and Uint16Array view", () => {
  const backing = makeDeterministicBytes(120000, 4242);
  const sub = backing.subarray(17, 100000);
  assert.equal(sub.byteOffset, 17);
  assert.equal(sub.byteLength, 99983);

  const subB64 = toBase64(sub);
  assert.equal(subB64, Buffer.from(sub.buffer, sub.byteOffset, sub.byteLength).toString("base64"));
  assert.deepEqual(fromBase64(subB64), sub);

  const u16 = new Uint16Array(20000);
  for (let i = 0; i < u16.length; i += 1) {
    u16[i] = (i * 257 + 0x1234) & 0xffff;
  }
  const u16B64 = toBase64(u16);
  const expectedU16 = Buffer.from(u16.buffer, u16.byteOffset, u16.byteLength).toString("base64");
  assert.equal(u16B64, expectedU16);
  assert.deepEqual(
    fromBase64(u16B64),
    new Uint8Array(u16.buffer, u16.byteOffset, u16.byteLength),
  );
});

test("fromBase64 supports unpadded base64url (rem 2 & 3) and rejects invalid length/chars", () => {
  // 1 byte -> 2 chars unpadded (rem === 2)
  const one = new Uint8Array([0xfb]);
  const oneUrl = Buffer.from(one).toString("base64url");
  assert.equal(oneUrl.length % 4, 2);
  assert.deepEqual(fromBase64(oneUrl), one);

  // 2 bytes -> 3 chars unpadded (rem === 3)
  const two = new Uint8Array([0xfb, 0xff]);
  const twoUrl = Buffer.from(two).toString("base64url");
  assert.equal(twoUrl.length % 4, 3);
  assert.deepEqual(fromBase64(twoUrl), two);

  // Verify '-' and '_' URL-safe alphabet
  const three = new Uint8Array([0xfb, 0xff, 0xfe]);
  const threeUrl = Buffer.from(three).toString("base64url");
  assert.ok(threeUrl.includes("-") || threeUrl.includes("_"));
  assert.deepEqual(fromBase64(threeUrl), three);

  // rem === 1 is invalid base64 length
  assert.throws(() => fromBase64("a"));
  assert.throws(() => fromBase64("abcde"));

  // Invalid characters still throw
  assert.throws(() => fromBase64("ab$d"));
  assert.throws(() => fromBase64("!!!!"));
});

// =============================================================================
// 2. Markdown LRU cache (src/sanitize.js)
// =============================================================================

test("Markdown LRU cache tracks hits/misses, enforces cap with true LRU promotion, and clears cleanly", () => {
  clearMarkdownCache();
  assert.deepEqual(getMarkdownCacheStats(), {
    size: 0,
    maxEntries: MAX_MARKDOWN_CACHE_ENTRIES,
    hits: 0,
    misses: 0,
    totalChars: 0,
    maxEntryChars: MAX_MARKDOWN_CACHE_ENTRY_CHARS,
    maxTotalChars: MAX_MARKDOWN_CACHE_TOTAL_CHARS,
  });
  assert.equal(MAX_MARKDOWN_CACHE_ENTRIES, 512);

  // Repeated calls hit cache
  const sampleText = "Hello **world** `code`";
  const first = parseMarkdownLinesCached(sampleText);
  assert.deepEqual(getMarkdownCacheStats(), {
    size: 1,
    maxEntries: 512,
    hits: 0,
    misses: 1,
    totalChars: sampleText.length,
    maxEntryChars: MAX_MARKDOWN_CACHE_ENTRY_CHARS,
    maxTotalChars: MAX_MARKDOWN_CACHE_TOTAL_CHARS,
  });
  const second = parseMarkdownLinesCached(sampleText);
  assert.equal(second, first);
  assert.deepEqual(getMarkdownCacheStats(), {
    size: 1,
    maxEntries: 512,
    hits: 1,
    misses: 1,
    totalChars: sampleText.length,
    maxEntryChars: MAX_MARKDOWN_CACHE_ENTRY_CHARS,
    maxTotalChars: MAX_MARKDOWN_CACHE_TOTAL_CHARS,
  });

  // Reset and fill exactly to capacity (512 entries)
  clearMarkdownCache();
  for (let i = 0; i < MAX_MARKDOWN_CACHE_ENTRIES; i += 1) {
    parseMarkdownLinesCached(`entry-${i}`);
  }
  assert.equal(getMarkdownCacheStats().size, 512);
  assert.equal(getMarkdownCacheStats().misses, 512);
  assert.equal(getMarkdownCacheStats().hits, 0);

  // Promote entry-0 to MRU
  parseMarkdownLinesCached("entry-0");
  assert.equal(getMarkdownCacheStats().hits, 1);
  assert.equal(getMarkdownCacheStats().misses, 512);

  // Insert 513th unique item -> should evict entry-1 (LRU), keeping entry-0 hot
  parseMarkdownLinesCached("entry-512");
  assert.ok(getMarkdownCacheStats().size <= MAX_MARKDOWN_CACHE_ENTRIES);
  assert.equal(getMarkdownCacheStats().size, 512);
  assert.equal(getMarkdownCacheStats().misses, 513);

  // entry-0 is still cached (HIT)
  parseMarkdownLinesCached("entry-0");
  assert.equal(getMarkdownCacheStats().hits, 2);
  assert.equal(getMarkdownCacheStats().misses, 513);

  // entry-1 was evicted (MISS)
  parseMarkdownLinesCached("entry-1");
  assert.equal(getMarkdownCacheStats().hits, 2);
  assert.equal(getMarkdownCacheStats().misses, 514);
  assert.equal(getMarkdownCacheStats().size, 512);

  // Insert many more to ensure size stays strictly bounded
  for (let i = 600; i < 800; i += 1) {
    parseMarkdownLinesCached(`overflow-${i}`);
  }
  assert.ok(getMarkdownCacheStats().size <= MAX_MARKDOWN_CACHE_ENTRIES);

  // clearMarkdownCache resets everything
  clearMarkdownCache();
  assert.deepEqual(getMarkdownCacheStats(), {
    size: 0,
    maxEntries: 512,
    hits: 0,
    misses: 0,
    totalChars: 0,
    maxEntryChars: MAX_MARKDOWN_CACHE_ENTRY_CHARS,
    maxTotalChars: MAX_MARKDOWN_CACHE_TOTAL_CHARS,
  });
});

test("Markdown LRU cache strictly escapes XSS payloads on both miss and cache hit", () => {
  const env = createRichDomEnv();
  try {
    clearMarkdownCache();
    const payload = '<script>alert("xss")</script> [click](javascript:alert(1)) <img src=x onerror=alert(1)>';

    const html = renderMarkdownHtml(payload);
    assert.equal(html.includes("<script>"), false);
    assert.equal(html.includes("href="), false);
    assert.equal(html.includes("<img"), false);
    assert.ok(html.includes("&lt;script&gt;"));

    // First call populates cache; second call hits cache
    const frag1 = renderMarkdownToFragment(payload, env.doc);
    const frag2 = renderMarkdownToFragment(payload, env.doc);
    assert.equal(getMarkdownCacheStats().hits, 1);

    for (const frag of [frag1, frag2]) {
      const elements = env.findAll(frag, (n) => n.nodeType === 1);
      assert.equal(
        elements.some((el) => el.tagName === "SCRIPT" || el.tagName === "IMG" || el.tagName === "A"),
        false,
        "No dangerous elements should be created from cached XSS payload",
      );
      const text = env.collectText(frag);
      assert.ok(text.includes('<script>alert("xss")</script>'));
      assert.ok(text.includes("javascript:alert(1)"));
    }
  } finally {
    clearMarkdownCache();
    env.restore();
  }
});

// =============================================================================
// 3. VirtualMessageList (src/virtual_list.js)
// =============================================================================

test("VirtualMessageList mounts <= 40 rows for 5,000 messages across top/middle/bottom with CSSOM spacers only", () => {
  const env = createRichDomEnv({ trackMutations: true, withStyle: true, clientHeight: 600 });
  try {
    const container = new env.FakeNode("div");
    container.clientHeight = 600;
    const vl = new VirtualMessageList(container, env.doc);
    const messages = makeMessages(5000);

    const makeRow = (m) => {
      const row = env.doc.createElement("div");
      row.className = "message-row";
      row.textContent = m.text;
      return row;
    };

    const opts = {
      channelId: "ch-5k",
      items: messages,
      getKey: (m) => m.id,
      getSig: (m) => `${m.id}:${m.text}`,
      renderRow: makeRow,
    };

    // Initial mount lands at bottom
    vl.update(opts);
    const bottomStats = vl.getStats();
    assert.ok(bottomStats.mountedCount <= MAX_MOUNTED_ROWS);
    assert.equal(bottomStats.endIndex, 5000);
    assert.ok(
      env.findAll(container, (n) => env.hasClass(n, "message-row")).length <= MAX_MOUNTED_ROWS,
    );
    assert.equal(vl._bottomSpacer.style.getPropertyValue("--cf-spacer-h"), "0px");
    assert.ok(bottomStats.topSpacerPx > 0);

    // Top
    container.scrollTop = 0;
    vl.onScroll();
    const topStats = vl.getStats();
    assert.ok(topStats.mountedCount <= MAX_MOUNTED_ROWS);
    assert.equal(topStats.startIndex, 0);
    assert.equal(vl._topSpacer.style.getPropertyValue("--cf-spacer-h"), "0px");
    assert.ok(topStats.bottomSpacerPx > 0);
    assert.ok(
      env.findAll(container, (n) => env.hasClass(n, "message-row")).length <= MAX_MOUNTED_ROWS,
    );

    // Middle
    container.scrollTop = 170000;
    vl.onScroll();
    const midStats = vl.getStats();
    assert.ok(midStats.mountedCount <= MAX_MOUNTED_ROWS);
    assert.ok(midStats.startIndex > 2000 && midStats.endIndex < 3000);
    assert.ok(midStats.topSpacerPx > 0);
    assert.ok(midStats.bottomSpacerPx > 0);
    assert.ok(
      env.findAll(container, (n) => env.hasClass(n, "message-row")).length <= MAX_MOUNTED_ROWS,
    );

    // Bottom (explicit max scrollTop)
    container.scrollTop = Math.max(0, 5000 * ESTIMATED_ROW_HEIGHT - 600);
    vl.onScroll();
    const maxStats = vl.getStats();
    assert.ok(maxStats.mountedCount <= MAX_MOUNTED_ROWS);
    assert.equal(maxStats.endIndex, 5000);
    assert.equal(vl._bottomSpacer.style.getPropertyValue("--cf-spacer-h"), "0px");

    // Strictly CSSOM --cf-spacer-h, zero setAttribute("style", ...)
    assert.equal(env.stats.styleAttrWrites, 0);
    assert.ok(env.stats.spacerPropertyWrites > 0);

    vl.destroy();
  } finally {
    env.restore();
  }
});

test("VirtualMessageList reuses identical rows with zero rebuilds and preserves exact DOM node identity", () => {
  const env = createRichDomEnv({ clientHeight: 600 });
  try {
    const container = new env.FakeNode("div");
    const vl = new VirtualMessageList(container, env.doc);
    const messages = makeMessages(200);

    const opts = {
      channelId: "ch-reuse",
      items: messages,
      getKey: (m) => m.id,
      getSig: (m) => `${m.id}:${m.text}`,
      renderRow: (m) => {
        const row = env.doc.createElement("div");
        row.className = "message-row";
        row.textContent = m.text;
        return row;
      },
    };

    vl.update(opts);
    const firstNodes = [...vl._windowEl.childNodes];
    const afterFirst = vl.getStats();
    assert.ok(afterFirst.mountedCount > 0);
    assert.equal(afterFirst.rowRebuilds, afterFirst.mountedCount);
    assert.equal(afterFirst.rowReuses, 0);

    // Re-update with identical visible messages
    vl.update({ ...opts, items: [...messages] });
    const secondNodes = [...vl._windowEl.childNodes];
    const afterSecond = vl.getStats();

    assert.equal(afterSecond.rowRebuilds, afterFirst.rowRebuilds, "Expected zero unnecessary row rebuilds");
    assert.ok(afterSecond.rowReuses >= afterFirst.mountedCount);
    assert.equal(secondNodes.length, firstNodes.length);
    for (let i = 0; i < firstNodes.length; i += 1) {
      assert.equal(secondNodes[i], firstNodes[i], `Expected exact node identity at index ${i}`);
    }

    vl.destroy();
  } finally {
    env.restore();
  }
});

test("VirtualMessageList sticky-bottom auto-scrolls when pinned and stays put when reading history", () => {
  const env = createRichDomEnv({ clientHeight: 600 });
  try {
    const container = new env.FakeNode("div");
    const vl = new VirtualMessageList(container, env.doc);
    const messages = makeMessages(100);

    const makeOpts = (items) => ({
      channelId: "ch-sticky",
      items,
      getKey: (m) => m.id,
      getSig: (m) => m.text,
      renderRow: (m) => {
        const row = env.doc.createElement("div");
        row.className = "message-row";
        row.textContent = m.text;
        return row;
      },
    });

    vl.update(makeOpts(messages));
    const expectedBottom1 = 100 * ESTIMATED_ROW_HEIGHT - 600;
    assert.equal(container.scrollTop, expectedBottom1);
    assert.equal(vl.getStats().pinnedToBottom, true);

    // Append while pinned -> auto-scrolls to new bottom
    messages.push({ id: "m-100", text: "new msg 100" }, { id: "m-101", text: "new msg 101" });
    vl.update(makeOpts(messages));
    const expectedBottom2 = 102 * ESTIMATED_ROW_HEIGHT - 600;
    assert.equal(container.scrollTop, expectedBottom2);
    assert.equal(vl.getStats().pinnedToBottom, true);

    // Scroll up to read history -> NOT pinned
    container.scrollTop = 1000;
    vl.onScroll();
    assert.equal(vl.getStats().pinnedToBottom, false);

    // Append while scrolled up -> scrollTop does NOT jump
    messages.push({ id: "m-102", text: "new msg 102" }, { id: "m-103", text: "new msg 103" });
    vl.update(makeOpts(messages));
    assert.equal(container.scrollTop, 1000);
    assert.equal(vl.getStats().pinnedToBottom, false);

    vl.destroy();
  } finally {
    env.restore();
  }
});

test("VirtualMessageList saves and restores per-channel scrollTop when switching channels", () => {
  const env = createRichDomEnv({ clientHeight: 600 });
  try {
    const container = new env.FakeNode("div");
    const vl = new VirtualMessageList(container, env.doc);
    const chAMsgs = makeMessages(200, "a");
    const chBMsgs = makeMessages(150, "b");

    const renderRow = (m) => {
      const row = env.doc.createElement("div");
      row.className = "message-row";
      row.textContent = m.text;
      return row;
    };

    vl.update({ channelId: "ch-a", items: chAMsgs, getKey: (m) => m.id, getSig: (m) => m.text, renderRow });
    container.scrollTop = 3400;
    vl.onScroll();

    vl.update({ channelId: "ch-b", items: chBMsgs, getKey: (m) => m.id, getSig: (m) => m.text, renderRow });
    const chBBottom = 150 * ESTIMATED_ROW_HEIGHT - 600;
    assert.equal(container.scrollTop, chBBottom);

    // Switch back to ch-a -> scrollTop restored to 3400
    vl.update({ channelId: "ch-a", items: chAMsgs, getKey: (m) => m.id, getSig: (m) => m.text, renderRow });
    assert.equal(container.scrollTop, 3400);

    vl.destroy();
  } finally {
    env.restore();
  }
});

test("VirtualMessageList handles minimal FakeNode (no .style, clientHeight=0) and empty list cleanly", () => {
  const env = createRichDomEnv({ withStyle: false, clientHeight: 0 });
  try {
    const container = new env.FakeNode("div");
    assert.equal(container.style, undefined);
    assert.equal(container.clientHeight, 0);

    const vl = new VirtualMessageList(container, env.doc);
    const messages = makeMessages(120);
    const emptyEl = env.doc.createElement("div");
    emptyEl.className = "empty-state";
    emptyEl.textContent = "Empty";

    vl.update({
      channelId: "ch-fallback",
      items: messages,
      getKey: (m) => m.id,
      getSig: (m) => m.text,
      renderRow: (m) => {
        const row = env.doc.createElement("div");
        row.className = "message-row";
        row.textContent = m.id;
        return row;
      },
      emptyEl,
    });

    const stats = vl.getStats();
    assert.equal(stats.mountedCount, MAX_MOUNTED_ROWS);
    assert.equal(stats.startIndex, 120 - MAX_MOUNTED_ROWS);
    assert.equal(stats.endIndex, 120);

    // Empty list renders emptyEl and sets spacers to 0px
    vl.update({
      channelId: "ch-fallback",
      items: [],
      getKey: (m) => m.id,
      getSig: (m) => m.text,
      renderRow: () => null,
      emptyEl,
    });
    const emptyStats = vl.getStats();
    assert.equal(emptyStats.mountedCount, 0);
    assert.equal(emptyStats.topSpacerPx, 0);
    assert.equal(emptyStats.bottomSpacerPx, 0);
    assert.deepEqual(vl._windowEl.childNodes, [emptyEl]);

    vl.destroy();
  } finally {
    env.restore();
  }
});

// =============================================================================
// 4. CampfireApp surgical DOM updates (src/app.js)
// =============================================================================

async function createWorkspaceApp(env) {
  const app = new CampfireApp(env.root);
  await app.enterWorkspace({
    user: { id: "u-self", username: "wanderer", handle: "wanderer@campfire.local" },
    demoMode: true,
  });
  return app;
}

test("CampfireApp preserves persistent composer-input and friend-add-input across targeted updates", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    const composerInput = app._shell.workspace.composerInput;
    const friendAddInput = app._shell.workspace.friendAddInput;
    assert.ok(composerInput);
    assert.ok(friendAddInput);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "friend-add-input"))[0], friendAddInput);

    // 1 Hz toy timer tick
    app.state.toysOpen = true;
    app.state.activeToyTab = "timer";
    app.applyChannelToyEvent(
      app.state.activeChannelId,
      buildTimerEvent({ action: "start", durationMs: 60000, nowMs: Date.now() }),
    );
    app.render(RENDER_REGIONS.TOYS_TIMER);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);

    // presence_update
    app.handleWsEvent({
      type: "presence_update",
      payload: { user_id: "u-maya", status: "away" },
    });
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "friend-add-input"))[0], friendAddInput);

    // ws.onStatus (CampfireWsClient stores callback as _onStatus)
    app.ws._onStatus("connected");
    assert.equal(app.state.wsStatus, "connected");
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);

    // setNotice
    app.setNotice("success", "Notice update check");
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);

    // appendLocalMessage
    app.appendLocalMessage("wanderer", false, "Surgical append");
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);

    // channel switch
    await app.selectChannel("ch-general");
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "composer-input"))[0], composerInput);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "friend-add-input"))[0], friendAddInput);
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp 1 Hz timer tick updates only timer-display and escalates when transitioning to done", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    const chId = app.state.activeChannelId;
    app.state.toysOpen = true;
    app.state.activeToyTab = "timer";
    const now = Date.now();
    app.applyChannelToyEvent(
      chId,
      buildTimerEvent({ action: "start", durationMs: 60000, nowMs: now }),
    );
    app._stopToyTimerTick(); // drive ticks deterministically

    const displayBefore = env.findAll(env.root, (n) => env.hasClass(n, "timer-display"))[0];
    assert.ok(displayBefore);
    const rebuildsBefore = app._shell.virtualList.getStats().rowRebuilds;
    const sidebarScrollChildrenBefore = [...app._shell.workspace.sidebarScrollEl.childNodes];
    const rowNodesBefore = [...app._shell.virtualList._windowEl.childNodes];

    env.resetMutations();
    app.render(RENDER_REGIONS.TOYS_TIMER);

    // Filter out the idempotent root.setAttribute("data-view", "workspace") inside render()
    const contentMutations = env.stats.mutationLog.filter(
      (m) => !(m.node === env.root && m.op === "setAttribute" && m.detail === "data-view=workspace"),
    );
    assert.equal(contentMutations.length, 1, "1 Hz tick must mutate strictly timer-display textContent");
    assert.equal(contentMutations[0].node, displayBefore);
    assert.equal(contentMutations[0].op, "textContent");
    assert.equal(
      env.findAll(env.root, (n) => env.hasClass(n, "timer-display"))[0],
      displayBefore,
    );
    assert.equal(app._shell.virtualList.getStats().rowRebuilds, rebuildsBefore);
    assert.deepEqual(app._shell.virtualList._windowEl.childNodes, rowNodesBefore);
    assert.deepEqual(app._shell.workspace.sidebarScrollEl.childNodes, sidebarScrollChildrenBefore);

    // Transition timer to "done" -> escalates to full _patchToys() and updates badge
    const toys = app.getChannelToys(chId);
    toys.timer = { ...toys.timer, status: "done", remainingMs: 0, endsAtMs: null };
    app.render(RENDER_REGIONS.TOYS_TIMER);

    const displayAfter = env.findAll(env.root, (n) => env.hasClass(n, "timer-display"))[0];
    assert.notEqual(displayAfter, displayBefore, "Expected escalation to rebuild toys panel on status transition");
    assert.equal(app._shell.toyTimerRefs.renderedStatus, "done");
    assert.equal(app._shell.toyTimerRefs.statusBadgeEl.textContent, "done");
    assert.equal(app._shell.virtualList.getStats().rowRebuilds, rebuildsBefore);
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp jukebox_updated and custom_room_updated perform zero DOM mutations", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    app.state.jukeboxTracksByChannel["ch-campfire"] = [{ id: "trk-1", title: "Embers" }];
    app.state.customRooms = [{ scene_id: "scene-1", name: "Treehouse" }];

    env.resetMutations();
    app.handleWsEvent({
      type: "jukebox_updated",
      payload: { channel_id: "ch-campfire", action: "deleted", track_id: "trk-1" },
    });
    assert.equal(env.stats.mutations, 0);
    assert.deepEqual(app.state.jukeboxTracksByChannel["ch-campfire"], []);

    app.handleWsEvent({
      type: "custom_room_updated",
      payload: { action: "deleted", scene_id: "scene-1" },
    });
    assert.equal(env.stats.mutations, 0);
    assert.deepEqual(app.state.customRooms, []);
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp preserves campsite filter input identity while filtering cards", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    app.state.campsiteView = "list";
    app.state.campsiteCards = [
      {
        domain: "pine.example",
        hop_distance: 1,
        isLocal: false,
        signatureVerified: false,
        source: "neighborhood",
        card: {
          domain: "pine.example",
          community_name: "Pine Grove",
          description: "Quiet cedar campfire",
          tags: ["forest"],
          listed_rooms: [],
        },
      },
      {
        domain: "harbor.example",
        hop_distance: 1,
        isLocal: false,
        signatureVerified: false,
        source: "neighborhood",
        card: {
          domain: "harbor.example",
          community_name: "Harbor Watch",
          description: "Ocean breeze chats",
          tags: ["coast"],
          listed_rooms: [],
        },
      },
    ];
    app.state.modal = "campsite";
    app.render(RENDER_REGIONS.MODAL);

    const queryInput = app._shell.campsiteRefs.queryInput;
    assert.ok(queryInput);
    assert.equal(env.findAll(env.root, (n) => env.hasClass(n, "campsite-list-item")).length, 2);

    // Filter down to 1 card via RENDER_REGIONS.CAMPSITE_BODY
    app.state.campsiteQuery = "pine";
    app.render(RENDER_REGIONS.CAMPSITE_BODY);

    assert.equal(app._shell.campsiteRefs.queryInput, queryInput);
    const items = env.findAll(env.root, (n) => env.hasClass(n, "campsite-list-item"));
    assert.equal(items.length, 1);
    assert.ok(env.collectText(items[0]).includes("Pine Grove"));
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp handles 5,000-message channel and 1 Hz timer tick with <= 40 rows mounted quickly", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    app.state.messagesByChannel["ch-campfire"] = makeMessages(5000, "big");
    app.state.toysOpen = true;
    app.state.activeToyTab = "timer";
    app.applyChannelToyEvent(
      "ch-campfire",
      buildTimerEvent({ action: "start", durationMs: 120000, nowMs: Date.now() }),
    );
    app._stopToyTimerTick();

    const t0 = performance.now();
    app.render(RENDER_REGIONS.MESSAGES);
    const renderMs = performance.now() - t0;

    const mountedRows = env.findAll(env.root, (n) => env.hasClass(n, "message-row")).length;
    assert.ok(mountedRows <= MAX_MOUNTED_ROWS, `Expected <= ${MAX_MOUNTED_ROWS} mounted rows, got ${mountedRows}`);
    assert.ok(app._shell.virtualList.getStats().mountedCount <= MAX_MOUNTED_ROWS);
    assert.ok(renderMs < 500, `5k virtual render took too long: ${renderMs.toFixed(1)}ms`);

    const t1 = performance.now();
    env.resetMutations();
    app.render(RENDER_REGIONS.TOYS_TIMER);
    const tickMs = performance.now() - t1;

    const tickContentMutations = env.stats.mutationLog.filter(
      (m) => !(m.node === env.root && m.op === "setAttribute" && m.detail === "data-view=workspace"),
    );
    assert.equal(tickContentMutations.length, 1);
    assert.equal(tickContentMutations[0].op, "textContent");
    assert.ok(tickMs < 50, `1 Hz timer tick took too long: ${tickMs.toFixed(1)}ms`);
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp logout() wipes VirtualMessageList caches and Markdown cache", async () => {
  const env = createRichDomEnv({ clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    clearMarkdownCache();
    app.state.messagesByChannel["ch-campfire"] = makeMessages(50, "sec");
    app.render(RENDER_REGIONS.MESSAGES);
    assert.ok(getMarkdownCacheStats().size > 0);
    assert.ok(app._shell.virtualList.getStats().cachedNodes > 0);

    await app.logout();
    assert.equal(getMarkdownCacheStats().size, 0);
    assert.equal(getMarkdownCacheStats().hits, 0);
    assert.equal(getMarkdownCacheStats().misses, 0);
    assert.equal(app._shell.virtualList, null);
    assert.equal(app.state.view, "auth");
  } finally {
    app.destroy();
    env.restore();
  }
});

test("CampfireApp visitPortal() and returnHome() wipe VirtualMessageList and Markdown caches cleanly", async () => {
  const env = createRichDomEnv({ clientHeight: 600 });
  const app = await createWorkspaceApp(env);
  try {
    clearMarkdownCache();
    const fp = await sha384Hex(new Uint8Array(64).fill(0xab));
    const peer = {
      domain: "peer.example",
      base_url: "https://peer.example",
      community_name: "Peer Fire",
      fingerprint_sha384: fp,
      status: "peered",
      allow_campfires: true,
      allow_text_channels: true,
      allow_stream_broadcast: false,
      max_concurrent_guests: 10,
    };

    const peerApi = {
      accessToken: null,
      getServerInfo: async () => ({
        home_domain: "peer.example",
        server_sig_fingerprint_sha384: fp,
      }),
      exchangeGuestPassport: async () => ({
        access_token: "guest-token",
        user: { id: "g-1", username: "wanderer", home_domain: "campfire.local" },
        accessible_channels: [{ id: "peer-ch-1", name: "lobby", type: "text", current_key_epoch: 1 }],
        allow_stream_broadcast: false,
      }),
      setTokens({ accessToken }) {
        this.accessToken = accessToken;
      },
      getAccessToken() {
        return this.accessToken;
      },
      clearTokens() {
        this.accessToken = null;
      },
      guestEnterChannel: async () => ({ min_epoch: 1, current_key_epoch: 1, cek_rotation_required: false }),
      guestLeaveChannel: async () => ({}),
      getMyEnvelopes: async () => [],
      listMessages: async () => [
        { id: "pm-1", author: "host", text: "Welcome **guest** to peer!" },
      ],
    };

    app.api.discoverWellKnown = async () => ({
      federation_enabled: true,
      server_sig_fingerprint_sha384: fp,
      api_base_url: "https://peer.example",
    });
    app.api.createPeerClient = () => peerApi;
    app.api.mintGuestPassport = async () => ({ passport: "pq-passport-stub" });

    // Seed caches on home session
    app.state.messagesByChannel["ch-campfire"] = makeMessages(25, "home");
    app.render(RENDER_REGIONS.MESSAGES);
    assert.ok(getMarkdownCacheStats().size > 0);
    assert.ok(app._shell.virtualList.getStats().cachedNodes > 0);

    // Spy on virtualList.resetAll()
    let resetCalls = 0;
    const origResetAll = app._shell.virtualList.resetAll.bind(app._shell.virtualList);
    app._shell.virtualList.resetAll = () => {
      resetCalls += 1;
      origResetAll();
    };

    // Spy on clearMarkdownCache via checking size before peer messages populate it
    const origListMessages = peerApi.listMessages;
    let mdSizeBeforePeerMessages = -1;
    let vlChannelsBeforePeerMessages = -1;
    peerApi.listMessages = async (chId) => {
      mdSizeBeforePeerMessages = getMarkdownCacheStats().size;
      vlChannelsBeforePeerMessages = app._shell.virtualList._channels.size;
      return origListMessages(chId);
    };

    const visited = await app.visitPortal(peer);
    assert.equal(visited, true);
    assert.equal(app.state.guestMode, true);
    assert.equal(resetCalls, 1, "visitPortal must call virtualList.resetAll()");
    assert.equal(mdSizeBeforePeerMessages, 0, "visitPortal must clear Markdown cache before loading peer data");
    assert.equal(vlChannelsBeforePeerMessages, 0, "visitPortal must clear VirtualMessageList channels before loading peer data");

    // Re-seed caches while in guest session
    app.state.messagesByChannel["peer-ch-1"] = makeMessages(10, "guest");
    app.render(RENDER_REGIONS.MESSAGES);
    assert.ok(getMarkdownCacheStats().size > 0);
    assert.ok(app._shell.virtualList._channels.size > 0);

    // Return home: verify resetAll() wiped guest state before home messages re-rendered
    await app.returnHome();
    assert.equal(app.state.guestMode, false);
    assert.equal(resetCalls, 2, "returnHome must call virtualList.resetAll()");
    assert.equal(app._shell.virtualList._channels.has("peer-ch-1"), false, "Guest channel cache must be wiped on returnHome");
    assert.equal(app._shell.virtualList.getStats().channelId, "ch-campfire");
    // Only the virtualized mounted home rows should be in Markdown cache — zero guest messages retained
    const mountedHome = app._shell.virtualList.getStats().mountedCount;
    assert.ok(mountedHome > 0 && mountedHome <= MAX_MOUNTED_ROWS);
    assert.equal(getMarkdownCacheStats().size, mountedHome);
    assert.equal(getMarkdownCacheStats().hits, 0);
  } finally {
    app.destroy();
    env.restore();
  }
});

// =============================================================================
// 5. Wave 3 Security & QA Regression Tests
// =============================================================================

test("Wave 3: fromBase64 strictly rejects non-strings, whitespace, mixed alphabets, truncated padding & non-canonical bits", () => {
  assert.throws(() => fromBase64(null));
  assert.throws(() => fromBase64(undefined));
  assert.throws(() => fromBase64(123));
  assert.throws(() => fromBase64("YQ="));
  assert.throws(() => fromBase64("YR=="));
  assert.throws(() => fromBase64("YWJ="));
  assert.throws(() => fromBase64("-_+/"));
  assert.throws(() => fromBase64("YWJj\n"));
  assert.throws(() => fromBase64("Y W J j"));
  assert.throws(() => fromBase64(" YWJj"));
  assert.deepEqual(fromBase64(""), new Uint8Array(0));
  assert.deepEqual(fromBase64("YQ"), new Uint8Array([97]));
  assert.deepEqual(fromBase64("YQ=="), new Uint8Array([97]));
  assert.deepEqual(fromBase64("YWI"), new Uint8Array([97, 98]));
});

test("Wave 3: Markdown cache deep-freezes AST, skips oversized inputs & enforces totalChars budget", () => {
  clearMarkdownCache();
  const parsed = parseMarkdownLinesCached("[ok](https://example.test)");
  assert.ok(Object.isFrozen(parsed));
  assert.ok(Object.isFrozen(parsed[0]));
  assert.ok(Object.isFrozen(parsed[0][0]));
  assert.throws(() => {
    parsed[0][0].href = "javascript:alert(1)";
  });

  // Oversized entry (> MAX_MARKDOWN_CACHE_ENTRY_CHARS) must not be cached
  const oversized = "a".repeat(MAX_MARKDOWN_CACHE_ENTRY_CHARS + 1);
  const ovRes = parseMarkdownLinesCached(oversized);
  assert.ok(Object.isFrozen(ovRes));
  assert.equal(getMarkdownCacheStats().size, 1);

  // Total char budget eviction
  clearMarkdownCache();
  const chunk = "z".repeat(4000);
  const count = Math.ceil(MAX_MARKDOWN_CACHE_TOTAL_CHARS / 4000) + 10;
  for (let i = 0; i < count; i += 1) {
    parseMarkdownLinesCached(`${i}:${chunk}`);
  }
  assert.ok(getMarkdownCacheStats().totalChars <= MAX_MARKDOWN_CACHE_TOTAL_CHARS);
  assert.ok(getMarkdownCacheStats().size < count);
});

test("Wave 3: VirtualMessageList huge viewport top anchor, duplicate-key dedup, prepend anchor, shrink clamp & bounds", () => {
  const env = createRichDomEnv({ clientHeight: 5000 });
  try {
    const container = env.doc.createElement("div");
    container.clientHeight = 5000;
    container.scrollTop = 0;
    const vl = new VirtualMessageList(container, env.doc);

    // 1. Huge viewport at scrollTop=0 renders [0, 40], never [17, 57]
    const items200 = makeMessages(200, "huge");
    vl.update({
      channelId: "ch-huge",
      items: items200,
      getKey: (m) => m.id,
      getSig: (m) => m.id,
      renderRow: (m) => {
        const el = env.doc.createElement("div");
        el.className = "message-row";
        el.textContent = m.id;
        return el;
      },
    });
    container.scrollTop = 0;
    vl.onScroll();
    const hugeStats = vl.getStats();
    assert.equal(hugeStats.startIndex, 0);
    assert.equal(hugeStats.endIndex, MAX_MOUNTED_ROWS);
    assert.equal(hugeStats.mountedCount, MAX_MOUNTED_ROWS);

    // 2. Duplicate keys still mount matching DOM node count
    const dupItems = [{ id: "dup", text: "a" }, { id: "other", text: "b" }, { id: "dup", text: "c" }];
    vl.update({
      channelId: "ch-dup",
      items: dupItems,
      getKey: (m) => m.id,
      getSig: (m) => `${m.id}:${m.text}`,
      renderRow: (m) => {
        const el = env.doc.createElement("div");
        el.className = "message-row";
        el.textContent = m.text;
        return el;
      },
    });
    const win = env.findAll(container, (n) => n.className === "virtual-window")[0];
    assert.equal(win.childNodes.length, 3);
    assert.equal(vl.getStats().mountedCount, 3);

    // 3. Prepend anchoring & shrink clamping while scrolled up
    const base = makeMessages(60, "p");
    container.clientHeight = 400;
    vl.update({
      channelId: "ch-anchor",
      items: base,
      getKey: (m) => m.id,
      getSig: (m) => m.id,
      renderRow: (m) => env.doc.createElement("div"),
    });
    container.scrollTop = 500;
    vl.onScroll();
    assert.equal(vl.getStats().pinnedToBottom, false);

    const prepended = [...makeMessages(10, "old"), ...base];
    vl.update({
      channelId: "ch-anchor",
      items: prepended,
      getKey: (m) => m.id,
      getSig: (m) => m.id,
      renderRow: (m) => env.doc.createElement("div"),
    });
    assert.equal(container.scrollTop, 500 + 10 * ESTIMATED_ROW_HEIGHT);

    // Shrink below scrollTop clamps scrollTop to [0, maxScroll]
    vl.update({
      channelId: "ch-anchor",
      items: base.slice(0, 5),
      getKey: (m) => m.id,
      getSig: (m) => m.id,
      renderRow: (m) => env.doc.createElement("div"),
    });
    assert.equal(container.scrollTop, 0);

    // 4. Channel LRU cap & destroy() nulling
    for (let i = 0; i < MAX_CACHED_CHANNELS + 5; i += 1) {
      vl.update({
        channelId: `lru-ch-${i}`,
        items: [{ id: `m-${i}` }],
        getKey: (m) => m.id,
        getSig: (m) => m.id,
        renderRow: () => env.doc.createElement("div"),
      });
    }
    assert.ok(vl._channels.size <= MAX_CACHED_CHANNELS);
    assert.ok(MAX_HEIGHTS_PER_CHANNEL > 0);
    vl.destroy();
    assert.equal(vl._items, null);
    assert.equal(vl._keys, null);
    assert.equal(vl._channels.size, 0);
  } finally {
    env.restore();
  }
});

test("Wave 3: sw.js rejects query-bearing app-shell URLs", () => {
  assert.equal(isAppShellAsset("/src/app.js", "https://camp.example"), true);
  assert.equal(isAppShellAsset("/src/app.js?v=123", "https://camp.example"), false);
  assert.equal(isAppShellAsset("/index.html?bust=1", "https://camp.example"), false);
});

test("Wave 3: CampfireApp zero redundant 1 Hz mutations, mismatched dm_removed wipe, guest selfAvatar & logout hygiene", async () => {
  const env = createRichDomEnv({ trackMutations: true, clientHeight: 600 });
  const app = new CampfireApp(env.root);
  try {
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.user = { id: "u-self", username: "alice" };
    app.state.avatarDataUrl = "data:image/png;base64,AAAA";
    app.state.channels = [{ id: "ch-1", name: "general", type: "text", epoch: 1 }];
    app.state.dms = [{ id: "dm-thread-9", channelId: "dm-chan-9", title: "Secret DM", epoch: 1 }];
    app.state.activeChannelId = "dm-chan-9";
    app.state.messagesByChannel["dm-chan-9"] = [{ id: "m-dm", author: "bob", text: "top secret", time: "12:00" }];
    app.state.messagesByChannel["ch-1"] = [{ id: "m-g", author: "alice", text: "hi", time: "12:01" }];
    app.state.toysOpen = true;
    app.state.activeToyTab = "timer";
    app.state.toysByChannel["dm-chan-9"] = {
      timer: buildTimerEvent("start", { durationSec: 60, endsAtMs: Date.now() + 60_000, status: "running" }),
    };
    app.render(RENDER_REGIONS.ALL);

    // 1. 1 Hz TOYS_TIMER tick emits ONLY the timer-display textContent write (zero data-view/className churn)
    env.stats.mutations = 0;
    env.stats.mutationLog.length = 0;
    app.render(RENDER_REGIONS.TOYS_TIMER);
    assert.equal(env.stats.mutationLog.length, 1);
    assert.equal(env.stats.mutationLog[0].op, "textContent");
    assert.equal(env.stats.mutationLog[0].node.className, "timer-display");

    // 2. dm_removed with dm_id !== channel_id wipes BOTH ids & Markdown cache
    assert.ok(getMarkdownCacheStats().size > 0);
    app.handleWsEvent({ type: "dm_removed", payload: { dm_id: "dm-thread-9" } });
    assert.equal(app.state.messagesByChannel["dm-chan-9"], undefined);
    assert.equal(app.state.messagesByChannel["dm-thread-9"], undefined);
    assert.equal(app.state.activeChannelId, "ch-1");
    assert.equal(app._shell.virtualList._channels.has("dm-chan-9"), false);
    assert.equal(app._shell.virtualList._channels.has("dm-thread-9"), false);

    // 3. Guest-mode selfAvatar isolation (remote user with same username must NOT render local avatar photo)
    app.state.guestMode = true;
    app.state.messagesByChannel["ch-1"] = [{ id: "m-remote", author: "alice", text: "impostor", time: "12:02" }];
    app.render(RENDER_REGIONS.MESSAGES);
    const imgs = env.findAll(env.root, (n) => n.tagName === "IMG" && n.className === "avatar");
    const winEl = env.findAll(env.root, (n) => n.className === "virtual-window")[0];
    const rowImgs = env.findAll(winEl, (n) => n.tagName === "IMG");
    assert.equal(rowImgs.length, 0, "Guest-mode row for remote matching username must not use local avatar");
    assert.ok(imgs.length >= 0);

    // 4. logout() resets wsStatus & campsite state and clears Markdown cache
    app.state.wsStatus = "connected";
    app.state.campsiteCards = [{ domain: "x.example" }];
    app.state.campsiteQuery = "tavern";
    app.state.campsiteTotal = 42;
    await app.logout();
    assert.equal(app.state.wsStatus, "closed");
    assert.deepEqual(app.state.campsiteCards, []);
    assert.equal(app.state.campsiteQuery, "");
    assert.equal(app.state.campsiteTotal, 0);
    assert.equal(getMarkdownCacheStats().size, 0);
  } finally {
    app.destroy();
    env.restore();
  }
});
