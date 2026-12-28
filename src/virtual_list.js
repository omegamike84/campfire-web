/**
 * Virtualized Message List for Campfire Web/PWA Lite Client.
 *
 * Mounts at most MAX_MOUNTED_ROWS DOM nodes at a time, maintains per-channel
 * scroll position and LRU row-node reuse, and avoids CSS attribute writes to
 * stay compatible with strict CSP (style-src 'self').
 */

export const MAX_MOUNTED_ROWS = 40;
export const OVERSCAN_ROWS = 6;
export const ESTIMATED_ROW_HEIGHT = 68;
export const STICKY_BOTTOM_THRESHOLD = 48;
export const MAX_ROW_NODE_CACHE = 80;
export const MAX_CACHED_CHANNELS = 16;
export const MAX_HEIGHTS_PER_CHANNEL = 4096;
const MAX_ROW_HEIGHT_PX = 100_000;
const MAX_SPACER_HEIGHT_PX = 50_000_000;

export class VirtualMessageList {
  constructor(containerEl, doc = globalThis.document) {
    this._container = containerEl;
    this._doc = doc;

    while (containerEl.firstChild) {
      containerEl.removeChild(containerEl.firstChild);
    }

    this._topSpacer = doc.createElement("div");
    this._topSpacer.className = "virtual-spacer virtual-spacer-top";

    this._windowEl = doc.createElement("div");
    this._windowEl.className = "virtual-window";

    this._bottomSpacer = doc.createElement("div");
    this._bottomSpacer.className = "virtual-spacer virtual-spacer-bottom";

    containerEl.appendChild(this._topSpacer);
    containerEl.appendChild(this._windowEl);
    containerEl.appendChild(this._bottomSpacer);

    this._setSpacerHeight(this._topSpacer, 0);
    this._setSpacerHeight(this._bottomSpacer, 0);

    this._channels = new Map();
    this._channelId = null;
    this._items = [];
    this._getKey = (_item, idx) => String(idx);
    this._getSig = () => "";
    this._renderRow = () => null;
    this._emptyEl = null;
    this._keys = [];
    this._offsets = new Float64Array(1);
    this._startIndex = 0;
    this._endIndex = 0;
    this._topSpacerPx = 0;
    this._bottomSpacerPx = 0;
    this._rowRebuilds = 0;
    this._rowReuses = 0;
    this._rafPending = false;
    this._rafId = null;
    this._destroyed = false;
    this._observedNodes = new Map();

    this._onRawScroll = () => {
      if (this._destroyed) return;
      if (typeof globalThis.requestAnimationFrame === "function") {
        if (this._rafPending) return;
        this._rafPending = true;
        this._rafId = globalThis.requestAnimationFrame(() => {
          this._rafPending = false;
          this._rafId = null;
          if (!this._destroyed) this.onScroll();
        });
      } else {
        this.onScroll();
      }
    };

    if (typeof containerEl.addEventListener === "function") {
      containerEl.addEventListener("scroll", this._onRawScroll, { passive: true });
    }

    this._resizeObserver = null;
    if (typeof globalThis.ResizeObserver === "function") {
      this._resizeObserver = new globalThis.ResizeObserver((entries) => {
        if (this._destroyed) return;
        this._handleResize(entries);
      });
    }
  }

  _getOrCreateChannel(channelId) {
    let ch = this._channels.get(channelId);
    if (ch) {
      this._channels.delete(channelId);
      this._channels.set(channelId, ch);
      return ch;
    }
    ch = {
      scrollTop: 0,
      pinnedToBottom: true,
      initialized: false,
      heights: new Map(),
      nodeCache: new Map(),
      lastCount: 0,
    };
    this._channels.set(channelId, ch);
    if (this._channels.size > MAX_CACHED_CHANNELS) {
      for (const key of this._channels.keys()) {
        if (this._channels.size <= MAX_CACHED_CHANNELS) break;
        if (key === this._channelId || key === channelId) continue;
        this._channels.delete(key);
      }
    }
    return ch;
  }

  _setRowHeight(ch, key, height) {
    ch.heights.delete(key);
    ch.heights.set(key, height);
    while (ch.heights.size > MAX_HEIGHTS_PER_CHANNEL) {
      const oldestKey = ch.heights.keys().next().value;
      ch.heights.delete(oldestKey);
    }
  }

  _setSpacerHeight(spacerEl, px) {
    const safePx = Math.min(
      MAX_SPACER_HEIGHT_PX,
      Math.max(0, Math.round(Number.isFinite(px) ? px : 0)),
    );
    spacerEl?.style?.setProperty?.("--cf-spacer-h", `${safePx}px`);
  }

  _readScrollTop() {
    try {
      const v = Number(this._container?.scrollTop);
      return Number.isFinite(v) && v >= 0 ? v : 0;
    } catch {
      return 0;
    }
  }

  _writeScrollTop(val) {
    if (!this._container) return;
    try {
      this._container.scrollTop = Math.max(0, val);
    } catch {
      // Ignore missing or read-only scrollTop on minimal DOM mocks.
    }
  }

  _readClientHeight() {
    try {
      const v = Number(this._container?.clientHeight);
      return Number.isFinite(v) && v > 0 ? v : 0;
    } catch {
      return 0;
    }
  }

  _rebuildOffsets(ch) {
    const count = this._items.length;
    const offsets = new Float64Array(count + 1);
    offsets[0] = 0;
    for (let i = 0; i < count; i += 1) {
      const h = ch.heights.get(this._keys[i]);
      offsets[i + 1] = offsets[i] + (h > 0 ? h : ESTIMATED_ROW_HEIGHT);
    }
    this._offsets = offsets;
  }

  _computeRange(scrollTop, viewportH) {
    const count = this._items.length;
    if (count === 0) return [0, 0];
    if (viewportH <= 0) {
      const endIndex = count;
      const startIndex = Math.max(0, endIndex - MAX_MOUNTED_ROWS);
      return [startIndex, endIndex];
    }

    const offsets = this._offsets;
    const viewTop = Math.max(0, scrollTop);
    const viewBottom = viewTop + viewportH;

    let lo = 0;
    let hi = count - 1;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (offsets[mid + 1] > viewTop) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    const firstVisible = lo;

    lo = firstVisible;
    hi = count - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >>> 1;
      if (offsets[mid] < viewBottom) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    const lastVisible = lo;

    let startIndex = Math.max(0, firstVisible - OVERSCAN_ROWS);
    let endIndex = Math.min(count, lastVisible + 1 + OVERSCAN_ROWS);

    if (endIndex - startIndex > MAX_MOUNTED_ROWS) {
      if (lastVisible - firstVisible + 1 > MAX_MOUNTED_ROWS) {
        startIndex = firstVisible;
        endIndex = Math.min(count, startIndex + MAX_MOUNTED_ROWS);
      } else {
        const center = Math.floor((firstVisible + lastVisible + 1) / 2);
        startIndex = Math.max(0, center - Math.floor(MAX_MOUNTED_ROWS / 2));
        endIndex = startIndex + MAX_MOUNTED_ROWS;
        if (endIndex > count) {
          endIndex = count;
          startIndex = Math.max(0, endIndex - MAX_MOUNTED_ROWS);
        }
      }
    }

    return [startIndex, endIndex];
  }

  _reconcileWindow(nextNodes) {
    const win = this._windowEl;
    const current = win.childNodes || [];
    if (current.length === nextNodes.length) {
      let identical = true;
      for (let i = 0; i < nextNodes.length; i += 1) {
        if (current[i] !== nextNodes[i]) {
          identical = false;
          break;
        }
      }
      if (identical) return;
    }

    if (typeof win.insertBefore === "function") {
      const nextSet = new Set(nextNodes);
      const existing = Array.from(win.childNodes || []);
      for (let i = 0; i < existing.length; i += 1) {
        if (!nextSet.has(existing[i])) {
          win.removeChild(existing[i]);
        }
      }
      for (let i = 0; i < nextNodes.length; i += 1) {
        const node = nextNodes[i];
        const refNode = win.childNodes[i] ?? null;
        if (node !== refNode) {
          win.insertBefore(node, refNode);
        }
      }
      return;
    }

    while (win.firstChild) {
      win.removeChild(win.firstChild);
    }
    for (let i = 0; i < nextNodes.length; i += 1) {
      win.appendChild(nextNodes[i]);
    }
  }

  _unobserveAll() {
    if (this._resizeObserver && typeof this._resizeObserver.unobserve === "function") {
      for (const node of this._observedNodes.keys()) {
        this._resizeObserver.unobserve(node);
      }
    }
    this._observedNodes.clear();
  }

  _syncObservers(nextObserved) {
    if (!this._resizeObserver) {
      this._observedNodes = nextObserved;
      return;
    }
    if (typeof this._resizeObserver.unobserve === "function") {
      for (const node of this._observedNodes.keys()) {
        if (!nextObserved.has(node)) {
          this._resizeObserver.unobserve(node);
        }
      }
    }
    if (typeof this._resizeObserver.observe === "function") {
      for (const node of nextObserved.keys()) {
        if (!this._observedNodes.has(node)) {
          this._resizeObserver.observe(node);
        }
      }
    }
    this._observedNodes = nextObserved;
  }

  _handleResize(entries) {
    if (this._channelId === null || this._items.length === 0) return;
    const ch = this._channels.get(this._channelId);
    if (!ch) return;

    const indexByKey = new Map();
    for (let i = this._startIndex; i < this._endIndex; i += 1) {
      indexByKey.set(this._keys[i], i);
    }

    const scrollTop = this._readScrollTop();
    let scrollDelta = 0;
    let changed = false;

    for (const entry of entries) {
      const target = entry?.target;
      if (!target) continue;
      const key = this._observedNodes.get(target);
      if (key === undefined) continue;
      const bb = entry?.borderBoxSize;
      const borderBlock = Array.isArray(bb) ? bb[0]?.blockSize : bb?.blockSize;
      const rawH = Number(borderBlock ?? target.offsetHeight ?? entry.contentRect?.height ?? 0);
      if (!(rawH > 0) || !Number.isFinite(rawH)) continue;
      const clampedH = Math.min(rawH, MAX_ROW_HEIGHT_PX);

      const prevH = ch.heights.get(key) ?? ESTIMATED_ROW_HEIGHT;
      if (Math.abs(clampedH - prevH) < 0.5) continue;

      this._setRowHeight(ch, key, clampedH);
      const idx = indexByKey.get(key);
      if (idx !== undefined && this._offsets[idx + 1] <= scrollTop) {
        scrollDelta += clampedH - prevH;
      }
      changed = true;
    }

    if (!changed) return;

    this._rebuildOffsets(ch);
    const viewportH = this._readClientHeight();
    const totalHeight = this._offsets[this._items.length] ?? 0;
    const maxScroll = Math.max(0, totalHeight - viewportH);

    let nextScrollTop = scrollTop;
    let assignScrollTop = null;
    if (ch.pinnedToBottom && viewportH > 0) {
      nextScrollTop = maxScroll;
      assignScrollTop = nextScrollTop;
    } else if (scrollDelta !== 0) {
      nextScrollTop = Math.max(0, Math.min(scrollTop + scrollDelta, maxScroll));
      assignScrollTop = nextScrollTop;
    }
    ch.scrollTop = nextScrollTop;
    this._renderWindow(nextScrollTop, assignScrollTop);
  }

  _renderWindow(scrollTop, assignScrollTop = null) {
    const ch = this._getOrCreateChannel(this._channelId ?? "__default__");
    const viewportH = this._readClientHeight();
    const totalHeight = this._offsets[this._items.length] ?? 0;
    const [startIndex, endIndex] = this._computeRange(scrollTop, viewportH);

    this._startIndex = startIndex;
    this._endIndex = endIndex;

    const nextNodes = [];
    const nextObserved = new Map();
    const nodeCache = ch.nodeCache;

    for (let i = startIndex; i < endIndex; i += 1) {
      const key = this._keys[i];
      const item = this._items[i];
      const sig = String(this._getSig(item, i) ?? "");
      const cached = nodeCache.get(key);
      let node;

      if (cached && cached.sig === sig && cached.node) {
        nodeCache.delete(key);
        nodeCache.set(key, cached);
        node = cached.node;
        this._rowReuses += 1;
      } else {
        node = this._renderRow(item, i);
        if (node) {
          nodeCache.set(key, { sig, node });
          while (nodeCache.size > MAX_ROW_NODE_CACHE) {
            const oldestKey = nodeCache.keys().next().value;
            nodeCache.delete(oldestKey);
          }
        }
        this._rowRebuilds += 1;
      }

      if (node) {
        nextNodes.push(node);
        nextObserved.set(node, key);
      }
    }

    const topPx = Math.max(0, this._offsets[startIndex] ?? 0);
    const bottomPx = Math.max(0, totalHeight - (this._offsets[endIndex] ?? totalHeight));
    this._topSpacerPx = topPx;
    this._bottomSpacerPx = bottomPx;
    this._setSpacerHeight(this._topSpacer, topPx);
    this._setSpacerHeight(this._bottomSpacer, bottomPx);

    this._reconcileWindow(nextNodes);
    this._syncObservers(nextObserved);

    if (assignScrollTop !== null && Number.isFinite(assignScrollTop)) {
      this._writeScrollTop(assignScrollTop);
    }
  }

  update({ channelId, items, getKey, getSig, renderRow, emptyEl = null }) {
    if (this._destroyed) return;

    const nextChannelId = channelId ?? "__default__";
    const switchedChannel = nextChannelId !== this._channelId;
    if (switchedChannel) {
      if (this._channelId !== null && this._channels.has(this._channelId)) {
        const prevCh = this._channels.get(this._channelId);
        prevCh.scrollTop = this._readScrollTop();
      }
      this._unobserveAll();
      this._channelId = nextChannelId;
    }

    const ch = this._getOrCreateChannel(nextChannelId);
    const prevCount = ch.lastCount;
    const list = Array.isArray(items) ? items : [];

    let anchorKey = null;
    let anchorIntraOffset = 0;
    let anchorOldOffset = 0;
    let oldKeys = null;
    let oldOffsets = null;
    let oldAnchorIdx = -1;
    if (
      !switchedChannel &&
      ch.initialized &&
      !ch.pinnedToBottom &&
      prevCount > 0 &&
      list.length > 0 &&
      this._keys &&
      this._keys.length > 0 &&
      this._offsets
    ) {
      const prevScrollTop = this._readScrollTop();
      let lo = 0;
      let hi = this._keys.length - 1;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (this._offsets[mid + 1] > prevScrollTop) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }
      oldKeys = this._keys;
      oldOffsets = this._offsets;
      oldAnchorIdx = lo;
      anchorKey = this._keys[lo];
      anchorOldOffset = this._offsets[lo];
      anchorIntraOffset = prevScrollTop - anchorOldOffset;
    }

    this._items = list;
    this._getKey = typeof getKey === "function" ? getKey : (_item, idx) => String(idx);
    this._getSig = typeof getSig === "function" ? getSig : () => "";
    this._renderRow = typeof renderRow === "function" ? renderRow : () => null;
    this._emptyEl = emptyEl ?? null;
    ch.lastCount = list.length;

    if (list.length === 0) {
      this._unobserveAll();
      this._keys = [];
      this._offsets = new Float64Array(1);
      ch.heights.clear();
      this._startIndex = 0;
      this._endIndex = 0;
      this._topSpacerPx = 0;
      this._bottomSpacerPx = 0;
      this._setSpacerHeight(this._topSpacer, 0);
      this._setSpacerHeight(this._bottomSpacer, 0);
      this._reconcileWindow(this._emptyEl ? [this._emptyEl] : []);
      ch.initialized = true;
      ch.pinnedToBottom = true;
      if (switchedChannel) {
        ch.scrollTop = 0;
        this._writeScrollTop(0);
      }
      return;
    }

    const count = list.length;
    const keys = new Array(count);
    const seenCounts = new Map();
    for (let i = 0; i < count; i += 1) {
      const baseKey = String(this._getKey(list[i], i));
      const occ = seenCounts.get(baseKey) ?? 0;
      seenCounts.set(baseKey, occ + 1);
      keys[i] = occ === 0 ? baseKey : `${baseKey}#${occ}`;
    }
    this._keys = keys;

    if (ch.heights.size > count * 2 && ch.heights.size > 64) {
      const liveKeys = new Set(keys);
      for (const hKey of ch.heights.keys()) {
        if (!liveKeys.has(hKey)) ch.heights.delete(hKey);
      }
    }

    this._rebuildOffsets(ch);

    const totalHeight = this._offsets[count];
    const viewportH = this._readClientHeight();
    const maxScroll = Math.max(0, totalHeight - viewportH);
    let targetScrollTop = switchedChannel ? ch.scrollTop : this._readScrollTop();
    let shouldAssignScrollTop = false;

    if (!ch.initialized) {
      ch.initialized = true;
      ch.pinnedToBottom = true;
      targetScrollTop = viewportH > 0 ? maxScroll : 0;
      shouldAssignScrollTop = viewportH > 0;
    } else if (switchedChannel) {
      if (ch.pinnedToBottom && viewportH > 0) {
        targetScrollTop = maxScroll;
      } else {
        targetScrollTop = Math.max(0, Math.min(ch.scrollTop, maxScroll));
      }
      shouldAssignScrollTop = true;
    } else if (ch.pinnedToBottom && count > prevCount) {
      targetScrollTop = viewportH > 0 ? maxScroll : 0;
      shouldAssignScrollTop = viewportH > 0;
    } else if (anchorKey !== null) {
      let newAnchorIdx = keys.indexOf(anchorKey);
      let resolvedOldOffset = anchorOldOffset;
      let resolvedIntraOffset = anchorIntraOffset;
      if (newAnchorIdx < 0 && oldKeys && oldOffsets) {
        const keyToNewIdx = new Map();
        for (let i = 0; i < keys.length; i += 1) {
          keyToNewIdx.set(keys[i], i);
        }
        for (let j = oldAnchorIdx + 1; j < oldKeys.length; j += 1) {
          const candidateIdx = keyToNewIdx.get(oldKeys[j]);
          if (candidateIdx !== undefined) {
            newAnchorIdx = candidateIdx;
            resolvedOldOffset = oldOffsets[j];
            resolvedIntraOffset = 0;
            break;
          }
        }
        if (newAnchorIdx < 0 && keys.length > 0) {
          newAnchorIdx = 0;
          resolvedOldOffset = 0;
          resolvedIntraOffset = 0;
        }
      }
      if (newAnchorIdx >= 0 && Math.abs(this._offsets[newAnchorIdx] - resolvedOldOffset) >= 0.5) {
        targetScrollTop = this._offsets[newAnchorIdx] + resolvedIntraOffset;
        shouldAssignScrollTop = true;
      }
    }

    const clampedScrollTop = Math.max(0, Math.min(targetScrollTop, maxScroll));
    if (clampedScrollTop !== targetScrollTop) {
      targetScrollTop = clampedScrollTop;
      shouldAssignScrollTop = true;
    }

    ch.scrollTop = targetScrollTop;
    this._renderWindow(targetScrollTop, shouldAssignScrollTop ? targetScrollTop : null);
  }

  onScroll() {
    if (this._destroyed || this._channelId === null) return;
    const ch = this._getOrCreateChannel(this._channelId);
    const scrollTop = this._readScrollTop();
    const viewportH = this._readClientHeight();
    const totalHeight = this._offsets[this._items.length] ?? 0;

    ch.scrollTop = scrollTop;
    if (viewportH > 0) {
      ch.pinnedToBottom = totalHeight - scrollTop - viewportH <= STICKY_BOTTOM_THRESHOLD;
    } else {
      ch.pinnedToBottom = true;
    }

    if (this._items.length > 0) {
      this._renderWindow(scrollTop, null);
    }
  }

  scrollToBottom() {
    if (this._destroyed || this._channelId === null) return;
    const ch = this._getOrCreateChannel(this._channelId);
    const viewportH = this._readClientHeight();
    const totalHeight = this._offsets[this._items.length] ?? 0;
    const target = viewportH > 0 ? Math.max(0, totalHeight - viewportH) : 0;

    ch.pinnedToBottom = true;
    ch.scrollTop = target;

    if (this._items.length > 0) {
      this._renderWindow(target, viewportH > 0 ? target : null);
    } else if (viewportH > 0) {
      this._writeScrollTop(target);
    }
  }

  evictKeys(channelId, expiredIds = []) {
    if (this._destroyed) return 0;
    const rawChId = String(channelId ?? "").trim();
    const normChId = rawChId.toLowerCase();
    const ids = (Array.isArray(expiredIds) ? expiredIds : [])
      .map((id) => String(id ?? "").trim().toLowerCase())
      .filter(Boolean);
    if (!normChId || ids.length === 0) return 0;
    const expiredSet = new Set(ids);
    const isExpiredKey = (k) => {
      const lower = String(k ?? "").toLowerCase();
      if (expiredSet.has(lower)) return true;
      const hashIdx = lower.lastIndexOf("#");
      if (hashIdx > 0 && /^\d+$/.test(lower.slice(hashIdx + 1))) {
        return expiredSet.has(lower.slice(0, hashIdx));
      }
      return false;
    };

    let evictedCount = 0;
    for (const [key, ch] of this._channels.entries()) {
      if (key !== rawChId && String(key ?? "").toLowerCase() !== normChId) continue;
      const isActive = key === this._channelId;
      for (const cacheKey of Array.from(ch.nodeCache.keys())) {
        if (!isExpiredKey(cacheKey)) continue;
        const entry = ch.nodeCache.get(cacheKey);
        ch.nodeCache.delete(cacheKey);
        evictedCount += 1;
        if (isActive && entry?.node) {
          if (this._observedNodes.has(entry.node)) {
            if (this._resizeObserver && typeof this._resizeObserver.unobserve === "function") {
              this._resizeObserver.unobserve(entry.node);
            }
            this._observedNodes.delete(entry.node);
          }
          if (
            this._windowEl &&
            typeof this._windowEl.removeChild === "function" &&
            Array.isArray(this._windowEl.childNodes) &&
            this._windowEl.childNodes.includes(entry.node)
          ) {
            this._windowEl.removeChild(entry.node);
          }
        }
      }
      for (const hKey of Array.from(ch.heights.keys())) {
        if (isExpiredKey(hKey)) {
          ch.heights.delete(hKey);
        }
      }
      if (isActive) {
        for (const [node, obsKey] of Array.from(this._observedNodes.entries())) {
          if (!isExpiredKey(obsKey)) continue;
          if (this._resizeObserver && typeof this._resizeObserver.unobserve === "function") {
            this._resizeObserver.unobserve(node);
          }
          this._observedNodes.delete(node);
          if (
            this._windowEl &&
            typeof this._windowEl.removeChild === "function" &&
            Array.isArray(this._windowEl.childNodes) &&
            this._windowEl.childNodes.includes(node)
          ) {
            this._windowEl.removeChild(node);
          }
        }
      }
    }
    return evictedCount;
  }

  clearChannel(channelId) {
    const id = channelId ?? this._channelId;
    if (id === null || id === undefined) return;
    this._channels.delete(id);
    if (id === this._channelId) {
      this._unobserveAll();
      this._channelId = null;
      this._items = [];
      this._keys = [];
      this._offsets = new Float64Array(1);
      this._startIndex = 0;
      this._endIndex = 0;
      this._topSpacerPx = 0;
      this._bottomSpacerPx = 0;
      this._setSpacerHeight(this._topSpacer, 0);
      this._setSpacerHeight(this._bottomSpacer, 0);
      this._reconcileWindow([]);
    }
  }

  resetAll() {
    this._unobserveAll();
    this._channels.clear();
    this._channelId = null;
    this._items = [];
    this._keys = [];
    this._offsets = new Float64Array(1);
    this._startIndex = 0;
    this._endIndex = 0;
    this._topSpacerPx = 0;
    this._bottomSpacerPx = 0;
    this._rowRebuilds = 0;
    this._rowReuses = 0;
    this._setSpacerHeight(this._topSpacer, 0);
    this._setSpacerHeight(this._bottomSpacer, 0);
    this._reconcileWindow([]);
  }

  destroy() {
    if (this._destroyed) return;
    this._destroyed = true;
    if (this._rafId !== null && typeof globalThis.cancelAnimationFrame === "function") {
      globalThis.cancelAnimationFrame(this._rafId);
    }
    this._rafPending = false;
    this._rafId = null;
    if (typeof this._container?.removeEventListener === "function") {
      this._container.removeEventListener("scroll", this._onRawScroll);
    }
    this._unobserveAll();
    if (this._resizeObserver && typeof this._resizeObserver.disconnect === "function") {
      this._resizeObserver.disconnect();
    }
    this._resizeObserver = null;
    this.resetAll();
    this._items = null;
    this._keys = null;
    this._offsets = null;
    this._emptyEl = null;
    this._renderRow = null;
    this._getKey = null;
    this._getSig = null;
  }

  getStats() {
    const ch = this._channelId !== null ? this._channels.get(this._channelId) : null;
    return {
      channelId: this._channelId,
      totalCount: this._items ? this._items.length : 0,
      mountedCount: Math.max(0, this._endIndex - this._startIndex),
      startIndex: this._startIndex,
      endIndex: this._endIndex,
      topSpacerPx: this._topSpacerPx,
      bottomSpacerPx: this._bottomSpacerPx,
      rowRebuilds: this._rowRebuilds,
      rowReuses: this._rowReuses,
      pinnedToBottom: ch ? ch.pinnedToBottom : true,
      cachedNodes: ch ? ch.nodeCache.size : 0,
    };
  }
}
