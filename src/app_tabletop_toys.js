/**
 * CampfireApp toys and tabletop cartridge session controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import {
  concatUint8Arrays,
  el,
  RENDER_REGIONS,
  toNullProtoMap,
} from "./app_dom.js";
import {
  DEFAULT_TABLE_ID,
  FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384,
  FIRST_PARTY_CARTRIDGES,
  formatFederationError,
  formatRngStatusLabel,
  getCartridgeMeta,
  normalizeTableSession,
  TABLE_MAX_SEATS,
  tableSliceKey,
} from "./app_domain_models.js";
import {
  aesGcmDecrypt,
  fromBase64,
  hkdfSha384,
  isPqAvailable,
  pqKemDecapsulate,
  pqSigVerify,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";
import {
  applyToyEvent,
  buildAdvanceTurnEvent,
  computeTimerRemainingMs,
  createInitialToysState,
  rollDice,
} from "./toys.js";
import {
  buildTableSliceAad,
  resolveThemePalette,
  TABLE_SLICE_SIG_DOMAIN,
  verifyCfcartBytes,
  WasmCartridgeHost,
} from "./wasm_cartridge_host.js";

export const tabletopToysMethods = {
  _stopToyTimerTick() {
    if (this._toyTimerInterval) {
      clearInterval(this._toyTimerInterval);
      this._toyTimerInterval = null;
    }
  },

  _syncToyTimerTick() {
    const chId = this.state.activeChannelId;
    const toys = chId ? this.state.toysByChannel[chId] : null;
    const isRunning = Boolean(this.state.toysOpen && toys?.timer?.status === "running");
    if (isRunning && !this._toyTimerInterval && typeof setInterval === "function") {
      this._toyTimerInterval = setInterval(() => {
        const active = this.state.toysByChannel[this.state.activeChannelId];
        if (!active || active.timer.status !== "running" || !this.state.toysOpen) {
          this._stopToyTimerTick();
          return;
        }
        if (computeTimerRemainingMs(active.timer, Date.now()) <= 0) {
          active.timer = { ...active.timer, remainingMs: 0, status: "done", endsAtMs: null };
          this._stopToyTimerTick();
          this.render(RENDER_REGIONS.TOYS);
          return;
        }
        this.render(RENDER_REGIONS.TOYS_TIMER);
      }, 1000);
    } else if (!isRunning) {
      this._stopToyTimerTick();
    }
  },

  getChannelToys(channelId = this.state.activeChannelId) {
    if (!channelId) return createInitialToysState();
    if (!this.state.toysByChannel[channelId]) {
      this.state.toysByChannel[channelId] = createInitialToysState();
    }
    return this.state.toysByChannel[channelId];
  },

  applyChannelToyEvent(channelId, rawEvent, { appendMessage = false, author = null, isBot = false } = {}) {
    const current = this.getChannelToys(channelId);
    const res = applyToyEvent(current, rawEvent, Date.now());
    if (!res.ok) {
      this.setNotice("warning", res.error || "Rejected invalid toy_event payload.");
      return res;
    }
    this.state.toysByChannel[channelId] = res.state;
    if (appendMessage && channelId) {
      const list = this.state.messagesByChannel[channelId] ?? [];
      const now = new Date();
      const hh = String(now.getHours()).padStart(2, "0");
      const mm = String(now.getMinutes()).padStart(2, "0");
      list.push({
        id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        author: author || this.state.user?.username || "you",
        isBot,
        time: `${hh}:${mm}`,
        kind: "toy_event",
        text: "",
        toyEvent: res.event,
        reactions: [],
      });
      this.state.messagesByChannel[channelId] = list;
    }
    this._syncToyTimerTick();
    this.render(appendMessage ? (RENDER_REGIONS.TOYS | RENDER_REGIONS.MESSAGES) : RENDER_REGIONS.TOYS);
    return res;
  },

  // --- Phase 13: Tabletop OS State & Controller Methods ---
  _getChannelTables(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return [];
    const container = this.state.tablesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return [];
    }
    const tableMap = container[chId];
    if (!tableMap || typeof tableMap !== "object") return [];
    const list = [];
    for (const key of Object.keys(tableMap)) {
      const entry = tableMap[key];
      if (entry && entry.open !== false) list.push(entry);
    }
    return list.sort((a, b) => (a.table_id < b.table_id ? -1 : a.table_id > b.table_id ? 1 : 0));
  },

  _getTableSession(channelId, tableId = this.state.tabletopActiveTableId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid) return null;
    const container = this.state.tablesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    const tableMap = container[chId];
    if (!tableMap || typeof tableMap !== "object" || !Object.hasOwn(tableMap, tid)) {
      return null;
    }
    return tableMap[tid] ?? null;
  },

  _setChannelTables(channelId, rawTables) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return;
    const tableMap = Object.create(null);
    if (Array.isArray(rawTables)) {
      for (const raw of rawTables) {
        const normalized = normalizeTableSession(raw);
        if (normalized && normalized.open) {
          tableMap[normalized.table_id] = normalized;
        }
      }
    }
    const next = toNullProtoMap(this.state.tablesByChannel);
    next[chId] = tableMap;
    this.state.tablesByChannel = next;
  },

  _upsertTableSession(channelId, rawTable) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const normalized = normalizeTableSession(rawTable);
    if (!chId || !normalized) return null;
    const prevContainer = this.state.tablesByChannel;
    const existingMap =
      prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
        ? prevContainer[chId]
        : null;
    const nextMap = toNullProtoMap(existingMap);
    if (!normalized.open) {
      if (Object.hasOwn(nextMap, normalized.table_id)) {
        delete nextMap[normalized.table_id];
      }
      this._clearTabletopPrivateSlice(chId, normalized.table_id);
      if (this.state.tabletopActiveTableId === normalized.table_id) {
        this.state.tabletopSecretPeek = false;
        this.state.tabletopRngStatus = "idle";
      }
    } else {
      const prev = Object.hasOwn(nextMap, normalized.table_id) ? nextMap[normalized.table_id] : null;
      if (prev) {
        if (!normalized.latest_envelope && prev.latest_envelope && normalized.table_epoch === prev.table_epoch) {
          normalized.latest_envelope = prev.latest_envelope;
        }
        if (normalized.rng_status === "idle" && prev.rng_status && normalized.table_epoch === prev.table_epoch) {
          normalized.rng_status = prev.rng_status;
        }
      }
      nextMap[normalized.table_id] = normalized;
    }
    const next = toNullProtoMap(prevContainer);
    next[chId] = nextMap;
    this.state.tablesByChannel = next;
    return normalized;
  },

  _applyTableStateUpdate(channelId, tableId, payload) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid || !payload || typeof payload !== "object") return;
    const prev = this._getTableSession(chId, tid);
    const kind = String(payload.envelope_kind ?? "").trim().toLowerCase();
    let nextRngStatus = prev?.rng_status ?? "idle";
    if (kind === "rng_commit" || kind === "commit") {
      nextRngStatus = "commit_pending";
    } else if (kind === "rng_reveal" || kind === "reveal") {
      nextRngStatus = "revealed";
    } else if (kind === "rng_verified" || kind === "verified") {
      nextRngStatus = "verified";
    } else if (kind === "rng_tamper" || kind === "tamper") {
      nextRngStatus = "tamper";
    }
    const seqVal =
      payload.seq === null || payload.seq === undefined || payload.seq === ""
        ? NaN
        : Number(payload.seq);
    const epochVal = Number(payload.table_epoch);
    const updated = normalizeTableSession({
      ...(prev ?? {
        table_id: tid,
        table_epoch: Number.isInteger(epochVal) && epochVal >= 0 ? epochVal : 0,
        cartridge_id: this.state.tabletopActiveCartridgeId ?? "",
        max_seats: TABLE_MAX_SEATS,
        seats: Object.create(null),
        open: true,
      }),
      table_id: tid,
      table_epoch: Number.isInteger(epochVal) && epochVal >= 0 ? epochVal : (prev?.table_epoch ?? 0),
      seq: Number.isInteger(seqVal) && seqVal >= -1 ? seqVal : (prev?.seq ?? -1),
      latest_envelope: { ...payload },
      rng_status: nextRngStatus,
      open: true,
    });
    if (updated) {
      this._upsertTableSession(chId, updated);
      if (this.state.tabletopActiveTableId === tid) {
        this.state.tabletopRngStatus = updated.rng_status;
      }
    }
  },

  _applyTablePrivateSlice(channelId, tableId, payload) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid || !payload || typeof payload !== "object") return;

    const mySeat = this._getMyTableSeat(chId, tid);
    const seatIdx = Number.isInteger(Number(payload.seat_index)) ? Number(payload.seat_index) : -1;
    // Ignore slices addressed to a different seat when local seat is known.
    if (mySeat !== null && seatIdx >= 0 && seatIdx !== mySeat) {
      return;
    }
    const currentDeviceId = String(this._e2ee?.deviceId ?? "").trim().toLowerCase();
    const recipientDeviceId = String(payload.recipient_device_id ?? "").trim().toLowerCase();
    // Ignore slices addressed to a different device when local device ID is known.
    if (currentDeviceId && recipientDeviceId && recipientDeviceId !== currentDeviceId) {
      return;
    }

    const key = tableSliceKey(chId, tid);
    const nextSlices = toNullProtoMap(this.state.tabletopPrivateSliceByTable);
    const entry = {
      channel_id: chId,
      table_id: tid,
      table_epoch: Number(payload.table_epoch ?? 0),
      seat_index: seatIdx >= 0 ? seatIdx : (mySeat ?? 0),
      sender_device_id: String(payload.sender_device_id ?? ""),
      sender_ik_sig_pub_b64: String(payload.sender_ik_sig_pub_b64 ?? ""),
      recipient_device_id: recipientDeviceId,
      wrapped_slice_b64: String(payload.wrapped_slice_b64 ?? ""),
      kem_ciphertext_b64: String(payload.kem_ciphertext_b64 ?? ""),
      sender_sig_b64: String(payload.sender_sig_b64 ?? ""),
      received_at: String(payload.created_at ?? new Date().toISOString()),
    };
    nextSlices[key] = entry;
    this.state.tabletopPrivateSliceByTable = nextSlices;

    if (this.state.tabletopSecretPeek && this.state.tabletopActiveTableId === tid) {
      // Fail closed: NEVER UTF-8-encode raw wrapped_slice_b64 ciphertext into WASM.
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      void this._decryptAndLoadTabletopSlice(chId, tid, entry);
    }
  },

  async _decryptAndLoadTabletopSlice(channelId, tableId, entry) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    const mySeat = this._getMyTableSeat(chId, tid);
    const clearHostPlaintext = () => {
      if (this.state.tabletopPrivateSliceBytes instanceof Uint8Array) {
        this.state.tabletopPrivateSliceBytes.fill(0);
      }
      this.state.tabletopPrivateSliceBytes = null;
      if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
        try {
          this._tabletopHost.setPrivateSlice(null);
        } catch (err) {
          this.state.tabletopError = err instanceof Error ? err.message : String(err);
        }
      }
    };

    if (mySeat === null || !this._tabletopHost?.loaded) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = mySeat === null
        ? "Join a seat to peek private slices."
        : "Load a cartridge to view private slices.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    const dkKemPriv = this._e2ee?.dkKemPriv;
    const dkKemPub = this._e2ee?.dkKemPub;
    const deviceId = String(this._e2ee?.deviceId ?? "").trim().toLowerCase();
    if (
      !isPqAvailable() ||
      !deviceId ||
      !(dkKemPriv instanceof Uint8Array) ||
      !(dkKemPub instanceof Uint8Array) ||
      !entry?.kem_ciphertext_b64 ||
      !entry?.wrapped_slice_b64 ||
      !entry?.sender_sig_b64 ||
      !entry?.sender_ik_sig_pub_b64
    ) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    if (entry.recipient_device_id && entry.recipient_device_id.toLowerCase() !== deviceId) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice addressed to another device.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    let sharedSecret = null;
    let sliceKey = null;
    try {
      const aad = buildTableSliceAad(
        entry.channel_id,
        entry.table_id,
        entry.table_epoch,
        entry.seat_index,
        entry.sender_device_id,
        entry.recipient_device_id || deviceId,
      );
      const kemCt = fromBase64(entry.kem_ciphertext_b64);
      const wrappedSlice = fromBase64(entry.wrapped_slice_b64);
      const senderSig = fromBase64(entry.sender_sig_b64);
      const senderIkSigPub = fromBase64(entry.sender_ik_sig_pub_b64);
      if (wrappedSlice.byteLength < 12 + 16) {
        throw new Error("Wrapped private slice payload is too short.");
      }
      const sigInput = concatUint8Arrays(
        utf8Encode(TABLE_SLICE_SIG_DOMAIN),
        aad,
        Uint8Array.of(0x7c),
        kemCt,
        wrappedSlice,
      );
      const sigOk = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
      if (!sigOk) {
        throw new Error("Private slice PQ signature verification failed.");
      }
      sharedSecret = await pqKemDecapsulate(kemCt, dkKemPriv, dkKemPub);
      sliceKey = await hkdfSha384(sharedSecret, kemCt, aad, 32);
      const nonce = wrappedSlice.subarray(0, 12);
      const ct = wrappedSlice.subarray(12);
      const plaintext = await aesGcmDecrypt(sliceKey, nonce, ct, aad);
      // Guard against async race if user turned off Secret Hand Peek or switched tables.
      if (
        !this.state.tabletopSecretPeek ||
        this.state.tabletopActiveTableId !== tid ||
        String(this.state.activeChannelId ?? "").trim().toLowerCase() !== chId
      ) {
        zeroBytes(plaintext);
        return false;
      }
      clearHostPlaintext();
      this.state.tabletopPrivateSliceBytes = plaintext;
      this.state.tabletopSliceStatus = "Verified & decrypted";
      if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
        this._tabletopHost.setPrivateSlice(plaintext);
        const renderTick = this._tabletopHost.render();
        if (renderTick && renderTick.ok === false) {
          this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
        }
        this._renderTabletopCanvas();
      }
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return true;
    } catch (err) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    } finally {
      if (sharedSecret instanceof Uint8Array) zeroBytes(sharedSecret);
      if (sliceKey instanceof Uint8Array) zeroBytes(sliceKey);
    }
  },

  _clearTabletopPrivateSlice(channelId = null, tableId = null) {
    if (this.state.tabletopPrivateSliceBytes instanceof Uint8Array) {
      this.state.tabletopPrivateSliceBytes.fill(0);
    }
    this.state.tabletopPrivateSliceBytes = null;
    this.state.tabletopSliceStatus = "";
    if (channelId !== null && tableId !== null) {
      const key = tableSliceKey(channelId, tableId);
      const next = toNullProtoMap(this.state.tabletopPrivateSliceByTable);
      if (Object.hasOwn(next, key)) {
        delete next[key];
      }
      this.state.tabletopPrivateSliceByTable = next;
    } else {
      this.state.tabletopPrivateSliceByTable = Object.create(null);
    }
    if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
      try {
        this._tabletopHost.setPrivateSlice(null);
        if (this._tabletopHost.loaded) {
          const renderTick = this._tabletopHost.render();
          if (renderTick && renderTick.ok === false) {
            this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
          }
          this._renderTabletopCanvas();
        }
      } catch (err) {
        this.state.tabletopError = err instanceof Error ? err.message : String(err);
      }
    }
  },

  _resetTabletopRuntime() {
    this._clearTabletopPrivateSlice();
    this._tabletopHost = null;
    this._tabletopCanvas = null;
    this.state.tabletopActiveCartridgeId = null;
    this.state.tabletopLoadedReport = null;
    this.state.tabletopLoading = false;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this.state.tabletopSecretPeek = false;
    this.state.tabletopSliceStatus = "";
    this.state.tabletopRngStatus = "idle";
    this.state.tabletopSfxCount = 0;
    this.state.tabletopLastExportUrl = "";
    this.state.tabletopLastEmittedState = null;
  },

  _getMyTableSeat(channelId, tableId = this.state.tabletopActiveTableId) {
    const session = this._getTableSession(channelId, tableId);
    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    if (!session || !myUid || !session.seats) return null;
    for (const k of Object.keys(session.seats)) {
      if (Object.hasOwn(session.seats, k) && session.seats[k] === myUid) {
        const idx = Number.parseInt(k, 10);
        return Number.isInteger(idx) ? idx : null;
      }
    }
    return null;
  },

  async openTabletopModal(channelId = this.state.activeChannelId, tableId = null) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim().toLowerCase();
    if (!chId) return;
    if (tableId) {
      this.state.tabletopActiveTableId = String(tableId).trim() || DEFAULT_TABLE_ID;
    } else {
      const existing = this._getChannelTables(chId);
      if (existing.length > 0 && !this._getTableSession(chId, this.state.tabletopActiveTableId)) {
        this.state.tabletopActiveTableId = existing[0].table_id;
      } else if (!this.state.tabletopActiveTableId) {
        this.state.tabletopActiveTableId = DEFAULT_TABLE_ID;
      }
    }
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this.state.modal = "tabletop";
    this.render(RENDER_REGIONS.MODAL | RENDER_REGIONS.HEADER);
    if (!this.state.demoMode && typeof this.api?.listTables === "function") {
      await this.refreshChannelTables(chId);
    }
  },

  closeTabletopModal() {
    if (this.state.modal === "tabletop") {
      this._closeActiveModal({ restoreFocus: true });
      return;
    }
    this._clearTabletopPrivateSlice();
    this.state.tabletopSecretPeek = false;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this._tabletopCanvas = null;
  },

  async refreshChannelTables(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId || this.state.demoMode || typeof this.api?.listTables !== "function") return [];
    try {
      const res = await this.api.listTables(chId);
      const tables = Array.isArray(res) ? res : Array.isArray(res?.tables) ? res.tables : [];
      this._setChannelTables(chId, tables);
      const active = this._getTableSession(chId, this.state.tabletopActiveTableId);
      if (active) {
        this.state.tabletopRngStatus = active.rng_status ?? "idle";
      }
      this.render(
        RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
      );
      return this._getChannelTables(chId);
    } catch (err) {
      this.state.tabletopError = formatFederationError(err, "Failed to load open tables.");
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return [];
    }
  },

  async launchTabletopCartridge(
    cartridgeId,
    {
      channelId = this.state.activeChannelId,
      tableId = this.state.tabletopActiveTableId || DEFAULT_TABLE_ID,
      fetchImpl = null,
      verifyOptions = {},
    } = {},
  ) {
    const meta = getCartridgeMeta(cartridgeId);
    if (!meta) {
      this.state.tabletopError = `Unknown cartridge: ${String(cartridgeId ?? "")}`;
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId || DEFAULT_TABLE_ID).trim();
    this.state.tabletopActiveTableId = tid;
    this.state.tabletopLoading = true;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this._clearTabletopPrivateSlice();
    this.state.tabletopSecretPeek = false;
    if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);

    try {
      const doFetch = fetchImpl ?? globalThis.fetch;
      if (typeof doFetch !== "function") {
        throw new Error("Fetch API unavailable to load cartridge bundle.");
      }
      const res = await doFetch(meta.url);
      if (!res || !res.ok) {
        throw new Error(`Failed to fetch ${meta.id}.cfcart (${res?.status ?? "network"})`);
      }
      const buf = await res.arrayBuffer();
      const verified = await verifyCfcartBytes(new Uint8Array(buf), {
        trustedSignerFpSha384: FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384,
        ...verifyOptions,
      });

      // Enforce SHA-384 archive & WASM pins from FIRST_PARTY_CARTRIDGES unless tests override trusted signer.
      const overridesTrustedSigner =
        verifyOptions &&
        typeof verifyOptions === "object" &&
        (Object.hasOwn(verifyOptions, "trustedSignerFpSha384") ||
          Object.hasOwn(verifyOptions, "trustedFingerprints"));
      if (!overridesTrustedSigner) {
        if (verified.archiveSha384 !== meta.archive_sha384) {
          throw new Error(`Cartridge archive SHA-384 pin mismatch for ${meta.id}.`);
        }
        if (verified.wasmSha384 !== meta.wasm_sha384) {
          throw new Error(`Cartridge WASM SHA-384 pin mismatch for ${meta.id}.`);
        }
      }

      const host = new WasmCartridgeHost({
        canvasWidth: meta.canvas_width,
        canvasHeight: meta.canvas_height,
      });
      await host.load(verified.wasmBytes);

      const mySeat = this._getMyTableSeat(chId, tid);
      const localSeat = mySeat !== null && mySeat < meta.max_seats ? mySeat : 0;
      const seatCount = Math.max(meta.min_seats, Math.min(meta.max_seats, meta.max_seats));
      const initTick = host.init(seatCount, localSeat);
      if (initTick && initTick.ok === false) {
        throw new Error(initTick.message || initTick.error || "Cartridge init failed.");
      }
      const tick = host.render();
      if (tick && tick.ok === false) {
        throw new Error(tick.message || tick.error || "Cartridge render failed.");
      }
      this._tabletopHost = host;
      this.state.tabletopActiveCartridgeId = meta.id;
      this.state.tabletopLoadedReport = verified;
      this.state.tabletopSfxCount = tick?.sfxQueue?.length ?? 0;

      if (chId && !this.state.demoMode && typeof this.api?.openTable === "function") {
        try {
          const opened = await this.api.openTable(chId, tid, {
            cartridge_id: meta.id,
            cartridge_sha384: verified.archiveSha384,
            max_seats: meta.max_seats,
          });
          if (opened?.table) {
            this._upsertTableSession(chId, opened.table);
          }
        } catch (openErr) {
          if (openErr?.status === 409) {
            await this.refreshChannelTables(chId);
          } else {
            this.state.tabletopError = formatFederationError(
              openErr,
              "Cartridge loaded locally; failed to open server table session.",
            );
          }
        }
      } else if (chId) {
        this._upsertTableSession(chId, {
          table_id: tid,
          table_epoch: 1,
          cartridge_id: meta.id,
          cartridge_sha384: verified.archiveSha384,
          max_seats: meta.max_seats,
          host_user_id: this.state.user?.id ?? null,
          seats: Object.create(null),
          seq: -1,
          open: true,
        });
      }

      this.state.tabletopLoading = false;
      this.render(
        RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
      );
      this._renderTabletopCanvas();
      return true;
    } catch (err) {
      this.state.tabletopLoading = false;
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
  },

  async seatTableAction(
    channelId,
    tableId,
    action,
    seatIndex = null,
  ) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? this.state.tabletopActiveTableId ?? DEFAULT_TABLE_ID).trim();
    const normalizedAction = String(action ?? "").trim().toLowerCase();
    if (!chId || !tid || (normalizedAction !== "join" && normalizedAction !== "leave")) {
      return false;
    }
    this.state.tabletopError = "";
    if (!this.state.demoMode && typeof this.api?.seatTable === "function") {
      try {
        const res = await this.api.seatTable(chId, tid, {
          action: normalizedAction,
          seat_index: seatIndex,
        });
        if (res?.table) {
          this._upsertTableSession(chId, res.table);
        }
      } catch (err) {
        this.state.tabletopError = formatFederationError(err, `Failed to ${normalizedAction} seat.`);
        if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
        return false;
      }
    } else {
      const existing = this._getTableSession(chId, tid);
      if (existing) {
        const nextSeats = toNullProtoMap(existing.seats);
        const myUid = String(this.state.user?.id ?? "local-user").trim().toLowerCase();
        if (normalizedAction === "join" && Number.isInteger(seatIndex)) {
          for (const k of Object.keys(nextSeats)) {
            if (nextSeats[k] === myUid) delete nextSeats[k];
          }
          nextSeats[String(seatIndex)] = myUid;
        } else if (normalizedAction === "leave") {
          for (const k of Object.keys(nextSeats)) {
            if (nextSeats[k] === myUid || (Number.isInteger(seatIndex) && k === String(seatIndex))) {
              delete nextSeats[k];
            }
          }
        }
        this._upsertTableSession(chId, { ...existing, seats: nextSeats });
      }
    }
    if (normalizedAction === "leave") {
      this._clearTabletopPrivateSlice(chId, tid);
      this.state.tabletopSecretPeek = false;
    }
    this.render(
      RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  },

  async closeActiveTable(
    channelId = this.state.activeChannelId,
    tableId = this.state.tabletopActiveTableId,
  ) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid) return false;
    if (!this.state.demoMode && typeof this.api?.closeTable === "function") {
      try {
        const res = await this.api.closeTable(chId, tid);
        if (res?.table) {
          this._upsertTableSession(chId, res.table);
        } else {
          this._upsertTableSession(chId, { table_id: tid, open: false });
        }
      } catch (err) {
        this.state.tabletopError = formatFederationError(err, "Failed to close table.");
        if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
        return false;
      }
    } else {
      this._upsertTableSession(chId, { table_id: tid, open: false });
    }
    this._resetTabletopRuntime();
    this.render(
      RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  },

  toggleTabletopSecretPeek(nextValue = null) {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const tid = String(this.state.tabletopActiveTableId ?? "").trim();
    const mySeat = this._getMyTableSeat(chId, tid);
    const target = nextValue === null ? !this.state.tabletopSecretPeek : Boolean(nextValue);

    if (!target) {
      // Strictly clear private slice bytes when Secret Hand Peek is toggled off.
      this.state.tabletopSecretPeek = false;
      this._clearTabletopPrivateSlice();
    } else if (mySeat === null || !this._tabletopHost?.loaded) {
      // Spectators and unloaded hosts cannot peek private seat slices.
      this.state.tabletopSecretPeek = false;
      this.state.tabletopSliceStatus = mySeat === null
        ? "Join a seat to peek private slices."
        : "Load a cartridge to view private slices.";
    } else {
      this.state.tabletopSecretPeek = true;
      const key = tableSliceKey(chId, tid);
      const cached =
        this.state.tabletopPrivateSliceByTable &&
        Object.hasOwn(this.state.tabletopPrivateSliceByTable, key)
          ? this.state.tabletopPrivateSliceByTable[key]
          : null;
      if (cached) {
        // Fail closed: never encode raw wrapped_slice_b64 ciphertext into host.setPrivateSlice().
        this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
        void this._decryptAndLoadTabletopSlice(chId, tid, cached);
      } else {
        this.state.tabletopSliceStatus = "No private slice received yet for this seat.";
      }
    }
    if (this.state.modal === "tabletop") {
      this.render(RENDER_REGIONS.MODAL);
    }
    return this.state.tabletopSecretPeek;
  },

  bridgeBattlemapRollDice(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim();
    if (!chId) return null;
    try {
      const event = rollDice({ count: 1, sides: 20, modifier: 0 });
      this.state.tabletopError = "";
      return this.applyChannelToyEvent(chId, event, { appendMessage: true });
    } catch (err) {
      const msg = err?.message || "Failed to roll battlemap dice.";
      this.state.tabletopError = msg;
      this.setNotice("warning", msg);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
  },

  bridgeBattlemapNextTurn(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim();
    if (!chId) return null;
    try {
      const tracker = this.getChannelToys(chId).turnTracker;
      const event = buildAdvanceTurnEvent(tracker);
      this.state.tabletopError = "";
      return this.applyChannelToyEvent(chId, event, { appendMessage: true });
    } catch (err) {
      const msg = err?.message || "Failed to advance battlemap turn.";
      this.state.tabletopError = msg;
      this.setNotice("warning", msg);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
  },

  exportTabletopCanvasPng(canvas = this._tabletopCanvas) {
    if (!canvas || typeof canvas.toDataURL !== "function") {
      const msg = "No active canvas to export.";
      this.state.tabletopError = msg;
      this.state.tabletopNotice = "";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: false, error: msg };
    }
    try {
      const dataUrl = canvas.toDataURL("image/png");
      const filename = `${this.state.tabletopActiveCartridgeId || "pixel_coaster"}.png`;
      this.state.tabletopLastExportUrl = dataUrl;
      this.state.tabletopError = "";
      this.state.tabletopNotice = `Exported ${filename}`;
      if (typeof document !== "undefined" && typeof document.createElement === "function") {
        const link = el("a", { href: dataUrl, download: filename });
        if (typeof link.click === "function") {
          link.click();
        }
      }
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: true, dataUrl, filename };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.state.tabletopError = msg || "Failed to export PNG.";
      this.state.tabletopNotice = "";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: false, error: this.state.tabletopError };
    }
  },

  _renderTabletopCanvas() {
    const canvas = this._tabletopCanvas;
    const host = this._tabletopHost;
    if (!canvas || !host || !host.loaded || typeof canvas.getContext !== "function") return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const palette = resolveThemePalette();
    host.renderToCanvas2d(ctx, palette, canvas.width, canvas.height);
  },

  handleTabletopCanvasPointerDown(event) {
    const canvas = this._tabletopCanvas;
    const host = this._tabletopHost;
    if (!canvas || !host || !host.loaded) return null;
    const rect = canvas.getBoundingClientRect?.() ?? { left: 0, top: 0, width: canvas.width, height: canvas.height };
    const relX = Number(event?.clientX ?? 0) - rect.left;
    const relY = Number(event?.clientY ?? 0) - rect.top;
    const scaleX = rect.width > 0 ? canvas.width / rect.width : 1;
    const scaleY = rect.height > 0 ? canvas.height / rect.height : 1;
    const x = Math.max(0, Math.min(canvas.width - 1, Math.floor(relX * scaleX)));
    const y = Math.max(0, Math.min(canvas.height - 1, Math.floor(relY * scaleY)));
    const mySeat = this._getMyTableSeat(this.state.activeChannelId, this.state.tabletopActiveTableId);
    const localSeat = mySeat ?? 0;
    let tick;
    try {
      tick = host.onInput({ action: "click", type: "click", x, y, seat: localSeat });
    } catch (err) {
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
    if (!tick?.ok) {
      this.state.tabletopError = tick?.message || tick?.error || "Cartridge input failed.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return tick ?? null;
    }
    this.state.tabletopError = "";
    this.state.tabletopSfxCount = tick.sfxQueue?.length ?? 0;
    if (tick.emittedState instanceof Uint8Array) {
      this.state.tabletopLastEmittedState = tick.emittedState;
      if (typeof this.onTabletopStateEmitted === "function") {
        try {
          this.onTabletopStateEmitted(tick.emittedState, {
            channelId: this.state.activeChannelId,
            tableId: this.state.tabletopActiveTableId,
            cartridgeId: this.state.tabletopActiveCartridgeId,
          });
        } catch (err) {
          this.state.tabletopError = err instanceof Error ? err.message : String(err);
        }
      }
    }
    try {
      const renderTick = host.render();
      if (renderTick && renderTick.ok === false) {
        this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
      }
      this._renderTabletopCanvas();
    } catch (err) {
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
    }
    if (this.state.tabletopError && this.state.modal === "tabletop") {
      this.render(RENDER_REGIONS.MODAL);
    }
    return tick;
  },

  renderTabletopModal(close) {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const tableId = this.state.tabletopActiveTableId || DEFAULT_TABLE_ID;
    const openTables = this._getChannelTables(chId);
    const session = this._getTableSession(chId, tableId);
    const mySeat = this._getMyTableSeat(chId, tableId);
    const isSpectator = mySeat === null;
    const activeCartId = this.state.tabletopActiveCartridgeId || session?.cartridge_id || null;
    const activeMeta = getCartridgeMeta(activeCartId) ?? FIRST_PARTY_CARTRIDGES[0];
    const rngStatus = session?.rng_status ?? this.state.tabletopRngStatus ?? "idle";
    const maxSeats = session?.max_seats ?? TABLE_MAX_SEATS;
    const hostLoaded = Boolean(this._tabletopHost?.loaded);
    const signerVerified1p =
      this.state.tabletopLoadedReport?.signature?.signer_fp_sha384 ===
      FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384;
    const seqLabel = session && session.seq >= 0 ? `Seq ${session.seq}` : "Seq —";
    const sliceKey = tableSliceKey(chId, tableId);
    const cachedSlice =
      this.state.tabletopPrivateSliceByTable &&
      Object.hasOwn(this.state.tabletopPrivateSliceByTable, sliceKey)
        ? this.state.tabletopPrivateSliceByTable[sliceKey]
        : null;

    const canvas = el("canvas", {
      className: "tabletop-canvas",
      width: String(activeMeta.canvas_width),
      height: String(activeMeta.canvas_height),
      "aria-label": `${activeMeta.name} canvas`,
      onPointerDown: (e) => this.handleTabletopCanvasPointerDown(e),
    });
    this._tabletopCanvas = canvas;

    const seatButtons = [];
    for (let i = 0; i < TABLE_MAX_SEATS; i += 1) {
      const seatKey = String(i);
      const occupantUid =
        session?.seats && Object.hasOwn(session.seats, seatKey) ? session.seats[seatKey] : null;
      const isMine = mySeat === i;
      const withinLimit = i < maxSeats;
      const statusText = isMine
        ? "You (leave)"
        : occupantUid
          ? this._resolveDisplayName(occupantUid)
          : withinLimit
            ? "Join"
            : "Closed";
      seatButtons.push(
        el(
          "button",
          {
            type: "button",
            className: isMine
              ? "tabletop-seat-btn mine"
              : occupantUid
                ? "tabletop-seat-btn occupied"
                : "tabletop-seat-btn",
            disabled: !session || !withinLimit || (Boolean(occupantUid) && !isMine),
            onClick: () => {
              void this.seatTableAction(chId, tableId, isMine ? "leave" : "join", i);
            },
          },
          [
            el("span", {}, [`Seat ${i + 1}`]),
            el("span", { className: "tabletop-seat-sub" }, [statusText]),
          ],
        ),
      );
    }

    const peekDisabled = isSpectator || !hostLoaded;
    const isBattlemapActive = activeCartId === "hearth_battlemap";
    const secretBoxText = this.state.tabletopPrivateSliceBytes
      ? `Private slice loaded (${this.state.tabletopPrivateSliceBytes.byteLength} B · seat ${cachedSlice?.seat_index ?? mySeat ?? 0}).`
      : this.state.tabletopSliceStatus ||
        (cachedSlice
          ? "Encrypted slice awaiting local decryption"
          : "No private slice received yet for this seat.");

    return [
      el("div", { className: "tabletop-status-bar" }, [
        el("div", { className: "tabletop-badge-group" }, [
          el("span", { className: "badge" }, [`Table: ${tableId}`]),
          session
            ? el("span", { className: "badge" }, [`Epoch ${session.table_epoch} · ${seqLabel}`])
            : el("span", { className: "badge" }, ["No table open"]),
          isSpectator
            ? el("span", { className: "badge tabletop-spectator" }, ["Spectator"])
            : el("span", { className: "badge tabletop-seated" }, [`Seated: Seat ${mySeat + 1}`]),
          el("span", { className: `badge tabletop-rng tabletop-rng-${rngStatus}` }, [
            formatRngStatusLabel(rngStatus),
          ]),
          signerVerified1p
            ? el("span", { className: "badge tabletop-signer-verified" }, ["Signer: Verified 1P"])
            : null,
        ]),
        el("div", { className: "row-inline" }, [
          openTables.length > 1
            ? el(
                "select",
                {
                  "aria-label": "Select open table",
                  onChange: (e) => {
                    this.state.tabletopActiveTableId = e.target.value;
                    this._clearTabletopPrivateSlice();
                    this.state.tabletopSecretPeek = false;
                    this.render(RENDER_REGIONS.MODAL);
                  },
                },
                openTables.map((t) =>
                  el(
                    "option",
                    { value: t.table_id, selected: t.table_id === tableId },
                    [t.table_id],
                  ),
                ),
              )
            : null,
          session
            ? el(
                "button",
                {
                  type: "button",
                  className: "danger compact-btn",
                  onClick: () => void this.closeActiveTable(chId, tableId),
                },
                ["Close Table"],
              )
            : null,
        ]),
      ]),
      this.state.tabletopError
        ? el("div", { className: "banner warning", role: "alert" }, [this.state.tabletopError])
        : null,
      this.state.tabletopNotice
        ? el("div", { className: "banner success", role: "status" }, [this.state.tabletopNotice])
        : null,
      el("div", { className: "section-label" }, ["Tavern Table Games (Signed First-Party WASM)"]),
      el(
        "div",
        { className: "tabletop-launcher-grid" },
        FIRST_PARTY_CARTRIDGES.map((cart) =>
          el(
            "button",
            {
              type: "button",
              className:
                this.state.tabletopActiveCartridgeId === cart.id
                  ? "tabletop-cartridge-btn active"
                  : "tabletop-cartridge-btn",
              disabled: this.state.tabletopLoading,
              onClick: () => {
                void this.launchTabletopCartridge(cart.id, { channelId: chId, tableId });
              },
            },
            [
              el("span", { className: "tabletop-cartridge-title" }, [cart.name]),
              el("span", { className: "tabletop-cartridge-meta" }, [
                `${cart.min_seats}–${cart.max_seats} seats · ${cart.canvas_width}×${cart.canvas_height}`,
              ]),
            ],
          ),
        ),
      ),
      el("div", { className: "tabletop-stage" }, [
        this.state.tabletopLoading
          ? el("div", { className: "muted" }, ["Verifying PQ signature & loading cartridge..."])
          : null,
        canvas,
        el("div", { className: "tabletop-controls-row" }, [
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: this.state.tabletopSecretPeek ? "primary compact-btn" : "ghost compact-btn",
                "aria-pressed": String(this.state.tabletopSecretPeek),
                disabled: peekDisabled,
                title: "Hidden by default to protect against shoulder-surfing and screen shares. Clears decrypted bytes immediately when hidden.",
                onClick: () => this.toggleTabletopSecretPeek(),
              },
              [this.state.tabletopSecretPeek ? "Hide Secret Hand" : "Secret Hand Peek"],
            ),
            isBattlemapActive
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "ghost compact-btn",
                    onClick: () => this.bridgeBattlemapRollDice(chId),
                  },
                  ["Roll Dice"],
                )
              : null,
            isBattlemapActive
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "ghost compact-btn",
                    onClick: () => this.bridgeBattlemapNextTurn(chId),
                  },
                  ["Next Turn"],
                )
              : null,
          ]),
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "ghost compact-btn",
                disabled: !hostLoaded,
                onClick: () => this.exportTabletopCanvasPng(canvas),
              },
              ["Export PNG"],
            ),
            el("button", { type: "button", className: "ghost compact-btn", onClick: close }, ["Close"]),
          ]),
        ]),
        this.state.tabletopSecretPeek
          ? el("div", { className: "tabletop-secret-box", role: "region", "aria-label": "Secret Hand" }, [
              secretBoxText,
            ])
          : null,
      ]),
      el("div", { className: "section-label" }, ["Seats (1–8)"]),
      el("div", { className: "tabletop-seats-grid" }, seatButtons),
    ];
  },
};
