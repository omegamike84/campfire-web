/**
 * Optional SFrame E2EE LiveKit adapter for audio-only campfire & 2D video calls.
 * Falls back gracefully when the optional `livekit-client` bundle is not loaded.
 */

export class LiveKitAdapter {
  constructor({ onState = () => {}, livekitGlobal = null } = {}) {
    this._onState = onState;
    this._livekit = livekitGlobal;
    this._room = null;
    this._state = {
      connected: false,
      mode: null, // "audio" | "video"
      channelId: null,
      roomName: null,
      muted: false,
      cameraEnabled: false,
      participants: [],
      e2eeActive: false,
    };
  }

  _resolveSdk() {
    return this._livekit ?? globalThis.LivekitClient ?? globalThis.livekitClient ?? null;
  }

  isAvailable() {
    const sdk = this._resolveSdk();
    return Boolean(sdk && typeof sdk.Room === "function");
  }

  getState() {
    return { ...this._state, participants: [...this._state.participants] };
  }

  async join({ channelId, livekitUrl, token, roomName, mode = "audio", sframeKeyBytes = null, worker = null } = {}) {
    const sdk = this._resolveSdk();
    if (!sdk || typeof sdk.Room !== "function") {
      return {
        ok: false,
        reason: "livekit_client_unavailable",
        message: "LiveKit media SDK is not bundled in this lite build. Audio/video calls require the optional livekit-client module.",
      };
    }

    // Fail closed if SFrame E2EE is unavailable when joining a call.
    if (!sframeKeyBytes || !(sframeKeyBytes instanceof Uint8Array) || sframeKeyBytes.byteLength !== 32) {
      return {
        ok: false,
        reason: "sframe_key_required",
        message: "A 32-byte SFrame media encryption key (MEK) is required before joining an E2EE call.",
      };
    }
    if (typeof sdk.ExternalE2EEKeyProvider !== "function") {
      return {
        ok: false,
        reason: "sframe_unsupported",
        message: "Browser/SDK lacks SFrame E2EE support; refusing unencrypted media call.",
      };
    }

    const keyProvider = new sdk.ExternalE2EEKeyProvider();
    await keyProvider.setKey(sframeKeyBytes);
    const e2eeOptions = { keyProvider };
    if (worker) {
      e2eeOptions.worker = worker;
    } else if (typeof sdk.createE2EEWorker === "function") {
      e2eeOptions.worker = sdk.createE2EEWorker();
    }
    const room = new sdk.Room({
      e2ee: e2eeOptions,
      adaptiveStream: mode === "video",
      dynacast: mode === "video",
    });

    if (typeof room.setE2EEEnabled !== "function") {
      return {
        ok: false,
        reason: "sframe_unsupported",
        message: "LiveKit Room lacks setE2EEEnabled(); refusing unencrypted media call.",
      };
    }

    const syncParticipants = () => {
      const list = [];
      if (room.localParticipant) {
        list.push({ id: room.localParticipant.identity || "local", local: true });
      }
      if (room.remoteParticipants?.forEach) {
        room.remoteParticipants.forEach((p) => {
          list.push({ id: p.identity || "peer", local: false });
        });
      }
      this._state.participants = list;
      this._onState(this.getState());
    };

    room.on?.("participantConnected", syncParticipants);
    room.on?.("participantDisconnected", syncParticipants);

    // Fail closed: enable and verify SFrame E2EE BEFORE connecting to the room.
    try {
      const enabled = await room.setE2EEEnabled(true);
      if (enabled === false || room.isE2EEEnabled !== true) {
        return {
          ok: false,
          reason: "sframe_enable_failed",
          message: "Failed to enable SFrame E2EE before connecting; refusing unencrypted media call.",
        };
      }
    } catch (err) {
      return {
        ok: false,
        reason: "sframe_enable_failed",
        message: err?.message || "Failed to enable SFrame E2EE before connecting; refusing unencrypted media call.",
      };
    }

    await room.connect(livekitUrl, token);
    if (room.isE2EEEnabled !== true) {
      try {
        await room.disconnect?.();
      } catch {
        // Ignore disconnect errors.
      }
      return {
        ok: false,
        reason: "sframe_not_active",
        message: "SFrame E2EE is not active after connecting; disconnected to prevent unencrypted media.",
      };
    }

    await room.localParticipant?.setMicrophoneEnabled?.(true);
    if (mode === "video") {
      await room.localParticipant?.setCameraEnabled?.(true);
    }

    this._room = room;
    this._state = {
      connected: true,
      mode,
      channelId,
      roomName,
      muted: false,
      cameraEnabled: mode === "video",
      participants: this._state.participants,
      e2eeActive: true,
    };
    syncParticipants();
    return { ok: true, state: this.getState() };
  }

  async toggleMute() {
    if (!this._room) return this.getState();
    const nextMuted = !this._state.muted;
    await this._room.localParticipant?.setMicrophoneEnabled?.(!nextMuted);
    this._state.muted = nextMuted;
    this._onState(this.getState());
    return this.getState();
  }

  async toggleCamera() {
    if (!this._room || this._state.mode !== "video") return this.getState();
    const nextCam = !this._state.cameraEnabled;
    await this._room.localParticipant?.setCameraEnabled?.(nextCam);
    this._state.cameraEnabled = nextCam;
    this._onState(this.getState());
    return this.getState();
  }

  async leave() {
    if (this._room) {
      try {
        await this._room.disconnect();
      } catch {
        // Ignore disconnect errors.
      }
      this._room = null;
    }
    this._state = {
      connected: false,
      mode: null,
      channelId: null,
      roomName: null,
      muted: false,
      cameraEnabled: false,
      participants: [],
      e2eeActive: false,
    };
    this._onState(this.getState());
    return this.getState();
  }
}
