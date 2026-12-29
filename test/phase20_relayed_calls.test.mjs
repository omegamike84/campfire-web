import test from "node:test";
import assert from "node:assert/strict";
import { LiveKitAdapter, filterTurnOnlyIceServers } from "../src/livekit_adapter.js";

test("R3 web LiveKitAdapter relayOnly fails closed without TURN and forces relay rtcConfig", async () => {
  assert.deepEqual(filterTurnOnlyIceServers([{ urls: ["stun:s.example.test:3478"] }]), []);

  let roomOpts = null;
  let connectOpts = null;
  const sdk = {
    ExternalE2EEKeyProvider: class {
      async setKey() {}
    },
    Room: class {
      constructor(opts) {
        roomOpts = opts;
        this.isE2EEEnabled = true;
        this.localParticipant = {
          identity: "u1",
          setMicrophoneEnabled: async () => {},
          setCameraEnabled: async () => {},
        };
        this.remoteParticipants = new Map();
      }
      on() {}
      off() {}
      async setE2EEEnabled() {
        this.isE2EEEnabled = true;
        return true;
      }
      async connect(_url, _token, opts) {
        connectOpts = opts ?? null;
      }
      async disconnect() {}
    },
  };

  const adapter = new LiveKitAdapter({ livekitGlobal: sdk });
  const failRes = await adapter.join({
    channelId: "dm1",
    livekitUrl: "wss://alpha.example.test/api/v1/dms/dm1/call/ws-relay/r1",
    token: "lk-jwt",
    roomName: "dm-1",
    sframeKeyBytes: new Uint8Array(32).fill(9),
    relayOnly: true,
    relayIceServers: [{ urls: ["stun:s.example.test:3478"] }],
  });
  assert.equal(failRes.ok, false);
  assert.equal(failRes.reason, "relay_turn_required");
  assert.equal(roomOpts, null);

  const okRes = await adapter.join({
    channelId: "dm1",
    livekitUrl: "wss://alpha.example.test/api/v1/dms/dm1/call/ws-relay/r1",
    token: "lk-jwt",
    roomName: "dm-1",
    sframeKeyBytes: new Uint8Array(32).fill(9),
    relayOnly: true,
    relayIceServers: [
      { urls: ["stun:s.example.test:3478", "turns:t.example.test:5349"], username: "u", credential: "c" },
    ],
  });
  assert.equal(okRes.ok, true);
  const expectedRtc = {
    iceTransportPolicy: "relay",
    iceServers: [{ urls: ["turns:t.example.test:5349"], username: "u", credential: "c" }],
  };
  assert.deepEqual(roomOpts.rtcConfig, expectedRtc);
  assert.deepEqual(connectOpts.rtcConfig, expectedRtc);
  await adapter.leave();
});
