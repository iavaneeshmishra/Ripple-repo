'use strict';
/**
 * In-memory simulation of the routing algorithm from PROTOCOL.md §4.
 * MeshRouter is transport-agnostic; MeshNode wires routers together with fake
 * links whose delivery is queued so we can step the network deterministically.
 */
const crypto = require('crypto');
const R = require('./ripple');

class MeshRouter {
  /**
   * @param {object} identity      from R.generateIdentity()
   * @param {string} displayName
   * @param {object} delegate      { deliver(msg), ack(messageId), send(link, bytes), links(): Link[] }
   */
  constructor(identity, displayName, delegate) {
    this.identity = identity;
    this.selfId = identity.nodeId;
    this.displayName = displayName;
    this.delegate = delegate;
    this.peers = new Map();       // hex(nodeId) -> { publicKey, publicKeyWire, name, lastSeen, hops }
    this.seen = new Map();        // hex(messageId) -> firstSeenAt
    this.relayStore = new Map();  // hex(messageId) -> { packet, expiresAt, deliveredTo:Set<hexNodeId> }
    this.maxSeen = 5000; this.maxRelay = 500;
    this.futureSkewMs = R.MAX_FUTURE_SKEW_MS;
    this.relayRetentionMs = R.RELAY_RETENTION_MS; // store-and-forward window (72 h)
    this.batteryProfile = R.BatteryProfile.BALANCED;
    this.inboundRate = null;                       // RateLimiter per inbound broadcast source once enabled
    this.inboundRateCfg = null;                    // { max, windowMs }
  }

  /** @returns {number} the new battery profile code */
  setBatteryProfile(code) {
    if (!Number.isInteger(code) || code < R.BatteryProfile.PERFORMANCE || code > R.BatteryProfile.POWER_SAVER) throw new Error('bad battery profile');
    this.batteryProfile = code;
    return code;
  }

  /** Cap how many broadcast/SOS packets a single source may push through this node per window. */
  setInboundRateLimit(max, windowMs) {
    this.inboundRateCfg = { max, windowMs };
    this.inboundRate = new Map();
  }

  /**
   * Delivery report for an SOS beacon. `location` is null unless the sender opted in.
   * @typedef {object} SosBeacon
   */

  // ---- outbound -----------------------------------------------------------

  announcePacket() {
    return R.buildPacket(this.identity, { type: R.PacketType.ANNOUNCE, payload: R.encodeAnnounce(this.identity, this.displayName) });
  }

  originate(packet) {
    this._markSeen(packet);
    this._store(packet, null);
    this._broadcast(packet, null);
    return packet.messageId;
  }

  sendBroadcastText(text) {
    return this.originate(R.buildPacket(this.identity, { type: R.PacketType.MESSAGE, payload: Buffer.from(text, 'utf8') }));
  }

  sendDirectText(destination, text) {
    const peer = this.peers.get(destination.toString('hex'));
    if (!peer) throw new Error('unknown peer; no public key');
    const plaintext = Buffer.from(text, 'utf8');
    if (plaintext.length > R.MAX_PAYLOAD - (65 + 12 + 16)) throw new Error('payload too large');
    const messageId = crypto.randomBytes(16);
    const payload = R.eciesEncrypt({ recipientWire: peer.publicKeyWire, messageId, source: this.selfId, destination, plaintext });
    return this.originate(R.buildPacket(this.identity, { type: R.PacketType.MESSAGE, flags: R.Flags.ENCRYPTED, messageId, destination, payload }));
  }

  /**
   * Originate an SOS beacon. `location` is sent only when the operator opted in to
   * sharing GPS ({latE7, lngE7, accuracyMeters}); otherwise no location leaves the device.
   * @param {string} text
   * @param {{latE7:number,lngE7:number,accuracyMeters:number}|null} [location]
   */
  sendSosBeacon(text, location = null) {
    const payload = R.encodeSos({ text, location });
    return this.originate(R.buildPacket(this.identity, { type: R.PacketType.SOS, payload }));
  }

  // ---- battery / flood helpers --------------------------------------------

  /** ANNOUNCEs and SOS beacons are always relayed (safety/liveness); chat is not in power-saver. */
  _critical(p) { return p.type === R.PacketType.SOS || p.type === R.PacketType.ANNOUNCE; }

  /** Enforce the per-source broadcast budget when configured. */
  _rateAllows(p) {
    if (!this.inboundRateCfg) return true;
    if (p.type !== R.PacketType.MESSAGE && p.type !== R.PacketType.SOS) return true;
    if (!p.destination.equals(R.BROADCAST_ID)) return true; // direct E2E is never flood-gated
    const key = p.source.toString('hex');
    let lim = this.inboundRate.get(key);
    if (!lim) { lim = new R.RateLimiter(this.inboundRateCfg.max, this.inboundRateCfg.windowMs); this.inboundRate.set(key, lim); }
    return lim.allow();
  }

  // ---- link lifecycle -----------------------------------------------------

  onLinkReady(link) {
    this.delegate.send(link, R.encode(this.announcePacket()));
  }

  /** Called once we know which node is on the other end of a link. */
  _onLinkIdentified(link, peerHex) {
    // Duplicate-link suppression: keep the older link, larger id closes the newer.
    for (const other of this.delegate.links()) {
      if (other !== link && other.peerHex === peerHex) {
        if (Buffer.compare(this.selfId, Buffer.from(peerHex, 'hex')) > 0) { link.close(); return; }
      }
    }
    // Store-and-forward replay only for entries whose fixed deadline is still live.
    // deliveredTo is keyed by link (not by peer): a link misidentified via a
    // replayed ANNOUNCE (ttl is unsigned, so hops can be spoofed) must not mark
    // the real peer as delivered and starve it of its queued messages.
    const peerId = Buffer.from(peerHex, 'hex');
    const now = Date.now();
    for (const entry of this.relayStore.values()) {
      if (entry.expiresAt <= now || entry.deliveredTo.has(link)) continue;
      const dest = entry.packet.destination;
      const isForPeer = dest.equals(peerId), isBroadcast = dest.equals(R.BROADCAST_ID);
      const unknownDest = !isBroadcast && !this.peers.has(dest.toString('hex'));
      if (isForPeer || isBroadcast || unknownDest) {
        entry.deliveredTo.add(link);
        this.delegate.send(link, R.encode(entry.packet));
      }
    }
  }

  // ---- inbound ------------------------------------------------------------

  onReceive(link, bytes, now = Date.now()) {
    let p; try { p = R.decode(bytes); } catch { return; }
    const timestamp = Number(p.timestamp);
    if (!Number.isSafeInteger(timestamp) || timestamp < 0 || timestamp > now + this.futureSkewMs) return;
    // Replay hardening: reject packets older than the past-skew bound (96 h).
    // Legitimate store-and-forward age is at most the 72 h relay retention plus
    // 24 h of sender clock error; anything older is a replay of a captured packet.
    if (timestamp <= now - R.MAX_PAST_SKEW_MS) return;
    if (p.type === R.PacketType.ACK && (p.destination.equals(R.BROADCAST_ID) || p.payload.length !== 16)) return;
    const idHex = p.messageId.toString('hex');
    this._pruneSeen(now);
    const relayEntry = this.relayStore.get(idHex);
    if (this.seen.has(idHex) || (relayEntry && relayEntry.expiresAt > now)) return;
    this._markSeen(p, now);
    if (!this._rateAllows(p)) return;   // per-source broadcast flood cap (when configured)

    if (p.type === R.PacketType.ANNOUNCE) {
      let ann; try { ann = R.decodeAnnounce(p.payload); } catch { return; }
      if (!R.nodeIdFromPublicKey(ann.publicKeyWire).equals(p.source)) return;
      const publicKey = R.publicKeyFromWire(ann.publicKeyWire);
      if (!R.verify(publicKey, R.encodeUnsigned(p), p.signature)) return;
      const srcHex = p.source.toString('hex');
      const prev = this.peers.get(srcHex);
      // v1 has no key rotation: the key for a node id never changes (the id is
      // SHA-256(key)[0:8]). An ANNOUNCE claiming a different key for a known id
      // is a truncated-hash collision or a poisoned peer table — refuse it and
      // keep the first-seen key (TOFU). Rotation (ROADMAP 2.2) must revisit this.
      if (prev && !prev.publicKeyWire.equals(ann.publicKeyWire)) { this._relay(p, link); return; }
      const hops = R.MAX_TTL - p.ttl + 1;
      // Record the latest observed hop count, not the minimum: min() would let
      // a single spoofed hops=1 claim (ttl is unsigned) pin the peer as a direct
      // neighbour forever, even after it moves away.
      this.peers.set(srcHex, { publicKey, publicKeyWire: ann.publicKeyWire, name: ann.name, lastSeen: now, hops });
      if (!link.peerHex && hops === 1) { link.peerHex = srcHex; this._onLinkIdentified(link, srcHex); }
      this._relay(p, link);
      return;
    }

    const forMe = p.destination.equals(this.selfId);
    const broadcast = p.destination.equals(R.BROADCAST_ID);

    if (p.type === R.PacketType.SOS) {
      if (!broadcast) { this._relay(p, link); return; }
      const peer = this.peers.get(p.source.toString('hex'));
      const verified = !!peer && R.verify(peer.publicKey, R.encodeUnsigned(p), p.signature);
      if (peer && !verified) return;            // known peer, bad signature: forged
      let sos; try { sos = R.decodeSos(p.payload); } catch { this._relay(p, link); return; }
      if (this.delegate.sos) this.delegate.sos({
        from: p.source, fromName: peer?.name, verified, broadcast: true,
        text: sos.text, location: sos.location, timestamp: p.timestamp, messageId: p.messageId,
      });
      this._relay(p, link);                     // beacons always flood onward
      return;
    }

    if (forMe || broadcast) {
      const peer = this.peers.get(p.source.toString('hex'));
      const verified = !!peer && R.verify(peer.publicKey, R.encodeUnsigned(p), p.signature);
      if (peer && !verified) return;            // known peer, bad signature: forged
      if (forMe && !peer) { this._relay(p, link); return; } // can't verify/decrypt yet
      if (p.type === R.PacketType.MESSAGE) {
        let text;
        if (p.flags & R.Flags.ENCRYPTED) {
          try { text = R.eciesDecrypt({ recipientIdentity: this.identity, messageId: p.messageId, source: p.source, destination: p.destination, payload: p.payload }).toString('utf8'); }
          catch { return; }
        } else text = p.payload.toString('utf8');
        this.delegate.deliver({ messageId: p.messageId, from: p.source, fromName: peer?.name, text, verified, broadcast, timestamp: p.timestamp });
        if (forMe) this.originate(R.buildPacket(this.identity, { type: R.PacketType.ACK, destination: p.source, payload: p.messageId }));
      } else if (p.type === R.PacketType.ACK && forMe && this._isExpectedAck(p, now)) {
        this.delegate.ack(p.payload);
      }
    }
    if (!forMe) this._relay(p, link);
  }

  // ---- internals ----------------------------------------------------------

  _isExpectedAck(ack, now) {
    const original = this.relayStore.get(ack.payload.toString('hex'));
    if (!original || original.expiresAt <= now) return false;
    const message = original.packet;
    return message.type === R.PacketType.MESSAGE &&
      (message.flags & R.Flags.ENCRYPTED) !== 0 &&
      message.source.equals(this.selfId) &&
      !message.destination.equals(R.BROADCAST_ID) &&
      message.destination.equals(ack.source);
  }

  _relay(p, fromLink) {
    if (p.ttl <= 1) return;
    if (this.batteryProfile === R.BatteryProfile.POWER_SAVER && !this._critical(p)) return; // leaf: don't burn battery forwarding chat
    const relayed = { ...p, ttl: p.ttl - 1 };
    this._store(relayed, fromLink);
    this._broadcast(relayed, fromLink);
  }

  _broadcast(p, exceptLink) {
    const bytes = R.encode(p);
    const idHex = p.messageId.toString('hex');
    for (const link of this.delegate.links()) {
      if (link === exceptLink) continue;
      this.relayStore.get(idHex)?.deliveredTo.add(link);
      this.delegate.send(link, bytes);
    }
  }

  _store(p, fromLink) {
    if (p.type === R.PacketType.ANNOUNCE) return; // announces are refreshed per link, never replayed
    const deliveredTo = new Set();
    if (fromLink) deliveredTo.add(fromLink);
    this.relayStore.set(p.messageId.toString('hex'), { packet: p, expiresAt: Date.now() + this.relayRetentionMs, deliveredTo });
    while (this.relayStore.size > this.maxRelay) this.relayStore.delete(this.relayStore.keys().next().value);
  }

  _pruneSeen(now) {
    for (const [id, firstSeenAt] of this.seen) {
      if (now >= firstSeenAt && now - firstSeenAt >= R.SEEN_TTL_MS) this.seen.delete(id);
    }
  }

  _markSeen(p, now = Date.now()) {
    this._pruneSeen(now);
    this.seen.set(p.messageId.toString('hex'), now);
    while (this.seen.size > this.maxSeen) this.seen.delete(this.seen.keys().next().value);
  }
}

// ---------------------------------------------------------------------------
// Fake network

class FakeLink {
  constructor(owner, remoteNode) { this.owner = owner; this.remote = remoteNode; this.peerHex = null; this.open = true; }
  close() { MeshNode.unlink(this.owner, this.remote); }
}

class MeshNode {
  static queue = [];
  constructor(name) {
    this.name = name; this.inbox = []; this.acks = []; this.sosInbox = []; this._links = [];
    this.router = new MeshRouter(R.generateIdentity(), name, {
      deliver: (m) => this.inbox.push(m),
      ack: (id) => this.acks.push(id),
      sos: (b) => this.sosInbox.push(b),
      send: (link, bytes) => { if (link.open) MeshNode.queue.push({ link, bytes }); },
      links: () => this._links,
    });
  }
  sendBroadcast(t) { return this.router.sendBroadcastText(t); }
  sendDirect(dest, t) { return this.router.sendDirectText(dest, t); }
  sendSos(text, location) { return this.router.sendSosBeacon(text, location); }

  static link(a, b) {
    const la = new FakeLink(a, b), lb = new FakeLink(b, a);
    la.twin = lb; lb.twin = la;
    a._links.push(la); b._links.push(lb);
    a.router.onLinkReady(la); b.router.onLinkReady(lb);
  }
  static unlink(a, b) {
    for (const n of [a, b]) for (const l of n._links.filter((l) => l.remote === (n === a ? b : a))) { l.open = false; n._links.splice(n._links.indexOf(l), 1); }
  }
  /** Deliver queued frames until the network is quiet. */
  static settle() {
    let guard = 100000;
    while (MeshNode.queue.length && guard--) {
      const { link, bytes } = MeshNode.queue.shift();
      if (!link.open || !link.twin.open) continue;
      link.remote.router.onReceive(link.twin, bytes);
    }
    if (guard <= 0) throw new Error('network did not settle');
  }
}

module.exports = { MeshRouter, MeshNode };
