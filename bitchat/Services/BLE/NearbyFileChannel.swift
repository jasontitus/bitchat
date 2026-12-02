// SPDX-License-Identifier: Unlicense
import BitFoundation
import Foundation

/// Ephemeral control channel for a single mesh contact. Resolve the runtime's
/// transport on *each* use; panic, test runtimes and transport replacement
/// must not leave a previously bound BLEService able to deliver controls.
@MainActor
enum NearbyFileChannel {
    private static var resolveTransport: (@MainActor () -> Transport?)?
    fileprivate static var current: BLEService? { resolveTransport?() as? BLEService }

    static func bind(_ provider: @escaping @MainActor () -> Transport?) {
        resolveTransport = provider
    }

    /// Capture this full key at the start of an operation. Never use an
    /// eight-byte routing ID as the owner of a pending offer or transfer.
    static func authenticatedPeer(for peer: PeerID) -> PeerID? {
        guard let service = current else { return nil }
        return service.onEngine {
            guard let session = service.nearbyFileSession(for: peer),
                  service.isPeerReachable(session.shortID),
                  service.readLinkState({ $0.hasActiveLinks }) else { return nil }
            return PeerID(hexData: session.proof.noisePublicKey)
        }
    }

    static func isAvailable(to peer: PeerID) -> Bool {
        authenticatedPeer(for: peer) != nil
    }

    static func send(_ control: NearbyFileControl, to peer: PeerID) -> Bool {
        current?.sendNearbyFileControl(control, to: peer) ?? false
    }

    /// Admit the complete frame on a live BLE link authenticated to this peer.
    /// This is local admission, not a remote acknowledgment.
    static func sendDirect(_ control: NearbyFileControl, to peer: PeerID) -> Bool {
        current?.sendNearbyFileControl(control, to: peer, directOnly: true) ?? false
    }
}

extension NearbyFileControl {
    var requiresDirectLink: Bool {
        switch self {
        case .readChunk, .chunk: return true
        case .offer, .accepted, .received, .cancel: return false
        }
    }
}

extension BLEService {
    /// Engine-confined except through onEngine. Only the 0x21 observation from
    /// the established generation grants this capability; announces, cached
    /// favorites, previous handshakes and Nostr mappings never grant it.
    func nearbyFileSession(for peer: PeerID) -> (shortID: PeerID, proof: BLEAuthenticatedPeerStateObservation)? {
        onEngine {
            guard !isPanicSuspended,
                  peer.prefix == .empty || peer.prefix == .mesh || (peer.prefix == .noise && peer.isNoiseKeyHex),
                  peer.isShort || peer.isNoiseKeyHex else { return nil }
            let selectedKey = peer.noiseKey
            let shortID = selectedKey.map(PeerID.init(publicKey:)) ?? PeerID(str: peer.bare)
            let state = privateMediaSessions.policyInputs(for: shortID)
            guard let proof = state.authenticatedState, proof.capabilities.contains(.nearbyFileTransfer),
                  state.sessionGeneration == proof.sessionGeneration,
                  proof.fingerprint.hasPrefix(shortID.bare),
                  !identityManager.isBlocked(fingerprint: proof.fingerprint),
                  noiseService.sessionGeneration(for: shortID) == proof.sessionGeneration else { return nil }
            if let selectedKey {
                guard selectedKey == proof.noisePublicKey else { return nil }
            } else if identityManager.getCryptoIdentitiesByPeerIDPrefix(shortID).contains(where: { $0.publicKey != proof.noisePublicKey }) {
                // A short conversation is ambiguous if another stored identity
                // has the same routing prefix; don't assign it the live ticket.
                return nil
            }
            if let knownKey = peerRegistry.info(for: shortID)?.noisePublicKey, knownKey != proof.noisePublicKey { return nil }
            return (shortID, proof)
        }
    }

    func sendNearbyFileControl(_ control: NearbyFileControl, to peer: PeerID, directOnly: Bool = false) -> Bool {
        onEngine {
            let needsDirectLink = directOnly || control.requiresDirectLink
            guard let session = nearbyFileSession(for: peer),
                  needsDirectLink ? hasCurrentNoiseAuthenticatedLink(to: session.shortID) : isPeerReachable(session.shortID),
                  let data = try? control.encode() else { return false }
            let payload = NoisePayload(type: .nearbyFileControl, data: data).encode()
            guard var packet = try? makeEncryptedNoisePacket(payload, to: session.shortID,
                                                             nearbyFileGeneration: session.proof.sessionGeneration) else { return false }
            if needsDirectLink {
                // The fragmenter copies this TTL and recipient onto every
                // fragment; strict admission never falls back to mesh or spool.
                packet.ttl = 0
                return sendPacketDirected(packet, to: session.shortID, requireNoiseAuthenticatedPeerLink: true)
            }
            let routed = applyRouteIfAvailable(packet, to: session.shortID)
            let nextHop = routed.route?.first.flatMap(routingPeer(from:)) ?? session.shortID
            return sendPacketDirected(routed, to: nextHop, requireImmediateAdmission: true)
        }
    }

    func handleNearbyFileControl(_ control: NearbyFileControl, from sender: PeerID, generation: UUID) {
        guard let session = nearbyFileSession(for: sender), session.proof.sessionGeneration == generation else { return }
        let owner = PeerID(hexData: session.proof.noisePublicKey)
        notifyUI { [weak self] in
            // The authenticated peer is captured at decryption, not resolved
            // from a short ID later on a different session or runtime.
            guard let self, NearbyFileChannel.current === self,
                  self.nearbyFileSession(for: owner)?.proof.sessionGeneration == generation else { return }
            NearbyFileTransfers.shared.receive(control, from: owner)
        }
    }
}
