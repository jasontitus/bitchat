// SPDX-License-Identifier: Unlicense
import BitFoundation
import Combine
import Foundation
import LocalSwarmEngine

/// One ephemeral transfer per app, addressed to a full authenticated Noise key. The engine
/// only sees ciphertext. Its asynchronous teardown never owns a plaintext output or user URL.
@MainActor
final class NearbyFileTransfers: ObservableObject {
    static let shared = NearbyFileTransfers()
    enum Phase { case idle, preparing, offering, offered, connecting, receiving, readyToSave, completed, failed }
    @Published private(set) var phase: Phase = .idle
    @Published private(set) var peer: PeerID?
    @Published private(set) var filename = ""
    @Published private(set) var bytes: Int64 = 0
    @Published private(set) var progress = 0.0
    @Published private(set) var detail = ""
    @Published private(set) var receivedURL: URL?
    var onOffer: ((PeerID) -> Void)?

    private let base: URL
    private var directory: URL?
    private var engine: SwarmManager?
    private var offer: NearbyFileOffer?
    private var download: String?
    private var operation: UUID?
    private var work: Task<Void, Never>?
    private var watchdog: Task<Void, Never>?
    private var deadline = ContinuousClock.now
    private var accepted = false
    private var outgoing = false
    // Receiver pulls exactly one ciphertext chunk at a time. The next offset acknowledges it;
    // a lost request or reply repeats the same offset, never appending duplicate bytes.
    private var bluetoothFile: FileHandle?
    private var bluetoothOffset: Int64 = 0
    private var nextBluetoothRequest: ContinuousClock.Instant?
    private static let label = "Nearby file"
    init(temporaryDirectory: URL = FileManager.default.temporaryDirectory) {
        base = temporaryDirectory.appendingPathComponent("bitchat-nearby-files", isDirectory: true)
        // Remove any unsaved files left by process termination before offering another transfer.
        try? Self.remove(base)
    }

    func matches(_ selected: PeerID) -> Bool {
        guard let peer, selected.prefix == .empty || selected.prefix == .mesh || selected.prefix == .noise else { return false }
        if let key = selected.noiseKey { return peer.noiseKey == key }
        return selected.prefix != .noise && selected.isShort && peer.toShort().bare == selected.bare
    }

    private var available: Bool { phase == .idle || phase == .completed || phase == .failed }

    func send(_ url: URL, to selected: PeerID) {
        guard available else { return }
        reset()
        peer = selected
        guard let identity = NearbyFileChannel.authenticatedPeer(for: selected) else {
            fail("Reconnect to this person in a nearby private chat and try again."); return
        }
        peer = identity
        filename = url.lastPathComponent
        guard url.isFileURL, NearbyFileEnvelope.isSafeName(filename) else {
            fail("Choose a single file with a different name."); return
        }
        let id = UUID()
        operation = id
        outgoing = true
        phase = .preparing
        detail = "Preparing an encrypted copy…"
        let dir: URL
        do { dir = try makeDirectory() } catch { fail("Could not create temporary storage."); return }
        let cipher = dir.appendingPathComponent(NearbyFileEnvelope.filename)
        let key = NearbyFileEnvelope.makeKey()
        let scoped = url.startAccessingSecurityScopedResource()
        let seal = Task.detached(priority: .userInitiated) { () throws -> Int64 in
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            var coordinationError: NSError?
            var result: Result<Int64, Error>?
            NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { source in
                result = Result { try NearbyFileEnvelope.seal(source: source, to: cipher, key: key) }
            }
            if let coordinationError { throw coordinationError }
            guard let result else { throw CocoaError(.fileReadUnknown) }
            return try result.get()
        }
        work = Task { [weak self] in
            do {
                let count = try await withTaskCancellationHandler { try await seal.value } onCancel: { seal.cancel() }
                guard let self, self.operation == id else { return }
                self.bytes = count
                self.host(cipher, key: key, id: id, to: identity)
            } catch {
                guard let self, self.operation == id else { return }
                self.fail("Could not read or encrypt this file. Check its size and available storage.")
            }
        }
        monitor(id)
    }

    private func host(_ cipher: URL, key: Data, id: UUID, to identity: PeerID) {
        let manager = makeEngine(in: cipher.deletingLastPathComponent())
        // Independent, single-use 256-bit secrets for the file envelope and PAKE.
        let secret = NearbyFileEnvelope.makeKey().hexEncodedString()
        detail = "Preparing nearby share…"
        manager.startDiscovery()
        manager.hostFiles(at: [cipher], name: Self.label, pin: secret) { [weak self] manifest in
            guard let self, self.operation == id else { return }
            let offer = NearbyFileOffer(id: id, swarmID: manifest.swarmID, secret: secret, key: key, name: self.filename, bytes: self.bytes)
            self.offer = offer
            guard Self.matches(manifest, offer), NearbyFileChannel.send(.offer(offer), to: identity) else {
                self.fail("Could not deliver the offer. Reconnect to the recipient and try again."); return
            }
            self.phase = .offering
            self.detail = "Waiting for the recipient to accept…"
            self.deadline = .now + .seconds(300)
        } onConflict: { [weak self] in
            guard self?.operation == id else { return }
            self?.fail("Could not host this file. Try sharing it again.")
        }
    }

    func receive(_ control: NearbyFileControl, from sender: PeerID) {
        switch control {
        case .offer(let incoming):
            if peer == sender && offer?.id == incoming.id { return }
            guard available else { _ = NearbyFileChannel.send(.cancel(incoming.id), to: sender); return }
            reset()
            operation = UUID()
            peer = sender
            offer = incoming
            filename = incoming.name
            bytes = incoming.bytes
            phase = .offered
            detail = "Wants to share a nearby file."
            if let operation { monitor(operation) }
            onOffer?(sender)
        case .accepted(let id):
            guard peer == sender, offer?.id == id, phase == .offering, !accepted else { return }
            accepted = true
            detail = "Recipient accepted. Sending nearby…"
            deadline = .now + .seconds(180)
        case .received(let id):
            guard peer == sender, offer?.id == id, phase == .offering else { return }
            finish("Received and verified on the other device.")
        case .cancel(let id):
            guard peer == sender, offer?.id == id, phase != .readyToSave else { return }
            fail("The other person declined or stopped the transfer.", notify: false)
        case .readChunk(let id, let offset):
            guard peer == sender, let offer, offer.id == id, outgoing, accepted, phase == .offering else { return }
            serveChunk(offset, for: offer, to: sender)
        case .chunk(let id, let offset, let data):
            guard peer == sender, let offer, offer.id == id, !outgoing, nextBluetoothRequest != nil,
                  phase == .connecting || phase == .receiving, let operation, let directory else { return }
            receiveChunk(data, at: offset, for: offer, from: sender, operation: operation, directory: directory)
        }
    }

    func accept(from selected: PeerID) {
        guard matches(selected), phase == .offered, let peer, let offer, let id = operation else { return }
        let dir: URL
        do { dir = try makeDirectory() } catch { fail("Could not create temporary storage."); return }
        guard NearbyFileChannel.send(.accepted(offer.id), to: peer) else { fail("The sender is no longer connected."); return }
        let manager = makeEngine(in: dir)
        manager.startDiscovery()
        phase = .connecting
        detail = "Connecting to the sender nearby…"
        nextBluetoothRequest = .now + .seconds(8)
        deadline = .now + .seconds(60)
        manager.onDownloadComplete = { [weak self] swarmID, urls in
            guard let self, self.operation == id, self.download == swarmID, self.phase == .receiving else { return }
            self.verify(urls, offer: offer, id: id, directory: dir)
        }
        work = Task { [weak self] in
            while !Task.isCancelled {
                if let swarm = manager.discoveredSwarms.first(where: { $0.swarmID == offer.swarmID && !$0.restricted(toProtected: true).peers(for: .quic).isEmpty }) {
                    let protected = swarm.restricted(toProtected: true)
                    let manifest = await manager.fetchManifest(for: protected, pin: offer.secret)
                    guard let self, self.operation == id, self.engine === manager else { return }
                    guard let manifest else {
                        self.nextBluetoothRequest = .now
                        return
                    }
                    guard Self.matches(manifest, offer) else {
                        self.fail("The protected file did not match the offer. Ask the sender to share it again."); return
                    }
                    self.download = offer.swarmID
                    self.phase = .receiving
                    self.detail = "Receiving over the local network…"
                    self.deadline = .now + .seconds(120)
                    self.nextBluetoothRequest = .now + .seconds(8)
                    manager.startDownload(manifest: manifest, selecting: [], from: protected, using: .quic, pin: offer.secret)
                    return
                }
                do { try await Task.sleep(for: .milliseconds(200)) } catch { return }
            }
        }
    }

    private func requestChunk(for offer: NearbyFileOffer, from peer: PeerID) {
        nextBluetoothRequest = .now + .seconds(2)
        _ = NearbyFileChannel.sendDirect(.readChunk(offer.id, bluetoothOffset), to: peer)
    }

    private func serveChunk(_ offset: Int64, for offer: NearbyFileOffer, to peer: PeerID) {
        guard let directory, let size = NearbyFileEnvelope.encryptedSize(for: offer.bytes),
              offset >= 0, offset < size, offset <= bluetoothOffset else { return }
        let count = Int(min(Int64(NearbyFileControl.chunkSize), size - offset))
        // Only the frontier and its last (potentially unacknowledged) chunk are useful.
        guard offset == bluetoothOffset || offset + Int64(count) == bluetoothOffset else { return }
        do {
            let file: FileHandle
            if let bluetoothFile { file = bluetoothFile } else {
                file = try FileHandle(forReadingFrom: directory.appendingPathComponent(NearbyFileEnvelope.filename))
                bluetoothFile = file
            }
            try file.seek(toOffset: UInt64(offset))
            guard let data = try file.read(upToCount: count), data.count == count else { throw CocoaError(.fileReadCorruptFile) }
            if NearbyFileChannel.sendDirect(.chunk(offer.id, offset, data), to: peer), offset == bluetoothOffset {
                bluetoothOffset += Int64(count)
                deadline = .now + .seconds(180)
                if offset == 0 { detail = "Sending over Bluetooth…" }
            }
        } catch { fail("Could not read the file for Bluetooth transfer.") }
    }

    private func receiveChunk(_ data: Data, at offset: Int64, for offer: NearbyFileOffer,
                              from peer: PeerID, operation id: UUID, directory: URL) {
        guard offset == bluetoothOffset, let size = NearbyFileEnvelope.encryptedSize(for: offer.bytes),
              offset < size, data.count == Int(min(Int64(NearbyFileControl.chunkSize), size - offset)) else { return }
        let cipher = directory.appendingPathComponent(NearbyFileEnvelope.filename)
        do {
            let file: FileHandle
            if let bluetoothFile { file = bluetoothFile } else {
                // Commit to Bluetooth only on an authenticated reply, not on a timer.
                // A peer that only implements LocalSwarm can keep using its network path.
                work?.cancel()
                stopEngine()
                try Data().write(to: cipher, options: .withoutOverwriting)
                file = try FileHandle(forWritingTo: cipher)
                bluetoothFile = file
                phase = .receiving
                detail = "Receiving over Bluetooth…"
            }
            try file.write(contentsOf: data)
            bluetoothOffset += Int64(data.count)
            deadline = .now + .seconds(120)
            progress = Double(bluetoothOffset) / Double(size)
            if bluetoothOffset == size {
                try file.close()
                bluetoothFile = nil
                verify([cipher], offer: offer, id: id, directory: directory)
            } else {
                requestChunk(for: offer, from: peer)
            }
        } catch { fail("Could not store the received file. Check available storage.") }
    }

    private static func matches(_ manifest: SwarmManifest, _ offer: NearbyFileOffer) -> Bool {
        guard let size = NearbyFileEnvelope.encryptedSize(for: offer.bytes), manifest.swarmID == offer.swarmID,
              manifest.name == label, manifest.totalBytes == size, manifest.files.count == 1,
              manifest.files[0].path == NearbyFileEnvelope.filename, manifest.files[0].sizeBytes == size else { return false }
        return (try? manifest.validate()) != nil
    }

    private func verify(_ urls: [URL], offer: NearbyFileOffer, id: UUID, directory: URL) {
        nextBluetoothRequest = nil
        guard urls.count == 1, let cipher = urls.first, cipher.lastPathComponent == NearbyFileEnvelope.filename else {
            fail("The file was incomplete."); return
        }
        stopEngine()
        let outputDir = directory.appendingPathComponent("verified", isDirectory: true)
        do { try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: false) }
        catch { fail("Could not create space for the received file."); return }
        let output = outputDir.appendingPathComponent(offer.name)
        detail = "Verifying the received file…"
        deadline = .now + .seconds(300)
        let open = Task.detached(priority: .userInitiated) {
            try NearbyFileEnvelope.open(source: cipher, to: output, key: offer.key, bytes: offer.bytes)
        }
        work = Task { [weak self] in
            do {
                try await withTaskCancellationHandler { try await open.value } onCancel: { open.cancel() }
                guard let self, self.operation == id, let peer = self.peer else { return }
                try Self.remove(cipher)
                self.receivedURL = output
                self.offer = nil
                self.phase = .readyToSave
                self.progress = 1
                self.detail = "Verified. Choose where to save your copy."
                self.watchdog?.cancel()
                _ = NearbyFileChannel.send(.received(offer.id), to: peer)
            } catch {
                guard let self, self.operation == id else { return }
                self.fail("Could not verify or store the complete file. Nothing was saved.")
            }
        }
    }

    func cancel(for selected: PeerID) {
        guard matches(selected) else { return }
        notifyCancel()
        reset()
    }

    func didSave(for selected: PeerID) {
        guard matches(selected), phase == .readyToSave else { return }
        finish("Saved to the location you chose.")
    }

    func refreshConnectivity() { engine?.refreshConnectivity() }

    private func monitor(_ id: UUID) {
        deadline = .now + .seconds(300)
        watchdog = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                guard let self, self.operation == id else { return }
                if let engine = self.engine {
                    if let offer = self.offer, engine.retiredShareCodes.contains(offer.swarmID) {
                        self.fail("This offer has expired. Share the file again."); return
                    }
                    if let status = engine.transfers.first(where: { $0.swarmID == self.offer?.swarmID }) {
                        if self.outgoing && self.accepted && status.bytesPerSecond > 0 { self.deadline = .now + .seconds(180) }
                        if !self.outgoing && status.fractionComplete > self.progress {
                            self.progress = status.fractionComplete
                            self.deadline = .now + .seconds(120)
                            self.nextBluetoothRequest = .now + .seconds(8)
                        }
                    }
                    if engine.lastError != nil && self.phase == .preparing && engine.hostPreparations.isEmpty {
                        self.fail("Could not prepare the share. Check available storage and try again."); return
                    }
                }
                if let next = self.nextBluetoothRequest, .now >= next, let offer = self.offer, let peer = self.peer {
                    self.requestChunk(for: offer, from: peer)
                }
                if ContinuousClock.now >= self.deadline {
                    if self.phase == .connecting {
                        self.fail("Could not reach the sender. Keep both devices nearby with Bluetooth on and update both apps for sharing without Wi-Fi.")
                    } else {
                        self.fail("Transfer timed out. Keep both devices awake and nearby, then try again.")
                    }
                    return
                }
            }
        }
    }

    private func makeEngine(in directory: URL) -> SwarmManager {
        SwarmDiagnostics.enabled = false
        let manager = SwarmManager(transport: .quic, downloadDirectory: directory.appendingPathComponent("network", isDirectory: true), cacheHostedManifests: false)
        engine = manager
        return manager
    }

    private func makeDirectory() throws -> URL {
        // Retry removal of any orphan (including a file unavailable during locked startup).
        try Self.remove(base)
        let dir = base.appendingPathComponent(UUID().uuidString, isDirectory: true)
        var attrs: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attrs[.protectionKey] = FileProtectionType.complete
        #endif
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: attrs)
        directory = dir
        return dir
    }

    private static func remove(_ url: URL) throws {
        do { try FileManager.default.removeItem(at: url) }
        catch let error as CocoaError where error.code == .fileNoSuchFile { }
    }

    private func notifyCancel() {
        if let offer, let peer { _ = NearbyFileChannel.send(.cancel(offer.id), to: peer) }
    }

    private func stopEngine() {
        engine?.onDownloadComplete = nil
        engine?.stopDiscovery()
        if let download { engine?.cancelDownload(swarmID: download) }
        engine?.stopHosting()
        if let offer { SwarmManager.forgetShareCode(swarmID: offer.swarmID, code: offer.secret) }
        download = nil
        engine = nil
    }

    private func teardown() {
        operation = nil
        watchdog?.cancel(); watchdog = nil
        work?.cancel(); work = nil
        nextBluetoothRequest = nil
        try? bluetoothFile?.close()
        bluetoothFile = nil
        bluetoothOffset = 0
        stopEngine()
        receivedURL = nil
        if let directory { try? Self.remove(directory) }
        directory = nil
        offer = nil
        accepted = false
        outgoing = false
    }

    private func fail(_ message: String, notify: Bool = true) {
        if notify { notifyCancel() }
        teardown()
        detail = message
        phase = .failed
    }

    private func finish(_ message: String) {
        teardown()
        detail = message
        progress = 1
        phase = .completed
    }

    func reset() {
        teardown()
        peer = nil; filename = ""; bytes = 0; progress = 0; detail = ""; phase = .idle
    }

    func wipeStorage() throws { try Self.remove(base) }
}
