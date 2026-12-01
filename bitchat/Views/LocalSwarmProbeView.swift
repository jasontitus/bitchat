// SPDX-License-Identifier: Unlicense
#if DEBUG
import Foundation
import SwiftUI
import LocalSwarmEngine

/// Transport smoke test only. No user files or conversation data enter the
/// engine. Not a production attachment implementation or panic-wipe guarantee.
@MainActor
final class LocalSwarmProbeModel: ObservableObject {
    enum Phase: Equatable { case ready, preparing, hosting, connecting, receiving, finished, failed, closed }
    let id = UUID()
    let manager: SwarmManager
    private let root: URL
    @Published private(set) var phase: Phase = .ready
    @Published private(set) var status = "Ready"
    @Published private(set) var outgoingTicket = ""
    @Published var incomingTicket = ""
    private var activeDownload: String?
    private var hostedTicket: LocalSwarmProbeTicket?
    private var receiveTask: Task<Void, Never>?
    private var startedAt: Date?

    init() {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("bitchat-localswarm-probe-\(UUID().uuidString)", isDirectory: true)
        // Disable diagnostic logging even in Debug. This app has no other
        // LocalSwarm consumers; do not re-enable while queued I/O may remain.
        SwarmDiagnostics.enabled = false
        manager = SwarmManager(transport: .quic,
                               downloadDirectory: root.appendingPathComponent("incoming", isDirectory: true),
                               cacheHostedManifests: false)
    }

    func start() {
        guard phase == .ready, !manager.isDiscovering else { return }
        manager.startDiscovery()
        manager.onDownloadComplete = { [weak self] id, urls in
            self?.finishedDownload(id: id, urls: urls)
        }
    }

    func hostFixture() {
        guard phase == .ready else { return }
        phase = .preparing
        status = "Preparing a synthetic 16 MiB file…"
        manager.clearError()
        let source = root.appendingPathComponent(LocalSwarmProbeTicket.fixtureName)
        let secret = LocalSwarmProbeTicket.makeSecret()
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            var payload = Data(repeating: 0xA7, count: Int(LocalSwarmProbeTicket.fixtureBytes))
            payload.replaceSubrange(0..<64, with: Data(LocalSwarmProbeTicket.makeSecret().utf8))
            try payload.write(to: source, options: .atomic)
        } catch {
            fail("Could not create test fixture.")
            return
        }
        let engine = manager
        manager.hostFiles(at: [source], name: "Bitchat transport probe", pin: secret, completion: { [weak self, engine] manifest in
            guard let self, self.phase == .preparing else {
                engine.stopHosting(swarmID: manifest.swarmID)
                SwarmManager.forgetShareCode(swarmID: manifest.swarmID, code: secret)
                return
            }
            guard let ticket = LocalSwarmProbeTicket(swarmID: manifest.swarmID, secret: secret, bytes: manifest.totalBytes) else {
                engine.stopHosting(swarmID: manifest.swarmID)
                SwarmManager.forgetShareCode(swarmID: manifest.swarmID, code: secret)
                self.fail("Unexpected test manifest.")
                return
            }
            self.hostedTicket = ticket
            self.outgoingTicket = ticket.wire
            self.phase = .hosting
            self.status = "Hosting protected fixture. Share the ticket out of band with your test device."
        }, onConflict: { [weak self] in
            guard let self, self.phase == .preparing else { return }
            self.fail("Host conflict; close and reopen the probe.")
        })
    }

    func receive() {
        guard phase == .ready else { return }
        guard let ticket = LocalSwarmProbeTicket(wire: incomingTicket.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            status = "Invalid test ticket."
            return
        }
        guard let swarm = manager.discoveredSwarms.first(where: { $0.swarmID == ticket.swarmID && $0.locked }),
              swarm.restricted(toProtected: true).availableTransports.contains(.quic) else {
            status = "Protected QUIC share not yet discovered; retry when nearby."
            return
        }
        phase = .connecting
        status = "Authenticating protected share…"
        incomingTicket = ""
        manager.clearError()
        receiveTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let manifest = await self.manager.fetchManifest(for: swarm, pin: ticket.secret)
            guard !Task.isCancelled, self.phase == .connecting else { return }
            guard let manifest,
                  manifest.swarmID == ticket.swarmID,
                  manifest.totalBytes == ticket.bytes,
                  manifest.files.count == 1,
                  manifest.files[0].path == LocalSwarmProbeTicket.fixtureName,
                  manifest.files[0].sizeBytes == ticket.bytes,
                  (try? manifest.validate()) != nil else {
                self.fail("Authentication failed or manifest did not match the test ticket.")
                return
            }
            self.activeDownload = ticket.swarmID
            self.startedAt = Date()
            self.phase = .receiving
            self.status = "Receiving verified chunks over QUIC…"
            self.manager.startDownload(manifest: manifest, selecting: [], from: swarm, using: .quic, pin: ticket.secret)
        }
    }

    private func finishedDownload(id: String, urls: [URL]) {
        guard phase == .receiving, id == activeDownload else {
            if phase == .closed { manager.cancelDownload(swarmID: id) }
            return
        }
        let fileSize = urls.first.flatMap { try? $0.resourceValues(forKeys: [.fileSizeKey]).fileSize }
        guard urls.count == 1, fileSize == Int(LocalSwarmProbeTicket.fixtureBytes) else {
            manager.cancelDownload(swarmID: id)
            fail("Completion reported an unexpected file size.")
            return
        }
        let elapsed = max(0.001, Date().timeIntervalSince(startedAt ?? Date()))
        status = String(format: "Verified 16 MiB received in %.2f s (%.1f MB/s).", elapsed, Double(LocalSwarmProbeTicket.fixtureBytes) / elapsed / 1_000_000)
        phase = .finished
        manager.cancelDownload(swarmID: id)
        activeDownload = nil
    }

    func engineErrorChanged(_ error: String?) {
        guard let error, phase != .closed, phase != .finished else { return }
        if phase == .preparing && manager.hostPreparations.isEmpty { fail(error) }
        else if phase == .receiving && !manager.transfers.contains(where: { $0.swarmID == activeDownload && $0.role == .downloading }) { fail(error) }
    }

    private func fail(_ message: String) {
        status = message
        phase = .failed
    }

    func stop() {
        guard phase != .closed else { return }
        phase = .closed
        receiveTask?.cancel()
        receiveTask = nil
        manager.onDownloadComplete = nil
        manager.stopDiscovery()
        if let activeDownload { manager.cancelDownload(swarmID: activeDownload) }
        manager.stopHosting()
        if let ticket = hostedTicket { SwarmManager.forgetShareCode(swarmID: ticket.swarmID, code: ticket.secret) }
        hostedTicket = nil
        outgoingTicket = ""
        incomingTicket = ""
        activeDownload = nil
        // This is only best-effort cleanup: the engine's network and disk
        // teardown is not awaitable yet. No sensitive files are allowed.
        try? FileManager.default.removeItem(at: root)
    }
}

@MainActor
struct LocalSwarmProbeLauncher: View {
    let appChromeModel: AppChromeModel
    @State private var presented = false
    var body: some View {
        Button("Developer: LocalSwarm transport probe") { presented = true }
            .padding(8)
            .buttonStyle(.bordered)
            .sheet(isPresented: $presented) { LocalSwarmProbeView(appChromeModel: appChromeModel) }
    }
}

@MainActor
private struct LocalSwarmProbeView: View {
    let appChromeModel: AppChromeModel
    @StateObject private var model = LocalSwarmProbeModel()
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            LocalSwarmProbeControls(model: model, engine: model.manager)
                .navigationTitle("LocalSwarm probe")
                .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Close") { model.stop(); dismiss() } } }
        }
        .onAppear {
            model.start()
            appChromeModel.setPanicPreparation({ [weak model] in model?.stop() }, id: model.id)
        }
        .onDisappear {
            appChromeModel.setPanicPreparation(nil, id: model.id)
            model.stop()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, model.phase != .closed { model.manager.refreshConnectivity() }
        }
    }
}

@MainActor
private struct LocalSwarmProbeControls: View {
    @ObservedObject var model: LocalSwarmProbeModel
    @ObservedObject var engine: SwarmManager

    var body: some View {
        Form {
            Section("Development only") {
                Text("Synthetic data only. No chat attachment integration yet. Do not use for sensitive files or as a privacy guarantee.")
                    .font(.footnote)
                Text(model.status)
                if engine.localNetworkDenied { Text("Allow Local Network access in System Settings.") }
            }
            if model.phase == .ready {
                Section("Send") { Button("Host a protected 16 MiB test file") { model.hostFixture() } }
                Section("Receive") {
                    SecureField("Test ticket", text: $model.incomingTicket)
                        .autocorrectionDisabled()
                    Button("Receive test file") { model.receive() }
                }
            }
            if !model.outgoingTicket.isEmpty {
                Section("Test capability — keep private") {
                    Text(verbatim: model.outgoingTicket).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
            }
            if model.phase != .closed {
                ForEach(engine.transfers) { transfer in
                    Section("Transfer") {
                        ProgressView(value: transfer.fractionComplete)
                        Text("\(transfer.link.label) · \(transfer.bytesPerSecond.formattedByteRate)")
                    }
                }
                if let error = engine.lastError { Text(error).foregroundStyle(.secondary) }
            }
        }
        .onChange(of: engine.lastError) { _, error in model.engineErrorChanged(error) }
    }
}
#endif
