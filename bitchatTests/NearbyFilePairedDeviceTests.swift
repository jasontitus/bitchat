#if os(iOS) && !targetEnvironment(simulator)
import BitFoundation
import UIKit
import XCTest
@testable import bitchat

/// Opt-in two-phone test. The Mac exchanges only public device identities, never the
/// offer, keys or file. Normal single-device test runs have no role file and skip.
final class NearbyFilePairedDeviceTests: XCTestCase {
    @MainActor
    func testPairedPrivateChatFile() async throws {
        let tmp = FileManager.default.temporaryDirectory
        let config = tmp.appendingPathComponent("nearby-file-test-role")
        guard let raw = try? String(contentsOf: config, encoding: .utf8) else {
            throw XCTSkip("Requires a configured pair of physical devices.")
        }
        try FileManager.default.removeItem(at: config)
        let fields = raw.split(whereSeparator: \.isWhitespace)
        XCTAssertEqual(fields.count, 2)
        guard fields.count == 2, let run = UUID(uuidString: String(fields[1])), ["send", "receive"].contains(fields[0]) else { return XCTFail("Invalid role file") }
        let sender = fields[0] == "send"
        let prefix = "paired-\(run.uuidString)"
        let me = tmp.appendingPathComponent(prefix + "-self")
        let other = tmp.appendingPathComponent(prefix + "-peer")
        let fixture = tmp.appendingPathComponent("Nearby sample \(prefix).pdf")
        defer { for url in [me, other, fixture] { try? FileManager.default.removeItem(at: url) } }
        let runtime = try XCTUnwrap(NotificationDelegate.shared.runtime)
        let mesh = runtime.chatViewModel.meshService
        let transfers = NearbyFileTransfers.shared
        UIApplication.shared.isIdleTimerDisabled = true
        defer { UIApplication.shared.isIdleTimerDisabled = false }
        let key = mesh.noiseStaticPublicKeyData()
        XCTAssertEqual(key.count, 32)
        try key.hexEncodedString().write(to: me, atomically: true, encoding: .utf8)
        try await until("partner public identity") { FileManager.default.fileExists(atPath: other.path) }
        let partner = PeerID(str: try String(contentsOf: other, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))
        XCTAssertTrue(partner.isNoiseKeyHex)
        mesh.startServices()
        try await until("partner reachable over mesh") { mesh.isPeerReachable(partner.toShort()) }
        runtime.appChromeModel.requestRootTab(.chats)
        runtime.privateConversationModel.openConversation(for: partner.toShort())
        try await until("authenticated file capability") { NearbyFileChannel.authenticatedPeer(for: partner) == partner }
        defer { transfers.cancel(for: partner) }
        // Different data each run; place a recognizable PDF header in a multi-chunk payload.
        var content = Data(repeating: 0xB7, count: 3 * 1024 * 1024 + 13)
        let header = Data("%PDF-1.7\n\(prefix)\n".utf8)
        content.replaceSubrange(0..<header.count, with: header)
        if sender {
            try content.write(to: fixture, options: .withoutOverwriting)
            transfers.send(fixture, to: partner)
            try await until("decline delivered to sender") { transfers.phase == .failed }
            XCTAssertTrue(transfers.detail.contains("declined"), transfers.detail)
            transfers.send(fixture, to: partner)
            try await until("verified receipt delivered to sender") { transfers.phase == .completed || transfers.phase == .failed }
            XCTAssertEqual(transfers.phase, .completed, transfers.detail)
        } else {
            try await until("first private offer") { transfers.phase == .offered && transfers.peer == partner }
            XCTAssertNil(transfers.receivedURL)
            transfers.cancel(for: partner)
            try await until("second private offer") { transfers.phase == .offered && transfers.peer == partner }
            XCTAssertEqual(transfers.filename, fixture.lastPathComponent)
            XCTAssertEqual(transfers.bytes, Int64(content.count))
            transfers.accept(from: partner)
            try await until("received file verification") { transfers.phase == .readyToSave || transfers.phase == .failed }
            XCTAssertEqual(transfers.phase, .readyToSave, transfers.detail)
            XCTAssertEqual(runtime.privateConversationModel.selectedPeerID, partner.toShort())
            let window = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
                .first(where: { $0.activationState == .foregroundActive })?.keyWindow)
            try await assertNearbyFileScreen(in: window, named: "Verified file in recipient DM", showing: ["Save File", "Discard"])
            let file = try XCTUnwrap(transfers.receivedURL)
            XCTAssertEqual(try Data(contentsOf: file), content)
            let saved = tmp.appendingPathComponent(prefix + "-exported.pdf")
            defer { try? FileManager.default.removeItem(at: saved) }
            try FileManager.default.copyItem(at: file, to: saved)
            transfers.didSave(for: partner)
            XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
            XCTAssertEqual(try Data(contentsOf: saved), content)
        }
    }

    @MainActor private func until(_ label: String, _ predicate: () -> Bool) async throws {
        let stop = ContinuousClock.now + .seconds(65)
        while !predicate() {
            if ContinuousClock.now >= stop { throw NSError(domain: "PairedFileTest", code: 1, userInfo: [NSLocalizedDescriptionKey: "Timed out: \(label); \(NearbyFileTransfers.shared.detail)"]) }
            try await Task.sleep(for: .milliseconds(200))
        }
    }
}
#endif
