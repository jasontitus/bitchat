import BitFoundation
import XCTest
@testable import bitchat

final class NearbyFileTransfersTests: XCTestCase {
    @MainActor func testOfferWaitsForConsentAndOnlyOriginalPeerCanWithdrawIt() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let model = NearbyFileTransfers(temporaryDirectory: tmp)
        let alice = PeerID(hexData: Data(repeating: 1, count: 32))
        let bob = PeerID(hexData: Data(repeating: 2, count: 32))
        let offer = NearbyFileOffer(id: UUID(), swarmID: String(repeating: "a", count: 64), secret: String(repeating: "b", count: 64), key: Data(repeating: 3, count: 32), name: "Trip.pdf", bytes: 42)
        var notices: [PeerID] = []
        model.onOffer = { notices.append($0) }
        model.receive(.offer(offer), from: alice)
        model.receive(.offer(offer), from: alice)
        model.accept(from: bob)
        model.cancel(for: bob)
        model.receive(.cancel(offer.id), from: bob)
        model.receive(.received(offer.id), from: alice)
        model.receive(.cancel(UUID()), from: alice)
        XCTAssertEqual(model.phase, .offered)
        XCTAssertEqual(notices, [alice])
        XCTAssertTrue(model.matches(alice.toShort()))
        XCTAssertTrue(model.matches(PeerID(str: "mesh:" + alice.toShort().bare)))
        XCTAssertFalse(model.matches(PeerID(str: "nostr_" + alice.toShort().bare)))
        XCTAssertEqual(model.filename, "Trip.pdf")
        XCTAssertNil(model.receivedURL)
        XCTAssertFalse(FileManager.default.fileExists(atPath: tmp.path), "No disk writes before consent")
        model.receive(.cancel(offer.id), from: alice)
        XCTAssertEqual(model.phase, .failed)
        model.reset()
        XCTAssertNil(model.peer)
        XCTAssertTrue(model.filename.isEmpty)
    }

    @MainActor func testRestartAndWipeRemoveOnlyAppOwnedUnsavedFiles() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let root = tmp.appendingPathComponent("bitchat-nearby-files")
        let orphan = root.appendingPathComponent("unsaved.pdf")
        let exported = tmp.appendingPathComponent("exported.pdf")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data([1]).write(to: orphan)
        try Data([2]).write(to: exported)
        let model = NearbyFileTransfers(temporaryDirectory: tmp)
        XCTAssertFalse(FileManager.default.fileExists(atPath: orphan.path))
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data([3]).write(to: orphan)
        try model.wipeStorage()
        XCTAssertFalse(FileManager.default.fileExists(atPath: orphan.path))
        XCTAssertEqual(try Data(contentsOf: exported), Data([2]))
    }
}
