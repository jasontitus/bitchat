#if os(iOS)
import BitFoundation
import SwiftUI
import UIKit
import Vision
import XCTest
@testable import bitchat

extension XCTestCase {
    /// App-hosted XCTest (not XCUIApplication): capture the actual window and inspect printed
    /// labels even when the device has no accessibility client connected to request an AX tree.
    @MainActor
    func assertNearbyFileScreen(in window: UIWindow, named name: String, showing: [String], hiding: [String] = [], file: StaticString = #filePath, line: UInt = #line) async throws {
        await Task.yield()
        window.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            _ = window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)

        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.recognitionLanguages = ["en-US"]
        request.automaticallyDetectsLanguage = false
        request.usesLanguageCorrection = true
        request.customWords = showing + hiding
        try VNImageRequestHandler(cgImage: XCTUnwrap(image.cgImage)).perform([request])
        let visible = (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
        for label in showing {
            XCTAssertTrue(visible.localizedCaseInsensitiveContains(label), "\(name): missing \(label); rendered: \(visible)", file: file, line: line)
        }
        for label in hiding {
            XCTAssertFalse(visible.localizedCaseInsensitiveContains(label), "\(name): exposed \(label)", file: file, line: line)
        }
    }
}

@MainActor
final class NearbyFileTransferViewTests: XCTestCase {
    func testOfferOnlyExposesFileAndConsentControlsInSenderConversation() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let transfers = NearbyFileTransfers(temporaryDirectory: directory)
        let sender = PeerID(str: String(repeating: "71", count: 32))
        let other = PeerID(str: String(repeating: "72", count: 32)).toShort()
        let offer = NearbyFileOffer(id: UUID(), swarmID: String(repeating: "1", count: 64), secret: String(repeating: "2", count: 64), key: Data(repeating: 3, count: 32), name: "Report.pdf", bytes: 4096)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first { $0.activationState == .foregroundActive })
        let window = UIWindow(windowScene: scene)
        func render(_ peer: PeerID) -> some View {
            NearbyFileTransferView(selected: peer, currentSelection: { peer }, transfers: transfers)
                .environment(\.dynamicTypeSize, .accessibility1)
                .environment(\.locale, Locale(identifier: "en"))
        }
        let host = UIHostingController(rootView: render(sender.toShort()))
        window.rootViewController = host
        window.isHidden = false
        defer {
            window.isHidden = true
            window.rootViewController = nil
            transfers.receive(.cancel(offer.id), from: sender)
        }
        try await assertNearbyFileScreen(in: window, named: "Private chat file picker entry", showing: ["Send Nearby File"], hiding: ["Accept", "Save File"])
        transfers.receive(.offer(offer), from: sender)
        try await assertNearbyFileScreen(in: window, named: "Incoming file requires consent", showing: [offer.name, "Accept", "Decline"], hiding: ["Save File"])
        host.rootView = render(other)
        try await assertNearbyFileScreen(in: window, named: "Unrelated conversation", showing: ["Send Nearby File"], hiding: [offer.name, "Accept", "Decline", "Save File"])
    }
}
#endif
