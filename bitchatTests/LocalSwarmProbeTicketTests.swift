// SPDX-License-Identifier: Unlicense
import Foundation
import XCTest
@testable import bitchat

final class LocalSwarmProbeTicketTests: XCTestCase {
    func testRoundTripAndRejectMalformedTickets() throws {
        let id = String(repeating: "a", count: 64)
        let secret = String(repeating: "b", count: 64)
        let bytes = LocalSwarmProbeTicket.fixtureBytes
        let ticket = try XCTUnwrap(LocalSwarmProbeTicket(swarmID: id, secret: secret, bytes: bytes))
        XCTAssertEqual(LocalSwarmProbeTicket(wire: ticket.wire), ticket)
        for invalid in ["", "bcls2:\(id):\(secret):\(bytes)", "bcls1:\(id):\(secret):0",
                        "bcls1:\(id):\(secret):+\(bytes)", "bcls1:\(id):\(secret):0\(bytes)",
                        "bcls1:\(id):\(secret.uppercased()):\(bytes)", "bcls1:\(id)::\(bytes)",
                        "bcls1:\(id):\(secret):\(bytes):extra", String(repeating: "x", count: 10000),
                        "bcls1:\(id):\(secret):9223372036854775808", "bcls1:../x:\(secret):\(bytes)"] {
            XCTAssertNil(LocalSwarmProbeTicket(wire: invalid))
        }
    }

    func testGeneratedCapabilities() {
        let id = String(repeating: "a", count: 64)
        let generated = Set((0..<100).map { _ in LocalSwarmProbeTicket.makeSecret() })
        XCTAssertEqual(generated.count, 100)
        XCTAssertTrue(generated.allSatisfy {
            LocalSwarmProbeTicket(swarmID: id, secret: $0, bytes: LocalSwarmProbeTicket.fixtureBytes) != nil
        })
    }
}
