// SPDX-License-Identifier: Unlicense
import Foundation

/// Developer-only capability. Never persist it or send it as a chat message.
struct LocalSwarmProbeTicket: Equatable {
    static let prefix = "bcls1"
    static let fixtureBytes: Int64 = 16 * 1024 * 1024
    static let fixtureName = "probe.bin"
    let swarmID: String
    let secret: String
    let bytes: Int64

    init?(swarmID: String, secret: String, bytes: Int64) {
        guard Self.isHex64(swarmID), Self.isHex64(secret), bytes == Self.fixtureBytes else { return nil }
        self.swarmID = swarmID
        self.secret = secret
        self.bytes = bytes
    }

    init?(wire: String) {
        guard wire.utf8.count <= 160 else { return nil }
        let parts = wire.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 4, parts[0] == Self.prefix,
              let bytes = Int64(parts[3]), String(bytes) == parts[3] else { return nil }
        self.init(swarmID: String(parts[1]), secret: String(parts[2]), bytes: bytes)
    }

    var wire: String { "\(Self.prefix):\(swarmID):\(secret):\(bytes)" }

    static func makeSecret() -> String {
        var rng = SystemRandomNumberGenerator()
        return (0..<32).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &rng)) }.joined()
    }

    private static func isHex64(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}
