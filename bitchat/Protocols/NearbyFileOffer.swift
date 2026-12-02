// SPDX-License-Identifier: Unlicense
import Foundation

/// Ephemeral transfer capability, for the authenticated 1:1 Noise channel only.
struct NearbyFileOffer: Equatable, Codable, Sendable {
    let id: UUID
    let swarmID: String
    let secret: String
    let key: Data
    let name: String
    let bytes: Int64

    fileprivate var isValid: Bool {
        func isHex64(_ value: String) -> Bool {
            value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        return key.count == 32 && NearbyFileEnvelope.encryptedSize(for: bytes) != nil
            && NearbyFileEnvelope.isSafeName(name) && isHex64(swarmID) && isHex64(secret)
    }
}

/// V1 prefix: version, opcode, 16 UUID octets. Offer adds 64 lowercase ASCII hex
/// swarm ID + 64 lowercase ASCII hex secret + 32 key bytes + uint64 BE plaintext
/// size + uint8 filename byte count + UTF-8 filename. No optional/trailing fields.
/// Read/chunk add an aligned uint64 BE byte offset in the encrypted envelope;
/// chunk then carries 1...2048 opaque envelope bytes (never plaintext).
enum NearbyFileControl: Equatable, Sendable {
    case offer(NearbyFileOffer)
    case accepted(UUID)
    case cancel(UUID)
    case received(UUID)
    case readChunk(UUID, Int64)
    case chunk(UUID, Int64, Data)

    static let chunkSize = 2048
    private enum Kind: UInt8 { case offer = 1, accepted, cancel, received, readChunk, chunk }
    private static let version: UInt8 = 1
    private static let prefixSize = 18
    private static let offerHeaderSize = prefixSize + 64 + 64 + 32 + 8 + 1
    private static let chunkHeaderSize = prefixSize + 8

    private static func isAlignedOffset(_ offset: Int64) -> Bool {
        offset >= 0 && offset.isMultiple(of: Int64(chunkSize))
    }

    func encode() throws -> Data {
        let kind: Kind
        let id: UUID
        switch self {
        case .offer(let offer):
            guard offer.isValid else { throw CocoaError(.coderInvalidValue) }
            (kind, id) = (.offer, offer.id)
        case .accepted(let value): (kind, id) = (.accepted, value)
        case .cancel(let value): (kind, id) = (.cancel, value)
        case .received(let value): (kind, id) = (.received, value)
        case .readChunk(let value, _): (kind, id) = (.readChunk, value)
        case .chunk(let value, _, _): (kind, id) = (.chunk, value)
        }
        var data = Data([Self.version, kind.rawValue])
        withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
        switch self {
        case .offer(let offer):
            data.reserveCapacity(Self.offerHeaderSize + offer.name.utf8.count)
            data.append(contentsOf: offer.swarmID.utf8)
            data.append(contentsOf: offer.secret.utf8)
            data.append(offer.key)
            withUnsafeBytes(of: offer.bytes.bigEndian) { data.append(contentsOf: $0) }
            data.append(UInt8(offer.name.utf8.count))
            data.append(contentsOf: offer.name.utf8)
        case .readChunk(_, let offset), .chunk(_, let offset, _):
            guard Self.isAlignedOffset(offset) else { throw CocoaError(.coderInvalidValue) }
            if case .chunk(_, _, let bytes) = self {
                guard (1...Self.chunkSize).contains(bytes.count) else { throw CocoaError(.coderInvalidValue) }
                data.reserveCapacity(Self.chunkHeaderSize + bytes.count)
            }
            withUnsafeBytes(of: offset.bigEndian) { data.append(contentsOf: $0) }
            if case .chunk(_, _, let bytes) = self { data.append(bytes) }
        case .accepted, .cancel, .received: break
        }
        return data
    }

    init?(data: Data) {
        guard (Self.prefixSize...(Self.chunkHeaderSize + Self.chunkSize)).contains(data.count),
              data.first == Self.version, let kind = Kind(rawValue: data[data.startIndex + 1]) else { return nil }
        let id = data.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(fromByteOffset: 2, as: uuid_t.self)) }
        switch kind {
        case .accepted, .cancel, .received:
            guard data.count == Self.prefixSize else { return nil }
            self = kind == .accepted ? .accepted(id) : (kind == .cancel ? .cancel(id) : .received(id))
            return
        case .readChunk, .chunk:
            let count = data.count - Self.chunkHeaderSize
            guard kind == .readChunk ? count == 0 : (1...Self.chunkSize).contains(count) else { return nil }
            let offset = data.withUnsafeBytes {
                Int64(bigEndian: $0.loadUnaligned(fromByteOffset: Self.prefixSize, as: Int64.self))
            }
            guard Self.isAlignedOffset(offset) else { return nil }
            self = kind == .readChunk ? .readChunk(id, offset) : .chunk(id, offset, data.dropFirst(Self.chunkHeaderSize))
            return
        case .offer: break
        }
        guard data.count > Self.offerHeaderSize,
              Int(data[data.startIndex + Self.offerHeaderSize - 1]) == data.count - Self.offerHeaderSize,
              let name = String(bytes: data.dropFirst(Self.offerHeaderSize), encoding: .utf8),
              name.utf8.count == data.count - Self.offerHeaderSize else { return nil }
        let fields = data.dropFirst(Self.prefixSize)
        let bytes = fields.withUnsafeBytes { Int64(bigEndian: $0.loadUnaligned(fromByteOffset: 160, as: Int64.self)) }
        let offer = NearbyFileOffer(id: id, swarmID: String(decoding: fields.prefix(64), as: UTF8.self),
                                    secret: String(decoding: fields.dropFirst(64).prefix(64), as: UTF8.self),
                                    key: Data(fields.dropFirst(128).prefix(32)), name: name, bytes: bytes)
        guard offer.isValid else { return nil }
        self = .offer(offer)
    }
}
