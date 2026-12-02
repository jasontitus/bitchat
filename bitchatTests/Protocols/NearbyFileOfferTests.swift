// SPDX-License-Identifier: Unlicense
import Foundation
import XCTest
@testable import bitchat

final class NearbyFileOfferTests: XCTestCase {
    private let id = UUID(uuidString: "11223344-5566-7788-99aa-bbccddeeff00")!

    private func offer(swarmID: String = String(repeating: "0f", count: 32),
                       secret: String = String(repeating: "ac", count: 32),
                       key: Data = Data(0..<32), name: String = "résumé.pdf", bytes: Int64 = 0) -> NearbyFileControl {
        .offer(NearbyFileOffer(id: id, swarmID: swarmID, secret: secret, key: key, name: name, bytes: bytes))
    }

    func testV1ControlsIncludingNonzeroBasedSlices() throws {
        for (kind, value) in [(UInt8(2), NearbyFileControl.accepted(id)), (3, .cancel(id)), (4, .received(id))] {
            let expected = Data([1, kind, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00])
            XCTAssertEqual(try value.encode(), expected)
            XCTAssertEqual(NearbyFileControl(data: (Data([255]) + expected).dropFirst()), value)
            XCTAssertNil(NearbyFileControl(data: expected + Data([0])))
        }
        for bytes in [Int64(0), 1, 4_294_967_296] {
            let value = offer(name: String(repeating: "é", count: 127) + "x", bytes: bytes)
            let wire = try value.encode()
            XCTAssertEqual(NearbyFileControl(data: (Data([255]) + wire).dropFirst()), value)
        }
    }

    func testChunkWireFormatAndSlicedPayloads() throws {
        let offset: Int64 = 0x0001_0203_0405_0800
        let address = Data([0, 1, 2, 3, 4, 5, 8, 0])
        let uuid = Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                         0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00])
        let request = Data([1, 5]) + uuid + address
        XCTAssertEqual(try NearbyFileControl.readChunk(id, offset).encode(), request)
        XCTAssertEqual(NearbyFileControl(data: (Data([255]) + request).dropFirst()), .readChunk(id, offset))
        for length in [1, 2048] {
            let bytes = Data((0..<length).map { UInt8(truncatingIfNeeded: $0) })
            let response = Data([1, 6]) + uuid + address + bytes
            XCTAssertEqual(try NearbyFileControl.chunk(id, offset, bytes).encode(), response)
            XCTAssertEqual(NearbyFileControl(data: (Data([255]) + response).dropFirst()), .chunk(id, offset, bytes))
        }
    }

    func testRejectsMalformedChunkFramesInBothDirections() throws {
        let request = try NearbyFileControl.readChunk(id, 0).encode()
        let response = try NearbyFileControl.chunk(id, 0, Data([0xab])).encode()
        for frame in [request, response] {
            for length in 0..<frame.count { XCTAssertNil(NearbyFileControl(data: frame.prefix(length))) }
            var negative = frame
            negative[18] = 0x80
            XCTAssertNil(NearbyFileControl(data: negative))
            var unaligned = frame
            unaligned[25] = 1
            XCTAssertNil(NearbyFileControl(data: unaligned))
        }
        XCTAssertNil(NearbyFileControl(data: request + Data([0])))
        XCTAssertNil(NearbyFileControl(data: response + Data(count: 2048)))
        for offset in [Int64.min, -2048, 1, 2047, 2049] {
            XCTAssertThrowsError(try NearbyFileControl.readChunk(id, offset).encode())
            XCTAssertThrowsError(try NearbyFileControl.chunk(id, offset, Data([0])).encode())
        }
        for bytes in [Data(), Data(count: 2049)] {
            XCTAssertThrowsError(try NearbyFileControl.chunk(id, 0, bytes).encode())
        }
    }

    func testRejectsEveryTruncatedPrefixAndExtraBytes() throws {
        let wire = try offer().encode()
        for size in 0..<wire.count { XCTAssertNil(NearbyFileControl(data: wire.prefix(size)), "prefix length \(size)") }
        XCTAssertNil(NearbyFileControl(data: wire + Data([0])))
        XCTAssertNil(NearbyFileControl(data: Data(repeating: 0, count: 65_536)))
    }

    func testRejectsMutatedVersionKindAndOfferFields() throws {
        let wire = try offer(name: "a.pdf").encode()
        let fields = [(0, UInt8(2)), (1, 255), (18, 65), (82, 255), (178, 128),
                      (186, 255), (187, 47), (187, 255)]
        for (index, byte) in fields {
            var changed = wire
            changed[index] = byte
            XCTAssertNil(NearbyFileControl(data: changed), "field offset \(index)")
        }
    }

    func testRejectsInvalidOutgoingOffer() {
        for value in [offer(swarmID: String(repeating: "A", count: 64)), offer(secret: String(repeating: "0", count: 63)),
                      offer(key: Data(count: 31)), offer(key: Data(count: 33)), offer(name: "../x"),
                      offer(name: String(repeating: "é", count: 128)), offer(bytes: -1), offer(bytes: 4_294_967_297)] {
            XCTAssertThrowsError(try value.encode())
        }
    }
}
