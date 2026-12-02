// SPDX-License-Identifier: Unlicense
import Foundation
import XCTest
@testable import bitchat

final class NearbyFileEnvelopeTests: XCTestCase {
    private var directory: URL!
    private let chunk = 256 * 1024 // v1 on-disk record size, excluding tag

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    private func url(_ name: String) -> URL { directory.appendingPathComponent(name) }

    func testFilenameSafety() {
        for name in ["", ".", "..", "../report", ".hidden", "foo/ok", "foo\\ok", "bad:name", "full／width",
                     "﹒hidden", "trail.", " leading", "end\u{a0}", "x\0.txt", "x\u{7f}", "x\n.txt", "x\u{2028}txt",
                     "x\u{202e}gpj.exe", "x\u{2066}txt\u{2069}", "x\u{200b}.txt", "x∕y", String(repeating: "é", count: 128)] {
            XCTAssertFalse(NearbyFileEnvelope.isSafeName(name), name.debugDescription)
        }
        for name in ["untitled", "family photo.jpg", "report..v2.pdf", "自然.txt", "cafe\u{301}.txt", "تقرير.pdf", String(repeating: "a", count: 255)] {
            XCTAssertTrue(NearbyFileEnvelope.isSafeName(name), name)
        }
    }

    func testSizeIncludesAuthenticatedEmptyFileAndAllowsExactlyFourGiB() {
        XCTAssertEqual(NearbyFileEnvelope.encryptedSize(for: 0), 45 + 16)
        XCTAssertEqual(NearbyFileEnvelope.encryptedSize(for: 4_294_967_296), 45 + 4_294_967_296 + 16 * 16_384)
        for invalid in [Int64.min, -1, 4_294_967_297, Int64.max] { XCTAssertNil(NearbyFileEnvelope.encryptedSize(for: invalid)) }
    }

    func testRoundTripAcrossRecordBoundaries() throws {
        let key = NearbyFileEnvelope.makeKey()
        for size in [0, 1, chunk - 1, chunk, chunk + 1] {
            let input = url("input-\(size)"), sealed = url("opaque-\(size)"), opened = url("opened-\(size)")
            let data = Data(repeating: 0xa5, count: size)
            try data.write(to: input)
            let bytes = try NearbyFileEnvelope.seal(source: input, to: sealed, key: key)
            XCTAssertEqual(bytes, Int64(size))
            XCTAssertEqual(Int64(try Data(contentsOf: sealed).count), NearbyFileEnvelope.encryptedSize(for: bytes))
            try NearbyFileEnvelope.open(source: sealed, to: opened, key: key, bytes: bytes)
            XCTAssertEqual(try Data(contentsOf: opened), data)
        }
    }

    func testDamagedReorderedAndSplicedRecordsNeverLeavePlaintext() throws {
        let input = url("input"), sealed = url("sealed"), other = url("independent"), bad = url("bad"), output = url("out")
        // Identical plaintext records make an order/duplicate check meaningful:
        // only binding a record to its position rejects these permutations.
        try Data(repeating: 0xac, count: 2 * chunk).write(to: input)
        let key = NearbyFileEnvelope.makeKey()
        let bytes = try NearbyFileEnvelope.seal(source: input, to: sealed, key: key)
        try NearbyFileEnvelope.seal(source: input, to: other, key: key)
        let blob = try Data(contentsOf: sealed), independent = try Data(contentsOf: other)
        let header = blob.prefix(45), first = blob.dropFirst(45).prefix(chunk + 16), last = blob.suffix(chunk + 16)
        XCTAssertNotEqual(blob, independent)
        var badTag = blob; badTag[blob.count - 1] ^= 1
        var badSalt = blob; badSalt[13] ^= 1
        var badLength = blob; badLength[12] ^= 1
        var badVersion = blob; badVersion[4] ^= 1
        for damaged in [badTag, badSalt, badLength, badVersion, blob.dropLast(), blob + Data([0]),
                        header + last + first, header + first + first, header + first + independent.suffix(chunk + 16)] {
            try damaged.write(to: bad)
            XCTAssertThrowsError(try NearbyFileEnvelope.open(source: bad, to: output, key: key, bytes: bytes))
            XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
        }
        XCTAssertThrowsError(try NearbyFileEnvelope.open(source: sealed, to: output, key: NearbyFileEnvelope.makeKey(), bytes: bytes))
        XCTAssertThrowsError(try NearbyFileEnvelope.open(source: sealed, to: output, key: key, bytes: bytes + 1))
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }

    func testEmptyFileRequiresAuthenticTag() throws {
        let source = url("in"), sealed = url("sealed"), output = url("out"), key = NearbyFileEnvelope.makeKey()
        try Data().write(to: source)
        try NearbyFileEnvelope.seal(source: source, to: sealed, key: key)
        var blob = try Data(contentsOf: sealed)
        blob[blob.endIndex - 1] ^= 1
        try blob.write(to: sealed)
        XCTAssertThrowsError(try NearbyFileEnvelope.open(source: sealed, to: output, key: key, bytes: 0))
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }

    func testRefusesNonregularInputAndNeverReplacesDestination() throws {
        let source = url("in"), link = url("link"), sealed = url("sealed"), output = url("out"), key = NearbyFileEnvelope.makeKey()
        let original = Data("keep".utf8)
        try original.write(to: source)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: source)
        for invalid in [link, directory!] {
            XCTAssertThrowsError(try NearbyFileEnvelope.seal(source: invalid, to: sealed, key: key))
            XCTAssertFalse(FileManager.default.fileExists(atPath: sealed.path))
        }
        XCTAssertThrowsError(try NearbyFileEnvelope.seal(source: source, to: sealed, key: Data(count: 16)))
        XCTAssertThrowsError(try NearbyFileEnvelope.seal(source: source, to: source, key: key))
        XCTAssertThrowsError(try NearbyFileEnvelope.seal(source: source, to: link, key: key))
        XCTAssertEqual(try Data(contentsOf: source), original)
        let bytes = try NearbyFileEnvelope.seal(source: source, to: sealed, key: key)
        try original.write(to: output)
        XCTAssertThrowsError(try NearbyFileEnvelope.open(source: sealed, to: output, key: key, bytes: bytes))
        XCTAssertEqual(try Data(contentsOf: output), original)
    }

    func testCancelledTaskDoesNotPublishAFile() async throws {
        let source = url("in"), output = url("out"), key = NearbyFileEnvelope.makeKey()
        try Data([1]).write(to: source)
        let task = Task.detached {
            withUnsafeCurrentTask { $0?.cancel() }
            return try NearbyFileEnvelope.seal(source: source, to: output, key: key)
        }
        do {
            _ = try await task.value
            XCTFail("cancelled seal succeeded")
        } catch is CancellationError { }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }
}
