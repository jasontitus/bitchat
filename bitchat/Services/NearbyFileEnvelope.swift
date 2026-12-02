// SPDX-License-Identifier: Unlicense
import CryptoKit
import Darwin
import Foundation

/// V1: magic/version, uint64 BE plaintext length, 32-byte random salt, then
/// fixed-size AES-256-GCM records (ciphertext || 16-byte tag). HKDF binds the
/// entire header to each tag. The record index is its implicit nonce; neither
/// records nor headers can be spliced between independently sealed files.
/// Even the empty file has one authenticated record.
enum NearbyFileEnvelope {
    static let filename = "payload.bin"
    static let maxBytes: Int64 = 4 * 1024 * 1024 * 1024
    private static let magic = Data([0x42, 0x43, 0x4e, 0x46, 0x01]) // BCNF, v1
    private static let headerSize = magic.count + 8 + 32
    private static let domain = Data("bitchat.nearby-file.envelope.v1".utf8)
    private static let chunkSize = 256 * 1024
    private static let tagSize = 16

    static func makeKey() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    static func encryptedSize(for bytes: Int64) -> Int64? {
        guard (0...maxBytes).contains(bytes) else { return nil }
        let records = max(1, (bytes + Int64(chunkSize) - 1) / Int64(chunkSize))
        return Int64(headerSize) + bytes + Int64(tagSize) * records
    }

    static func isSafeName(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= Int(UInt8.max) else { return false }
        // Also check compatibility forms, e.g. fullwidth slash or a hidden
        // dotfile disguised with a fullwidth dot. Do not rewrite the filename.
        let normalized = name.precomposedStringWithCompatibilityMapping
        guard normalized.unicodeScalars.first != ".", normalized.unicodeScalars.last != ".",
              normalized.unicodeScalars.first?.properties.isWhitespace == false,
              normalized.unicodeScalars.last?.properties.isWhitespace == false else { return false }
        for scalar in name.unicodeScalars {
            if scalar.properties.isDefaultIgnorableCodePoint { return false }
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: return false
            default: break
            }
        }
        return !normalized.unicodeScalars.contains {
            switch $0.value {
            case 0x2f, 0x5c, 0x3a, 0x2044, 0x2215, 0x2216, 0x29f5, 0x29f8: return true
            default: return false
            }
        }
    }

    /// Source and destination must be local, app-owned paths. Never replaces a
    /// destination; neither symlink sources nor non-regular sources are accepted.
    @discardableResult
    static func seal(source: URL, to output: URL, key: Data) throws -> Int64 {
        guard key.count == 32 else { throw CryptoKitError.incorrectKeySize }
        return try withInput(source) { input, bytes in
            guard encryptedSize(for: bytes) != nil else { throw CocoaError(.fileReadTooLarge) }
            var header = magic
            withUnsafeBytes(of: bytes.bigEndian) { header.append(contentsOf: $0) }
            header.append(makeKey())
            let recordKey = derive(key, header: header)
            try withOutput(output) { file in
                try file.write(contentsOf: header)
                try forRecords(bytes) { count, nonce in
                    let plain = try readExactly(count, from: input)
                    let box = try AES.GCM.seal(plain, using: recordKey, nonce: nonce)
                    // CryptoKit provides combined for every 12-byte nonce.
                    guard let combined = box.combined else { throw CryptoKitError.incorrectParameterSize }
                    try file.write(contentsOf: combined.dropFirst(12))
                }
                try requireEOF(input)
            }
            return bytes
        }
    }

    static func open(source: URL, to output: URL, key: Data, bytes: Int64) throws {
        guard key.count == 32 else { throw CryptoKitError.incorrectKeySize }
        guard let expectedSize = encryptedSize(for: bytes) else { throw CocoaError(.fileReadCorruptFile) }
        try withInput(source) { input, size in
            guard size == expectedSize else { throw CocoaError(.fileReadCorruptFile) }
            let header = try readExactly(headerSize, from: input)
            let declared = header.withUnsafeBytes { Int64(bigEndian: $0.loadUnaligned(fromByteOffset: magic.count, as: Int64.self)) }
            guard header.starts(with: magic), declared == bytes else { throw CocoaError(.fileReadCorruptFile) }
            let recordKey = derive(key, header: header)
            try withOutput(output) { file in
                try forRecords(bytes) { count, nonce in
                    let record = try readExactly(count + tagSize, from: input)
                    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: record.prefix(count), tag: record.suffix(tagSize))
                    try file.write(contentsOf: AES.GCM.open(box, using: recordKey))
                }
                try requireEOF(input)
            }
        }
    }

    private static func derive(_ key: Data, header: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key), salt: header, info: domain, outputByteCount: 32)
    }

    private static func forRecords(_ bytes: Int64, _ body: (Int, AES.GCM.Nonce) throws -> Void) throws {
        var remaining = bytes
        var index: UInt32 = 0
        repeat {
            try Task.checkCancellation()
            let count = Int(min(Int64(chunkSize), remaining))
            try autoreleasepool {
                var nonce = Data(repeating: 0, count: 8)
                withUnsafeBytes(of: index.bigEndian) { nonce.append(contentsOf: $0) }
                try body(count, AES.GCM.Nonce(data: nonce))
            }
            index += 1
            remaining -= Int64(count)
        } while remaining > 0
    }

    private static func readExactly(_ count: Int, from file: FileHandle) throws -> Data {
        if count == 0 { return Data() }
        guard var data = try file.read(upToCount: count), !data.isEmpty else { throw CocoaError(.fileReadCorruptFile) }
        while data.count < count {
            guard let rest = try file.read(upToCount: count - data.count), !rest.isEmpty else { throw CocoaError(.fileReadCorruptFile) }
            data.append(rest)
        }
        return data
    }

    private static func requireEOF(_ file: FileHandle) throws {
        guard try file.read(upToCount: 1)?.isEmpty != false else { throw CocoaError(.fileReadCorruptFile) }
    }

    private static func handle(_ url: URL, flags: Int32) throws -> FileHandle {
        guard url.isFileURL else { throw CocoaError(.fileReadUnsupportedScheme) }
        return try url.withUnsafeFileSystemRepresentation { path in
            guard let path else { throw CocoaError(.fileReadInvalidFileName) }
            let fd = Darwin.open(path, flags | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }
    }

    private static func withInput<T>(_ url: URL, _ body: (FileHandle, Int64) throws -> T) throws -> T {
        try Task.checkCancellation()
        let input = try handle(url, flags: O_RDONLY | O_NONBLOCK)
        defer { try? input.close() }
        var info = stat()
        guard fstat(input.fileDescriptor, &info) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        guard (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { throw CocoaError(.fileReadUnsupportedScheme) }
        return try body(input, info.st_size)
    }

    private static func withOutput(_ url: URL, _ body: (FileHandle) throws -> Void) throws {
        let file = try handle(url, flags: O_WRONLY | O_CREAT | O_EXCL)
        do {
            #if os(iOS)
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
            #endif
            try body(file)
            try file.close()
            try Task.checkCancellation()
        } catch {
            try? file.close()
            // Caller owns the directory; unlink only the exclusively created entry.
            url.withUnsafeFileSystemRepresentation { if let path = $0 { _ = Darwin.unlink(path) } }
            throw error
        }
    }
}
