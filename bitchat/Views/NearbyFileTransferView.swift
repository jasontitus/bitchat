// SPDX-License-Identifier: Unlicense
import BitFoundation
import CoreTransferable
import SwiftUI
import UniformTypeIdentifiers

/// Export a *copy* using the native Files / Save panel. The representation is a file URL,
/// not a Data or FileDocument buffer; the verified source stays private until Save succeeds.
private struct NearbyFileExport: Transferable {
    let url: URL
    let peer: PeerID

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .data) { file in
            SentTransferredFile(file.url)
        }
        .suggestedFileName { $0.url.lastPathComponent }
    }
}

@MainActor
struct NearbyFileTransferView: View {
    let selected: PeerID
    let currentSelection: () -> PeerID?
    @ObservedObject var transfers = NearbyFileTransfers.shared
    @ThemedPalette private var palette
    @State private var picking = false
    @State private var recipient: PeerID?
    @State private var exporting = false
    @State private var export: NearbyFileExport?
    @State private var problem: String?

    private var canStart: Bool {
        transfers.phase == .idle || transfers.phase == .failed || transfers.phase == .completed
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            if transfers.matches(selected), let peer = transfers.peer, transfers.phase != .idle {
                HStack {
                    Label {
                        Text(verbatim: transfers.filename).lineLimit(1).truncationMode(.middle)
                    } icon: { Image(systemName: "doc") }
                    Spacer()
                    if transfers.phase != .preparing {
                        Text(verbatim: ByteCountFormatter.string(fromByteCount: transfers.bytes, countStyle: .file))
                    }
                }
                Text(verbatim: transfers.detail).foregroundStyle(palette.secondary)
                if transfers.phase == .receiving {
                    ProgressView(value: transfers.progress)
                        .accessibilityLabel("Receiving nearby file")
                }
                HStack {
                    actions(for: peer)
                }
            } else {
                sendButton
            }
        }
        .font(.callout)
        .buttonStyle(.bordered)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .themedSurface()
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            defer { recipient = nil }
            guard currentSelection() == selected, let recipient else { return }
            switch result {
            case .success(let url):
                guard canStart else { problem = Self.busyMessage; return }
                // The coordinator opens security scope synchronously, inside the picker callback.
                transfers.send(url, to: recipient)
            case .failure:
                problem = "Could not open the selected file. Choose it again."
            }
        }
        .fileExporter(isPresented: $exporting, item: export, defaultFilename: export?.url.lastPathComponent) { result in
            defer { export = nil }
            guard let export, current(export.peer), transfers.phase == .readyToSave,
                  transfers.receivedURL == export.url else { return }
            switch result {
            case .success: transfers.didSave(for: export.peer)
            case .failure: problem = "Could not save the file. Choose Save File to try another location."
            }
        } onCancellation: {
            export = nil
        }
        .alert("Nearby File", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(verbatim: problem ?? "")
        }
    }

    private static let busyMessage = "Finish or cancel the current nearby transfer before sharing another file."

    private var sendButton: some View {
        Button {
            guard currentSelection() == selected else { return }
            guard canStart else { problem = Self.busyMessage; return }
            guard NearbyFileChannel.isAvailable(to: selected),
                  let identity = NearbyFileChannel.authenticatedPeer(for: selected) else {
                problem = "Connect to a nearby peer who supports file transfers over a secure mesh session."
                return
            }
            recipient = identity
            picking = true
        } label: {
            Label("Send Nearby File", systemImage: "doc.badge.arrow.up")
        }
    }

    private func current(_ peer: PeerID) -> Bool {
        currentSelection() == selected && transfers.matches(selected) && transfers.peer == peer
    }

    @ViewBuilder private func actions(for peer: PeerID) -> some View {
        switch transfers.phase {
        case .offered:
            Button("Accept") { if current(peer) { transfers.accept(from: peer) } }
            Button("Decline", role: .destructive) { if current(peer) { transfers.cancel(for: peer) } }
        case .readyToSave:
            Button("Save File") {
                guard current(peer), let url = transfers.receivedURL else { return }
                export = NearbyFileExport(url: url, peer: peer)
                exporting = true
            }
            Button("Discard", role: .destructive) { if current(peer) { transfers.cancel(for: peer) } }
        case .preparing, .offering, .connecting, .receiving:
            Button("Stop Transfer", role: .destructive) { if current(peer) { transfers.cancel(for: peer) } }
        case .failed, .completed:
            sendButton
            Button("Dismiss") { if current(peer) { transfers.cancel(for: peer) } }
        case .idle:
            sendButton
        }
    }
}
