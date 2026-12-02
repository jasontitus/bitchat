# LocalSwarm development probe

The debug probe tests the transport in isolation. For actual files, use the file control in a nearby private chat. Both Xcode app targets and SwiftPM use the independent Apache 2.0 engine in `../localswarm`; no engine sources are vendored. Use LocalSwarm commit `6963ddfbeef3ed5184a405c2316e679169fde43a` or a successor with the hosting lifecycle fixes and `cacheHostedManifests` opt-out.

Build Debug on macOS or iOS, then Settings → Developer: LocalSwarm transport probe. On A, host a unique synthetic 16 MiB fixture. Share the displayed random 256-bit capability out of band with B. On B, paste the ticket, receive and verify; compare link kind, speed, and elapsed time. Grant Local Network permission, enable Wi-Fi and keep both devices awake. The probe does not exercise private chat signaling.

The probe uses protected QUIC, checks the received manifest against the ticket before downloading, and disables diagnostics and hosted-manifest caching. It does not import user files or send tickets in chat. Closing the probe or preparing for panic stops discovery, cancels downloads and invalidates pending hosts before they can advertise. Hashing or network I/O already in flight may still finish: temporary-file cleanup is best effort, not a panic-wipe guarantee. Bonjour IDs and sizes remain observable.

Run `swift test --filter LocalSwarmProbeTicketTests` here and `swift test --package-path ../localswarm --filter ManifestCacheTests` for cache behavior. Use two devices for the protected transfer and BLE coexistence checks; unit tests do not establish either.

To exercise private-chat file sharing instead of the debug probe, build the iOS scheme for testing and install that build on both unlocked phones. Run `bash scripts/test-nearby-file-pair.sh SENDER_UDID RECEIVER_UDID APP_BUNDLE_ID PATH_TO_XCTESTRUN`. The Mac exchanges public identities only. The recipient declines the first offer, accepts the second, and compares the received and exported bytes. Each phone produces its own XCTest result.
