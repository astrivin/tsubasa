# Android cellular FakeTCP: design and validation

This follow-up starts from `astrivin/tsubasa` at `15c4038` and
`astrivin/yamabiko` at `6103bcf`, on the default branch
`feat/faketcp-android-forward` in both repositories.

## Upstream integration

Merge commits retain both histories rather than replacing either tree:

- tsubasa upstream `main`: `608a233295623c53d538a95b15e453c0af8a44a1`.
- yamabiko upstream `main`: `e0449e7d1aaf60c1e9f36d26b8ea8be2ca3c59cb`.

The core's upstream FEC, reliable-stream changes, changelog and release record
are retained unchanged. Yamabiko retains the upstream dependency requirement,
resolver test fix, GUI version and mobile project configuration. The existing
fork's Android CLI, IPv6 FakeTCP, measured paths, TLS look, forwarding and
firewall lifecycle remain in place. The only merge conflict was in `go.sum`;
the final dependency sums are regenerated from the pinned fork dependency.

## Cellular receive design, selected before implementation

The supplied device diagnosis reports correctly acknowledged SYN-ACKs with
`PACKET_AUXDATA.tp_status = 9`, including `TP_STATUS_CSUMNOTREADY`, and a TCP
checksum field containing the folded pseudo-header sum. Strict validation of
those unfinished bytes fails before the Endpoint receives the packet.

The existing backend uses `AF_INET` / `AF_INET6` raw sockets. `PACKET_AUXDATA`
belongs to `AF_PACKET`, so setting that option on the existing socket would
not expose its metadata. The Android kernel's `IP_CHECKSUM` control message
only covers `CHECKSUM_COMPLETE`; it cannot distinguish `CHECKSUM_PARTIAL`
from an ordinary packet without that metadata.

Three approaches were evaluated:

| Approach | Decision |
| --- | --- |
| Replace reception with `AF_PACKET` and propagate auxiliary status | Precise metadata, but changes receive descriptors, filtering, fragmentation, IPv6 extension-header handling and shutdown. Too broad for this diagnosed compatibility fix. |
| Remove all receive TCP checksum validation | Small, but also removes ordinary bad-checksum rejection and changes the portable Endpoint / Windows behavior. |
| Recognize the exact observed pseudo-header seed at the Linux receive boundary | Selected. Keeps the receive architecture, normal validation and portable parser; handles the reported cellular packet representation. |

`rawSock.take` still parses and validates first. Only after all structure and
length checks succeeded and the remaining error is `errChecksum` does the
Linux helper compare the checksum field to the packet's exact folded
pseudo-header sum. A match is completed in the receive buffer before the
existing strict Endpoint parser sees it again. IP-declared packet length is
respected, including IPv4 options and trailing buffer padding. Outgoing
checksums, Windows reception, ordinary `parsePacket`, and `SendRaw` validation
are unchanged. No setting, system offload toggle or new socket is introduced.

**Boundary:** matching bytes are a compatibility recognition, not proof of
kernel offload metadata or of payload integrity. A damaged packet retaining
that same seed cannot be distinguished from a legitimate partial-checksum
packet by this raw interface. Other invalid full checksums remain rejected.
This implementation does not claim to have read `tp_status`.

## Confirmed additional defects

Two independent regressions were reproduced before changing production code:

1. A client accepted a SYN-ACK whose acknowledgment did not equal its initial
   sequence plus one; the server similarly accepted an incorrect final ACK.
   Both checks are now explicit. Tests include 32-bit wraparound and a lost
   final pure ACK followed by later data, preserving the datagram behavior.
2. A listener retained an Endpoint in `stateClosed` after a valid RST. A new
   SYN reusing the same source IP and port was sent to that closed instance
   until idle eviction. Closed instances are now removed promptly, only if
   the map still refers to the same instance. Reconnection uses the original
   admission and handshake path; active peers are not replaced by late SYNs
   or invalid RSTs.

The pre-fix tests reported `correct SYN-ACK with partial checksum was dropped
before establishment`, incorrect ACK acceptance, and
`new SYN left reused port on old peer: same=true state=4`.

## Regression coverage

- IPv4 and IPv6 partial SYN, SYN-ACK, final ACK and bidirectional payloads,
  including odd, even and empty lengths.
- The receive callback reaches the actual strict Endpoint parser, covering
  both former checksum rejection points.
- Normal complete checksums pass unchanged; corrupted full checksums,
  truncation, invalid data offsets and wrong destination addresses/ports do
  not reach the callback.
- A valid full checksum coincidentally equal to the partial seed remains
  unchanged.
- Wrong handshake acknowledgment numbers, wraparound and data following a
  lost pure ACK.
- IPv4/IPv6 source-port reuse after valid Reset, active-peer preservation,
  and renewed admission checks.
- Existing measured paths, TLS look, shutdown, forwarding and half-close tests.

Focused checksum / handshake race regressions and listener reconnection race
regressions each passed ten runs. The complete FakeTCP race suite also passed.
Windows amd64 and Android arm64 FakeTCP test binaries cross-compiled. The
Android binary is an AArch64 PIE using `/system/bin/linker64`.

## Build workflow changes

`Build` is manual-only. `commit` selects a source branch, tag or full SHA;
the preparation job resolves it once to an immutable SHA for every matrix
job. `targets` accepts a comma/whitespace-separated list or `all`, validates
it and removes duplicates. The client also has `gui`; a GUI build requires
`windows-amd64` in the selected targets.

Build commands are in the workflow so older source commits need no new
helper script. Binary names use `command-os-arch[.exe]`. CLI artifacts contain
only executables, with no nested release archive, configuration, documentation
or checksum manifest. The original complete release packager is unchanged.

Flutter GUI is a separate minimal runtime artifact: its core and panel EXEs,
required DLLs and `data`. Omitting those runtime files would produce an
unusable GUI. The GUI's core keeps the filename `yamabiko.exe` that the panel
already expects. Unix executable bits must be restored after artifact ZIP
extraction with `chmod +x`.

All six workflows pass actionlint 1.7.12. Matrix validation covers seven
server cases and nine client cases; shell blocks pass `bash -n`. The actual
workflow shell produced the server's four Linux binaries and the client's
Android / Windows CLI binaries with the expected file set. The GUI collection
step was tested with a fixture; that is not a Flutter build or GUI runtime test.

The official `actions/checkout`, `actions/setup-go` and
`actions/upload-artifact` are updated to `v7`. Their actual `action.yml`
manifests declare `node24`; no forced-runtime environment variable masks an
older declaration. The existing other workflows retain their triggers and
logic. `subosito/flutter-action@v2` is composite; its current nested cache
action also uses Node 24.

## Reproduce

Use the Go version declared by `go.mod` (1.27.3 for this checkout):

```sh
go test -p 2 -timeout 10m ./...
go vet ./...
go test -race ./internal/faketcp -count=1
```

In a standalone yamabiko checkout, verify the downloaded fork dependency:

```sh
GOWORK=off go mod download
GOWORK=off go test -p 2 -timeout 10m ./...
GOWORK=off go vet ./...
GOWORK=off CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
  go build -trimpath -o yamabiko-android-arm64 ./cmd/yamabiko
go version -m yamabiko-android-arm64
```

See [the Chinese guide](faketcp-guide.zh-CN.md) for the revised Action inputs,
downloads and deployment commands.

## Verification boundary

The device log was not attached or available in this workspace; the supplied
diagnosis was reproduced with deterministic packets. No Android radio, actual
Wi-Fi/cellular transition, privileged raw-socket firewall integration or
Windows GUI runtime was exercised in this workspace. Unit tests and
cross-compilation must not be reported as a successful device retest.

The user reports that the preceding version already works on WSL2 and on
Android Wi-Fi. After replacing the executable, device verification should
cover cellular cold start, Wi-Fi to cellular, cellular to Wi-Fi, IPv4/IPv6 as
available, and existing SOCKS / TCP forwarding with the same configuration.

## Primary references

- [Linux checksum offload semantics](https://docs.kernel.org/networking/checksum-offloads.html)
- [Linux PACKET checksum status flags](https://www.kernel.org/doc/html/latest/networking/packet_mmap.html)
- [Android kernel IPv4 ancillary checksum handling](https://android.googlesource.com/kernel/common/+/refs/tags/android15-6.6.100_r00/net/ipv4/ip_sockglue.c)
- [checkout v7 runtime](https://github.com/actions/checkout/blob/v7/action.yml)
- [setup-go v7 runtime](https://github.com/actions/setup-go/blob/v7/action.yml)
- [upload-artifact v7 runtime](https://github.com/actions/upload-artifact/blob/v7/action.yml)
