# FakeTCP changes: design and validation

This records the initial implementation and its original packaging. The current
cellular fix, upstream merges and revised manual build workflow are recorded in
[cellular-faketcp-validation.md](cellular-faketcp-validation.md).

This work starts from `astrivin/tsubasa` main at
`ceb8c995f8ca15512882432b69fe1b88aa65be84` and `astrivin/yamabiko` main at
`7cd82a36387d7461ee9e70f83fcc2c2189bdebc4`. Both feature branches are named
`feat/faketcp-android-forward`. The reference is `astrivin/hysteria`'s
`faketcp` branch at `7121191417007c00307ee5916c68e7d455462416`.

## Decisions made before implementation

The protocol's packet, FEC and stream layers stay in place. The Hysteria code
is a reference for socket reservation and firewall lifetime, not a replacement
wire protocol.

- Use raw OUTPUT RST suppression before conntrack. Match a client's fixed
  destination instead of its changing source port. Share rules inside one
  process by reference count and use private tags/tables across processes.
- Let the kernel allocate a TCP port with a bind-only socket, keeping that
  socket until the raw wire closes. This prevents collisions with real TCP
  sockets and respects the system's port allocation policy.
- Add the outer IPv6 address family without changing inner tunnel routing or
  promising new Android VPN integration. Keep the IPv4 Endpoint constructor
  and the existing Windows IPv4 WinDivert path.
- Prefer a fixed set of FakeTCP candidate flows and the existing loss/RTT
  measurements with `Carry(1)`. This adds less state than importing the UDP
  dynamic explorer and avoids unnecessary data reordering across candidates.
- Preserve existing TLS look and port-range/session-hop behavior. Every
  added TLS-shaped flow joins the original session through the existing path
  handshake API. No cryptographic algorithm or parameter is changed.
- Reuse reliable streams for local TCP forwards. Explicitly allow only the
  server's configured TCP IP:port endpoints; do not broadly disable the
  existing local-target policy.
- Preserve the upstream Go module paths. Yamabiko selects the fork with an
  immutable `replace` version, avoiding an import-path rewrite.

## Confirmed problems and regressions

| Problem | Evidence and verification |
| --- | --- |
| Updating a FakeTCP read deadline did not wake a blocked read | The new deadline test was injected into the unchanged baseline with a Go overlay. It failed with `changing a deadline did not wake an already blocked read`; the new implementation passes, including race checking. |
| Updating a fanned multiWire deadline did not wake a blocked read | A separate overlay reproduced the wait after `SetReadDeadline(time.Now())`. The new notification channel wakes readers and handles extending or clearing the deadline, including changes concurrent with an old timer firing. The new cases pass three consecutive race-detector runs. |
| Firewall rule ownership could be lost when one of two users exited | The former check-before-insert design reused one tagged rule without counting its users. The new mock tests cover two holders, independent owners, IPv4/IPv6 scope, partial nft rollback and cleanup errors. |
| Client source ports were selected without reserving them | The previous helper selected 32768–65535. New IPv4 and IPv6 tests actually bind TCP sockets, check reservation conflicts and verify release. |
| The configured listening IP was discarded | The former relay passed only a port range. The new address is passed to the raw bind and receive filter, with address-family and packet-filter tests. |
| Manual size windows did not include FakeTCP header differences | Before the fix, a 269-byte application packet emitted an IP packet of length 340 inside the configured 340–560 exclusion window. The same regression now passes for IPv4 and IPv6. |
| TLS look ignored a smaller MTU | The former 1400-byte segment becomes a 1460-byte IPv6 packet even with a 1232-byte configured budget. New bounded segmentation/reassembly tests cover the 1280-byte outer MTU, reversed delivery, loss of either required prefix segment and retransmitted hello recovery. |
| Replaced wires could retain firewall rules after `WireClosed` | The regression first failed with `wire 0 remained open after WireClosed`. Shutdown now closes both current and draining wires before releasing the client's destination-rule holds; late reconnects are refused. |
| SOCKS startup failures returned before wire cleanup | With the old `socksmode.go` overlaid, a busy listening port left the captured real socket open in all ten runs. The new code waits for wire cleanup; the regression passes with the race detector. |

The forwarding review also tested a suspected remote-sender leak after a
local TCP RST. It did **not** reproduce: the existing stream receiver sends a
reset when data arrives after the read side is closed. The end-to-end test
was retained, and no speculative reset adapter was added.

## Controlled path-selection evaluation

`TestFakeTCPMeasuresPathsAndUsesTheBest` runs the actual session, relay and
path-selection code. A datagram adapter replaces privileged raw TCP I/O;
three candidates have 35%, 2% and 20% simulated loss in each direction.
One observed run produced:

| Mode | Echoes returned / sent | Delivery |
| --- | ---: | ---: |
| One initial path | 364 / 856 | 42.5% |
| Three measured candidates, one preferred data path | 788 / 815 | 96.7% |

The increase is 54.2 percentage points for this controlled scenario. Steady
transmit counts were `[31, 826, 31]` and receive-side counts `[33, 811, 32]`,
with one active data path: the other candidates primarily carried probes.
Counts vary with scheduling; the regression checks the selection and the
delivery improvement rather than an exact throughput number.

This is not a measurement of a public route, conntrack, GRO or phone radio
performance. No changes to the FEC algorithm, congestion controller, global
offload settings or general rate limits were retained without such evidence.

## Functional coverage

The new tests cover:

- Raw IPv4/IPv6 packet lengths and checksum vectors, the existing handshake,
  out-of-order datagrams, IPv6 pktinfo reconstruction and both BPF programs.
- Kernel-selected and explicitly reserved source ports; shared rule lifetime,
  separate rule owners, nft rollback and cleanup errors.
- SNI on all three paths, one server application session, candidate failure
  preserving the established path, and payload limits at 1452 and 1232.
- Exact TCP destination allowlisting while UDP and other local targets remain
  restricted.
- Forwarded requests and responses, TCP half-close, local RST, idle-connection
  cancellation, listener rollback and configuration round trips.
- Shutdown during make-before-break and existing stream handover behavior.

The baseline `internal/stream` package took 224.376 seconds and the baseline
`relay` package 358.312 seconds in this environment. Initial runs using a
three-minute whole-package timeout therefore expired; rerunning each with a
ten-minute timeout passed. A shorter test-run timeout is not evidence of a
protocol deadlock.

Builds use the repository's Go 1.27.3 toolchain. `actionlint` validates both
manual workflows. The documentation's TOML blocks are parsed with this
project's `conf.Parse`, including its single-line array requirement.

Cross-compilation passed for all four server commands on Linux amd64/arm64,
Windows amd64, macOS amd64/arm64 and FreeBSD amd64/arm64. Yamabiko passed the
same seven targets and native Android arm64 with `CGO_ENABLED=0`. These are
CLI builds; compiling the Windows Flutter panel was not performed here.

### Final local results

| Check | Result |
| --- | --- |
| Core full `go test -p 2 -timeout 10m ./...` | Passed; the stream and relay packages took 228.678 and 357.863 seconds. The final multiWire deadline edit was additionally checked with the focused race tests described above. |
| Yamabiko full tests with `GOWORK=off` | Passed, including `internal/yamabiko` in 12.090 seconds. The core came from the downloaded fork version, not the adjacent workspace. |
| `go vet ./...` | Passed for both repositories. |
| Raw packet/firewall unit tests with `-race` | Passed; these do not install host firewall rules. |
| Path selection, TLS look, candidate failure, shutdown and multiWire deadline tests with `-race` | Passed together in 31.640 seconds; the final deadline timer cases also passed three repeated runs. |
| Forwarding and SOCKS startup cleanup tests with `-race` | Passed three repeated runs. |
| Core release packaging | Linux amd64 tar.gz and Windows amd64 zip built successfully, including licenses and both new guides. |
| Independent client release packaging | Linux amd64, Windows amd64 CLI and Android arm64 built with `GOWORK=off` and `WITH_GUI=0`; archive contents, executable modes and checksum manifests passed. |

All three independently packaged client binaries report the replacement
`github.com/astrivin/tsubasa v0.0.0-20261220083550-6905dd8b945f` in `go version -m`.
The Android binary is AArch64 ELF64 PIE with `/system/bin/linker64`,
`GOOS=android`, `GOARCH=arm64` and `CGO_ENABLED=0`.

The first GitHub Actions builds also completed successfully:

- [Core Build #1](https://github.com/astrivin/tsubasa/actions/runs/50602687290):
  Linux amd64, artifact `tsubasa-linux-amd64`, code commit `6905dd8b945f`.
- [Client Build #1](https://github.com/astrivin/yamabiko/actions/runs/50603009647):
  Linux amd64 CLI, artifact `yamabiko-linux-amd64-cli`, commit `6103bcf06861`.

These push-triggered bootstrap runs registered the workflows on the feature
branches. Later builds can select a target with `workflow_dispatch`.

## Commands to reproduce

For a checkout of both feature branches while developing together:

```sh
go work init ./tsubasa ./yamabiko
(cd tsubasa && go test -p 2 -timeout 10m ./... && go vet ./...)
(cd yamabiko && go test -p 2 -timeout 10m ./... && go vet ./...)
(cd tsubasa && go test -race ./internal/faketcp -count=1)
(cd tsubasa && go test -race ./relay ./internal/mimic \
  -run 'FakeTCP|TLSSegments|MultiWire|ClientCancellation' -count=1)
(cd yamabiko && go test -race ./internal/yamabiko \
  -run 'Test(TCPForward|SocksStartupFailure)' -count=3)
```

The `go.work` file is local development scaffolding, not committed. An
independent Yamabiko checkout uses its pinned fork dependency instead.

## What has not been verified here

The execution environment permits creating a user/network namespace but
refuses netlink sockets with `Operation not permitted`. It cannot bring up
the namespace's loopback interface or install its firewall rules. Actual
raw TCP/firewall tests therefore remain opt-in with `TSUBASA_TEST_NETNS=1`;
ordinary tests do not modify the host firewall.

On a Linux host with the necessary permissions and iptables/ip6tables or nft,
compile before entering an isolated network namespace, then run the kernel
tests there:

```sh
go test -c -o faketcp.test ./internal/faketcp
sudo unshare --net sh -ec '
  ip link set lo up
  TSUBASA_TEST_NETNS=1 ./faketcp.test -test.v -test.timeout 60s
'
```

The opt-in tests include raw IPv6 receive/pktinfo, IPv6 listener port ranges,
bidirectional echo, automatic ports and eventual guard release after close.
They have been compiled but were not executed here. Public IPv6 routing,
actual conntrack behavior, Android devices, WSL2 and the Windows GUI runtime
must not be represented as tested by the unit tests or cross-builds.

At this initial revision, a workflow-file push registered the build workflow on
the feature branch. The current workflow is manual-only and selects a source
commit and multiple targets; see the follow-up record linked above. The GUI
choice uses the existing Windows amd64 Flutter runner and does not add a new
desktop or Android GUI implementation.
