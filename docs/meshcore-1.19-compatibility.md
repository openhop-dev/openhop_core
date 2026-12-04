# MeshCore 1.19.0 compatibility

Compared on 2026-12-04:

- Core base: `upstream/dev` at `63f9d30` (1.1.4.dev9).
- Previous compatibility work: [MeshCore 1.18.0](meshcore-1.18-compatibility.md),
  MeshCore `81dbae59`.
- Release: MeshCore `a2921870ce51`, shared by `companion-v1.19.0`,
  `repeater-v1.19.0`, and `room-server-v1.19.0`.

The source comparison covers `src/`, `examples/companion_radio/`,
`examples/simple_repeater/`, `examples/simple_room_server/`, and `docs/`
(`git diff companion-v1.18.0 companion-v1.19.0`). Most of the release's
commits are GPS, display, and board work.

## Changes in Core

| Firmware change | Core change |
| --- | --- |
| Transport code zero matches the wildcard only when the wildcard does not deny the packet (`bd882a2aa`, `RegionMap::findMatch`). | `RegionMap.find_match` honours the wildcard deny flags for code zero. A denied scope-zero TRANSPORT_FLOOD captures as "scope unknowable", like an unresolved code. This replaces the 1.18 behaviour, which ignored the flag. |
| The receive region is kept for the life of the packet (`recv_pkt_region`). | `capture_recv_region` stores the matched entry on the packet (`_recv_region_entry`): the matched region for TRANSPORT_FLOOD, the wildcard for an allowed plain FLOOD, otherwise none. Request handlers that declare a `packet` parameter receive the packet, so an application can read it. |
| Peer text must be UTF-8 followed only by zero padding (`mesh::isValidUtf8TextAndPadding`). | `protocol.text_guard.is_valid_utf8_text_and_padding` is a byte-exact port, checked against a C++ build of the firmware function over 80,000 inputs. Inbound peer text that fails is dropped before the `sync_since` update, the ACK, and delivery. `TextMessageHandler` gains `plaintext_veto_fn` and `on_invalid_text_fn` hooks that run before the ACK is scheduled, so a server application can apply its own gates first. |
| Servers do not answer their own replies (`ReplyEchoGuard.h`). | `protocol.text_guard.ReplyEchoGuard`: 16 FNV-1a slots over the reply header and text, with test vectors from the C++ class. Applications note each reply before sending it. |
| REQ replay protection uses its own timestamp (`last_req_timestamp`). | `ProtocolRequestHandler` checks and advances `last_req_timestamp`, not the login watermark. `replay_mode="repeater"` accepts newer timestamps only and advances after a non-empty reply; `replay_mode="room"` accepts equal timestamps and advances before dispatch. |
| New constants: `REQ_TYPE_SUBSCRIBE` (0x08), `REQ_TYPE_UNSUBSCRIBE` (0x09), `ERR_EVENT_DIAG1` and the error-event bits. | Added to `protocol.constants`. |
| SX126x drops a packet whose explicit header says it has no CRC (`c79500e6a`). | The direct SX1262 driver reads register `0x076B` bit 4 while claiming a completed receive, on both the receive task and the pre-transmit drain. A packet without CRC is dropped and counted as a receive error. If the register cannot be read, the packet is kept. |
| A contact name from the app is cut to 31 bytes (`name[31] = 0`). | `CMD_ADD_UPDATE_CONTACT` cuts the name to 31 bytes. |
| A `CMD_SEND_CHANNEL_TXT_MSG` shorter than seven bytes falls through to `ERR_CODE_UNSUPPORTED_CMD`. | Same reply; previously `ERR_CODE_ILLEGAL_ARG`. |
| Companion `tz.offset` is a float. | Any finite value in -12..+14 is kept. `get` prints two decimals for an odd number of quarter hours, one otherwise. Stored integers load unchanged. Values that 1.18 wrapped through `int8_t` are refused, as in 1.19. |
| Companion `adc.multiplier` CLI. | A host has no battery ADC, so Core answers as firmware does on a board without one: `Error: unsupported`, or `Error, must be from 0 to 10` for a value outside that range. |
| All-zero public keys are empty contact slots and are skipped in every lookup (`060fd2193`). | The contact store refuses an all-zero key on insertion and drops such rows on load. `CMD_ADD_UPDATE_CONTACT` replies `ERR_CODE_ILLEGAL_ARG`. |

The companion protocol version stays **14**: the release adds no command,
push code, or payload type.

## Gaps closed alongside this release

Found while comparing the release; present before 1.19.

| Firmware behaviour | Core change |
| --- | --- |
| An ACK for one of our messages that arrives by flood, from a contact with a known direct path, triggers a reciprocal path (`BaseChatMesh::onAckRecv`, `handleReturnPathRetry`). | The companion tracks the recipient of each pending ACK and hands such an ACK to the return-path teacher, which applies the same known-path test and settle delay. ACK listeners that declare a `packet` parameter receive the ACK packet. |
| A room server's `GET_STATUS` reply is a 52-byte `ServerStats` ending in `n_posted` and `n_post_push`. | The typed status parser reads that layout when the responding contact is a room server. The bytes forwarded to the app are unchanged. |

## Left to the Repeater application

The Repeater uses the Core hooks above for: real error-event flags and DIAG1,
UTF-8 validation and the echo guard on server text, the room REQ handler and
status layout, scope-zero TRANSPORT_FLOOD forwarding, the read-only password
and shared logins, telemetry SUBSCRIBE/UNSUBSCRIBE with periodic pushes, and the
new CLI commands. Those changes live in the Repeater repository.

Deferred by decision: the separate `flood.max.unscoped` and `flood.max.advert`
hop limits. The Repeater policy engine covers much of their purpose; adopting
firmware's limits needs a migration because openHop's `max_flood_hops=0` means
no cap, where firmware's 0 blocks forwarding.

## Not applicable

| Firmware change | Assessment |
| --- | --- |
| GPS (`GpsGuard`, `CommonGpsPrefs` CLI), displays, e-ink, buzzer, BLE name, new boards, CC310 mutex | Hardware and firmware UI; no Core surface. |
| mDNS advertising of `_meshcore._tcp` | Only for discovering TCP companions. Connections to an explicit address keep working. Core's TCP listener could publish the service later. |
| `MeshEventListener` and virtual-method refactors, `getRecentlyHeard` removal | Internal firmware structure. |
| Negative-length group send fix | A C integer issue; Python lengths cannot be negative. |
| Signed TX power | Core already stores TX power signed. |
| `room.post` | Documentation only. |
| Sensor-role changes (LPP GPS movement, read-only hides location, blank guest password disables guest) | Core has no sensor-server role. |
| Repeater min/max/avg history | Reverted before the release. |
| No-CRC drop on KISS, USB, and TCP radios | Those radios do it only if their modem firmware does; Core sees only what the modem delivers. |

## Known divergences

- A room server keeps openHop's stricter `allow_read_only` login: openHop
  grants the read-only guest fallback only for a blank password, while
  firmware rooms also grant it for an incorrect non-blank password. This is a
  deliberate choice, not a release delta.
- An application that relays for a room server follows the repeater's flood
  policy for scope-zero packets. Firmware rooms use the wildcard deny flag only
  to capture the receive scope.

## Validation boundary

Validation on Python 3.12: **3,025 passed** with the repository's pytest
configuration. The new SX1262 tests run outside the deselected concurrency
file. Black, isort, and flake8 pass on changed files.

The UTF-8 check and the echo-guard hash were compared with C++ builds of the
firmware functions. The `RepeaterStats` and `ServerStats` layouts were checked
against the firmware structs.

This is source and Python test validation. It does not establish live firmware,
app interoperability, RF behaviour, or hardware persistence.
