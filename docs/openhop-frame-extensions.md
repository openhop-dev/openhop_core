# openHop Frame extensions

The companion Frame protocol openHop Core speaks is MeshCore's. This document
covers the handful of frames that are **not** — openHop-specific additions that
a firmware companion does not implement and will reject.

Everything here is confined to the app↔device Frame link. The RF packets these
frames produce are ordinary MeshCore packets: a firmware repeater, or a firmware
companion on the receiving end, cannot tell they were originated through an
extension.

## Design rules

- **Extensions ride on an existing command, never a new command number.**
  Command numbers are MeshCore's to allocate; taking an unused one now would
  collide the moment upstream uses it. The extensions below live in
  `CMD_SEND_CHANNEL_TXT_MSG` (3)'s `txt_type` byte with the high bit set.
  MeshCore's own `TXT_TYPE_*` values are 0–3 and the firmware answers anything
  that is not `TXT_TYPE_PLAIN` with `ERR_CODE_UNSUPPORTED_CMD` *before* it
  touches the radio — so an extension frame sent to a firmware device, or to an
  older openHop Core, fails cleanly rather than transmitting something
  unintended.
- **`FIRMWARE_VER_CODE` does not move for an extension.** That value states
  which MeshCore companion protocol version this device implements. Extensions
  do not change that answer, and inflating it would tell clients that
  unimplemented upstream commands exist.
- **Capability is negotiated explicitly.** A client must receive the exact
  marker below before sending any extension frame.

## Capability probe

Request payload (7 bytes):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | `CMD_SEND_CHANNEL_TXT_MSG` = `0x03` |
| 1 | 1 | `OPENHOP_CHANNEL_SCOPE_PROBE` = `0x81` |
| 2 | 5 | reserved; must be present and zero |

The five reserved bytes pad the probe to command 3's minimum parse length, so a
device without these extensions still reads a well-formed command 3 and replies
from its normal unsupported-`txt_type` branch.

Response payload (39 bytes):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | `RESP_CODE_OPENHOP_EXTENSION` = `0xF0` |
| 1 | 6 | ASCII `OHREG2` |
| 7 | 32 | this companion's public key |

The public key lets a client bind the answer to one identity: a single openHop
host can front several virtual companions, and capability is a property of the
device the client is actually talking to.

Other replies and what they mean:

| Reply | Meaning |
| --- | --- |
| `RESP_CODE_ERR` / `ERR_CODE_UNSUPPORTED_CMD` | firmware, or openHop Core without these extensions — do not send extension frames |
| `RESP_CODE_ERR` / `ERR_CODE_ILLEGAL_ARG` | the probe itself was malformed (wrong length, or non-zero reserved bytes) |
| `0xF0` with a marker other than `OHREG2` | a different contract revision — do not send extension frames |

`OHREG2` is a whole-contract version, not a per-frame one. Any incompatible
change to a layout on this page bumps the digit; a client must treat an
unrecognised marker as "no extensions", never as "close enough".

> An earlier unmerged draft (`openhop_repeater` PR #417) used `OHREG1` with a
> *normalized* region name on the wire instead of a key. That normalization
> conflated regions that MeshCore keeps distinct — see "Region names are
> case-sensitive" below — so the contract was re-versioned rather than
> redefined in place.

## Optional channel packet-hash receipt

This is an independent, opt-in contract with marker **`OHCH01`**. It does not
change the `OHREG2` scope probe, normal channel sends, or their replies. A client
must probe again for each connection and verify the returned full companion
public key against the identity it is connected to.

Read-only capability probe (7-byte request payload):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | command `0x03` |
| 1 | 1 | `OPENHOP_CHANNEL_HASH_PROBE` = `0x82` |
| 2 | 5 | reserved, all zero |

The probe returns `[0xF0][OHCH01][companion public key:32]` (39 bytes), or the
usual error frame. Older servers reject the high-bit subtype before sending
anything over RF. A short probe follows command 3's existing unsupported-command
mapping; a long probe or dirty reserved bytes returns `ERR_CODE_ILLEGAL_ARG`.
Unknown markers and rejected probes mean no support: use normal channel sends,
without a repeat count, rather than guessing from a version number.

Opt-in send (8–176-byte request payload):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | command `0x03` |
| 1 | 1 | `OPENHOP_CHANNEL_TXT_WITH_HASH` = `0x83` |
| 2 | 1 | channel index |
| 3 | 4 | message timestamp, little-endian uint32 |
| 7 | 1–169 | message text, UTF-8 |

The send uses the ordinary channel builder, scope, text truncation and transport
exactly once. Only the app↔device response changes. Empty text, embedded NULs,
invalid UTF-8 and an oversized payload are rejected before sending. Trailing
NULs are stripped, like normal command 3. The existing RF message-size limits
still apply, so 169 frame bytes is not a guarantee that the whole text fits on
air. As with the scoped extension, the TCP transport closes on an oversized
frame before the handler's own size check can run.

Successful response (44 bytes, **instead of** an OK frame):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | `RESP_CODE_OPENHOP_EXTENSION` = `0xF0` |
| 1 | 6 | ASCII `OHCH01` |
| 7 | 1 | channel index from the request |
| 8 | 4 | message timestamp from the request, little-endian uint32 |
| 12 | 32 | full packet hash returned by this send |

`0xF0` is a synchronous extension response, not an unsolicited push. No second
OK frame follows it. A missing channel or failed send retains command 3's
`ERR_CODE_NOT_FOUND` mapping. A legacy bridge that reports success as a boolean,
or cannot provide a valid 32-byte hash, returns **one OK frame** instead. This
means **sent, hash unavailable**, not a failed send: clients must never resend
automatically in an attempt to obtain the receipt. A disconnect or timeout after
requesting a send also leaves its outcome unknown; it must not trigger a silent
fallback to the normal command.

The receipt contains the existing packet fingerprint, not an ACK, sender
authentication or proof that another node received the message. For group text,
it is SHA-256 over `payload type || payload` and excludes the mutable route,
transport codes and path. Matching it against full raw `0x88` receive frames
therefore identifies copies even after relays append different paths. Clients
must reject malformed raw packets, exclude synthetic co-hosted local echoes,
and distinguish an unavailable or interrupted capture from zero repeats. Raw
frames over the companion frame limit and frames shed under queue pressure may
be omitted, so this is a count of observed copies, not a mesh-wide total.

### Hash receipts for scoped channel sends

Scoped receipts are a separate opt-in capability; `OHREG2` and `OHCH01` alone
do not advertise it. Probe with `[0x03][0x84][five zero bytes]`
(`OPENHOP_CHANNEL_SCOPED_HASH_PROBE`). The read-only response is
`[0xF0][OHSH01][companion public key:32]` (39 bytes). Validate the exact marker
and full companion identity on every connection, as with the normal hash probe.
Probe length, reserved-byte and identity checks are unchanged.

After that probe succeeds, send with `OPENHOP_CHANNEL_TXT_SCOPED_WITH_HASH`
(`0x85`) in place of the scoped send's `0x80` subtype. The remaining request
layout, 24–176-byte frame limit, key/text validation and per-message scope
behaviour are exactly those documented below. It uses the same scoped send
path once; it does not change default or transient scope settings.

Success returns the same 44-byte **`OHCH01` receipt** documented above, instead
of OK. Failed sends keep the scoped command's error mapping. A successful
legacy bridge without a usable hash returns one OK: sent, hash unavailable.
Never retry a send just to obtain a hash. The original `0x80` scoped command
continues to return only OK on success, including when its bridge has a hash.
Older servers reject the new subtypes without transmitting; clients must not
fall back to an unscoped send. A hash receipt is not RF reception evidence;
the same real-RX matching and local-echo exclusions still apply.

## Scoped channel text send

Sends one channel text message under a caller-supplied transport key, whatever
flood scope the device itself is configured for.

Request payload (24–176 bytes):

| Offset | Size | Value |
| --- | ---: | --- |
| 0 | 1 | `CMD_SEND_CHANNEL_TXT_MSG` = `0x03` |
| 1 | 1 | `OPENHOP_CHANNEL_TXT_SCOPED` = `0x80` |
| 2 | 1 | channel index |
| 3 | 4 | message timestamp, little-endian uint32 |
| 7 | 16 | MeshCore transport key, exact bytes |
| 23 | 1–153 | message text, UTF-8 |

The fixed part occupies offsets 0–22, so the smallest complete request is 24
bytes: 23 of header plus at least one text byte. The whole payload is capped at
`MAX_FRAME_SIZE` (176), leaving at most 153 text bytes. Text beyond what a packet holds is truncated by the shared send path on
exactly firmware's terms (see "RF output" below), so a client that stays under
153 bytes is not guaranteed the whole message arrives — the cap is the frame
limit, not the message limit.

Responses:

| Condition | Reply |
| --- | --- |
| sent | `RESP_CODE_OK` |
| unknown channel, or the send failed | `ERR_CODE_NOT_FOUND` |
| malformed payload, bad key, bad text | `ERR_CODE_ILLEGAL_ARG` |

`ERR_CODE_NOT_FOUND` covering both a bad channel index and a transmit failure is
firmware's mapping for command 3, kept here so a client needs one code path for
scoped and plain sends alike.

The frame is rejected with `ERR_CODE_ILLEGAL_ARG` when:

- the payload is shorter than the 24-byte minimum;
- the text is empty, contains an embedded NUL, or is not valid UTF-8;
- the transport key is not exactly 16 bytes, or is all zeros.

A payload longer than `MAX_FRAME_SIZE` does **not** get an error frame on the
TCP transport: the frame reader rejects the length prefix and closes the
connection before any handler runs, so the client sees a disconnect. (The
handler carries the same check for other callers, and firmware transports are
no more consistent here — the Wi-Fi interface skips an oversized frame while
the Arduino serial one truncates it.) Clients should treat 176 as a hard limit
rather than something to probe.

Trailing NUL bytes on the text are accepted and stripped, matching command 3's
C-string convention. An *embedded* NUL is refused rather than silently accepted,
since a client that produced one would itself read the message back truncated.

All-zero keys are refused rather than read as MeshCore's
`TransportKey::isNull()` ("send plain flood"). An explicit per-message override
has no reason to carry the null key, so zeros are much likelier to be an
uninitialised buffer than a deliberate request. Note the limitation this leaves: there is no per-message
way to force *unscoped*. Omitting the override runs the node's own resolver,
which sends unscoped only when the node has no transient or default scope; the
sole way to guarantee a plain flood is `CMD_SET_FLOOD_SCOPE` mode 1, which
changes sticky device state. Say so rather than implying the two are
equivalent.

### Deriving the key

The key is a raw 16-byte MeshCore `TransportKey`. For a public auto-hashtag
region it is the first 16 bytes of `SHA-256` over the region name's UTF-8
bytes, including the leading `#` (added when the name has none). As in
firmware, the stored name is cut to 30 bytes first. Private `$` regions are
never derived from their name:

```python
from openhop_core.protocol.transport_keys import get_auto_key_for

key = get_auto_key_for("#USA")   # 16 bytes
```

Private regions supply their key by whatever means they distribute it; pass
those 16 bytes through unchanged.

### Region names are case-sensitive

`#USA` and `#usa` hash to different keys and are therefore **different
regions**. Nothing in openHop Core case-folds a region name, and clients must
not either — a client that lowercases user input silently moves traffic to a
region the user did not name, and nodes in the intended region never see it.

```python
get_auto_key_for("#USA") != get_auto_key_for("#usa")   # True
```

## RF output

A scoped send produces what MeshCore emits for a scoped group text, given the
same message text:

- the `GRP_TXT` payload is built and encrypted normally — same channel hash,
  same MAC, same `"<sender>: "` prefix, same firmware-compatible truncation of
  the text (never the prefix) at the packet's byte limit;
- the route type changes from `FLOOD` (0) to `TRANSPORT_FLOOD` (2);
- transport code slot 0 is `HMAC-SHA256(key, payload_type || payload)`, first
  two bytes read little-endian, with `0x0000` and `0xFFFF` mapped to `0x0001`
  and `0xFFFE` as firmware reserves them;
- transport code slot 1 is 0, firmware's placeholder for the sender's home
  region.

One caveat on "same message text": openHop Core strips trailing NULs before
building the datagram, on this extension and on command 3 alike, whereas
firmware passes the client's byte count through to `sendGroupMessage` and
encrypts the NULs. A client that pads its text therefore gets a shorter
ciphertext from openHop than from firmware. The decrypted string is the same
either way, so this does not affect interoperability — but it means the RF
bytes are identical only for text without trailing NULs.

## Relation to `CMD_SET_FLOOD_SCOPE` (54)

Command 54 is MeshCore's and is **sticky**: it sets `send_scope` (or
`send_unscoped`) on the device, and every subsequent flood uses it until the
next command 54. Firmware has no per-message form — `MyMesh::sendFloodScoped`
carries a `// TODO: have per-channel send_scope` where one would go.

The extension is the per-message form. It reads and writes no device state at
all: not `send_scope`, not `send_unscoped`, not the persisted default scope, and
not any dispatcher mirror. Two scoped sends in flight at once, with different
keys, cannot affect each other or any concurrent ordinary send.

This means the two do not interact. A client that wants a *sticky* scope still
uses command 54; a client that wants one message elsewhere uses the extension
and leaves the device's own scope exactly as the user configured it.

## Python API

The same behaviour is available directly, on both `CompanionRadio` and
`CompanionBridge`:

```python
from openhop_core.protocol.transport_keys import get_auto_key_for

await companion.send_channel_message(
    1,
    "hello",
    flood_scope_key=get_auto_key_for("#USA"),
)
```

`flood_scope_key=None` (the default) keeps the node's own resolution:
force-unscoped flag, then transient override, then persisted default, then plain
flood. A key that is not 16 non-zero bytes raises `ValueError` before any packet
is built.
