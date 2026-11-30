# AgentNet protocol extensions (Carrier Native SDK)

This documents AgentNet's additions to the Elastos Carrier wire protocol, kept
byte-compatible with the JavaScript SDK (`@decentnetwork/peer`) and the iOS /
Android Beagle apps. Everything here is **forward/backward compatible**: a peer
that predates a field simply reads its default, so mixed-version networks keep
working.

## 1. Client metadata in `userinfo` (proto-version + platform)

### Wire change

`src/carrier/packet.fbs` — `userinfo` gains four APPENDED fields (never reorder
or renumber the existing ones; FlatBuffers compatibility depends on append-only):

```fbs
table userinfo {
    avatar : bool = false;
    name   : string;
    descr  : string;
    phone  : string;
    gender : string;
    email  : string;
    region : string;
    proto_version : uint = 0;   // AgentNet wire-protocol version (0 = legacy)
    platform      : string;     // "ios" | "android" | "js" | "darwin" | "linux" | "win32"
    os_version    : string;     // e.g. "17.5", "14", "node-24.2.0"
    app_version   : string;     // e.g. "beagle-2.3.1", "lan-0.1.167"
}
```

`userinfo` is transported as a `PACKET_TYPE_USERINFO` FlatBuffers body over
toxcore's `PACKET_ID_STATUSMESSAGE` (49), sent on every connect. It is the
recurring profile exchange, so it is the natural carrier for client metadata.

### Code done in this SDK

- `src/carrier/packet.fbs` — the four appended fields (above).
- `src/carrier/packet.c`
  - `struct PacketUserInfo` gains `proto_version`, `platform`, `os_version`,
    `app_version`.
  - The `PACKET_TYPE_USERINFO` **pack** path emits each field only when set, so
    an all-legacy profile stays byte-identical to older builds.
  - The **parse** path reads them (`carrier_userinfo_proto_version(tbl)` etc.);
    absent fields yield the schema default (0 / NULL).
  - Accessors: `packet_get_proto_version` / `_platform` / `_os_version` /
    `_app_version` and the matching `packet_set_*`.
- `src/carrier/packet.h` — declarations for the accessors above.

> After editing `packet.fbs`, regenerate `packet_generated.h` with flatcc (the
> build already does this) so `carrier_userinfo_proto_version_add`,
> `carrier_userinfo_platform`, `carrier_userinfo_platform_is_present`, … exist.

### Done in proto v2 (2026-09-18)

`carrier.c` now populates `proto_version` (the SDK's 1, or what the app set),
`platform` (compile-time default: ios / darwin / android / linux / win32, or
what the app set) and `os_version` / `app_version` on every outgoing userinfo,
and keeps a friend's values: `carrier_get_friend_client_info()`. An app sets
its own with `carrier_set_client_info()`. A build that stored an older
userinfo re-publishes with the current version on load.

### Historical note — what was left after the July packet-layer change

The packet layer is complete; the SDK still needs to (1) populate our own
metadata when it builds the outgoing `userinfo`, and (2) surface a peer's
metadata to the app. This spans the public API + the iOS/Android bindings, so it
is left for the app-build loop:

1. **Send:** where `carrier.c` builds the self `userinfo` (the
   `notify_friend_...` / `dht_self_set_desc` profile path), call
   `packet_set_proto_version(cp, CARRIER_AGENTNET_PROTO_VERSION)`,
   `packet_set_platform(cp, "ios" /* or "android" */)`,
   `packet_set_os_version(cp, <os>)`, `packet_set_app_version(cp, <app>)`.
   Define `CARRIER_AGENTNET_PROTO_VERSION 1` in `carrier.h` (must match the JS
   `AGENTNET_PROTO_VERSION`).
2. **Receive:** in the `PACKET_TYPE_USERINFO` receive handler
   (`unpack_user_descr` / `notify_friend_status_message_cb`), read the accessors
   and store them on the friend record; expose via a new
   `CarrierFriendInfo` field or a dedicated callback so the app can negotiate
   capabilities and display the peer's platform/build.

The JS side is already live (peer ≥ 0.1.87): it advertises `proto_version=1` +
`platform` and surfaces a friend's metadata in `FriendInfoEvent`.

## 2. Large online files (the 5 MB inline cap)

### The current limit

Online file sends between native peers ride **inline bulk messages**
(`bulkmsg`, a FileModel JSON envelope base64-encoded into the message body).
`carrier.h` caps a bulk message at:

```c
#define CARRIER_MAX_APP_BULKMSG_LEN   (5 * 1024 * 1024)   // 5 MB
```

Base64 inflates ~1.34×, so the real file ceiling is **~3.7 MB**. (Single
non-bulk messages are capped at `CARRIER_MAX_APP_MESSAGE_LEN` = 1024 bytes and
are fragmented into a bulk message above that.)

The JavaScript SDK bypasses this with a **separate toxcore messenger file
transfer** (packet ids `PACKET_ID_FILE_SENDREQUEST=80` / `CONTROL=81` /
`DATA=82`), a chunked, resumable, congestion-controlled stream with no size
cap — this is why JS can send very large files while native is stuck at ~3.7 MB.

### Two ways to give native parity

**Option A — raise the bulk cap (SHIPPED).**
`CARRIER_MAX_APP_BULKMSG_LEN` is now **16 MB** (was 5 MB) on native AND JS
(peer ≥ 0.1.87), so inline sends carry ~11 MB real files. The bulkmsg path
already fragments (1 KB units, shared `tid`, `totalsz` on the first fragment)
and reassembles; the JS receiver now has a proper reorder buffer + retransmit
(≥ 0.1.87, receive window widened to 8192) so multi-fragment bulk messages
survive reordering. Trade-offs: the whole file is buffered in memory (no
streaming / resume), and the reliable window bounds lossy-path throughput. Good
for "moderately large" files with near-zero code.

**Option B — implement messenger file transfer (full parity).**
Port the JS file-transfer wire protocol into the native SDK as a new module
riding `dht_friend_message` (the same reliable channel `send_bulk_message` uses),
using packet ids 80/81/82. This gives streaming, resume, and unlimited size,
byte-compatible with JS `sendFile()`/`acceptFile()`.

The complete, authoritative wire spec is
**`@decentnetwork/peer` `docs/FILE_TRANSFER_PROTOCOL.md`** (reference impl:
`src/compat/filetransfer.ts`). Key points for the native port:
  - `FILE_SENDREQUEST(80)`: `[filenum u8][file_type u32 BE][file_size u64 BE][file_id 32][filename]`.
  - `FILE_CONTROL(81)`: `[send_receive u8][filenum u8][control_type u8][data]`;
    `ACCEPT=0 PAUSE=1 KILL=2 SEEK=3 ACK=4`; ACK data = `[acked_offset u32 BE]`.
  - `FILE_DATA(82)`: `[filenum u8][offset u32 BE][chunk ≤1367]`, receiver
    reassembles by offset.
  - **Native can ignore `FILE_FEC(83)`** and skip the JS side's Vegas/BBR window
    + retransmit: `dht_friend_message` is already reliable + in-order, so the
    native side just streams DATA and the receiver periodically ACKs the
    contiguous high-water offset (required, or the JS sender's window stalls).
    This makes the native module a few hundred lines, not ~800.

**Recommendation:** Option A is shipped for immediate relief. Pursue Option B as
a scoped native project for unlimited/streaming transfers. Gate the choice on the
peer's advertised `proto_version` (§1): reserve `proto_version >= 2` for
"messenger-file-transfer capable" and fall back to inline bulkmsg otherwise.


## 3. Proto v2 (2026-09-18): signatures, profile extension, receipt timeout

The SDK advertises `CARRIER_AGENTNET_PROTO_VERSION` = **1** by itself. The number
follows the JavaScript peer's definition: 0 legacy, 1 client metadata + 16 MB
bulk, **2 = the application answers DNPACK1 text delivery ACKs**. 2 is set by an
app that implements the ACK (`carrier_set_client_info`), never by the SDK — a
peer that sees 2 keeps re-sending each text until the app acknowledges. The
additions below need no version: they are detected by presence.

| | |
|---|---|
| `carrier_identity_sign` / `carrier_identity_verify` | XEdDSA over the identity's X25519 key, byte-compatible with the JS peer's `curve25519-js` (`src/crypto/sign.ts`). Verify needs only the userid. Vectors: `tests/unit/xeddsa_vectors.h` (generated by `tools/xeddsa-vectors.mjs`), reverse check `tools/xeddsa-verify.mjs`. This is the primitive behind "Sign in with Beagle" (`decent-auth\n<origin>\n<nonce>`) and beagles.eth registration. |
| `carrier_export_secret_key` | the 32-byte identity secret (same key the JS peer stores). Keep it in the platform keychain. Import stays `CarrierOptions.secret_key`. |
| `userinfo` + `avatar_url`, `url`, `ens`, `extra` | appended FlatBuffers fields; `carrier_set/get_self_profile_ext`, `carrier_get_friend_profile_ext`. Only non-empty values are emitted. The whole userinfo must fit toxcore's 1007-byte status message (`CARRIER_MAX_USERINFO_PACKET_LEN`), checked on set. |
| receipt timeout | a message with no transport receipt for `CARRIER_RECEIPT_TIMEOUT_SECONDS` (30) is re-sent through Express, exactly as on friend disconnect (`do_unconfirmed_expire`). Express HTTP timeout 60 s → 15 s. |
| legacy bulk gate | a bulk message over `CARRIER_LEGACY_MAX_APP_BULKMSG_LEN` (5 MB) to a friend with `proto_version` 0 is refused with `ERROR_INVALID_ARGS` instead of being silently dropped by the peer. |

Consumers to move with it (bindings, group server on its private `ela_carrier.h`, sidecar, CLI,
JS peer) are listed in the Beagle iOS repo,
`docs/PROPOSAL-2026-09-17-carrier-sdk-identity-userinfo-protocol.md`.

Build and run the unit tests: `cmake -DENABLE_UNIT_TESTS=ON ..`, then
`DYLD_LIBRARY_PATH=src/carrier:intermediates/lib tests/unit/identity_test [sig.json]`.

## 4. The requester's avatar on a friend request (2026-11-01)

A friend request showed a generated picture until it was accepted: `friendreq`
carried only name / descr / hello. Every client (JS peer, iOS, Android, this
SDK) now writes the same two APPENDED fields; the wire format is fixed in
decent-hq `docs/tasks/TASK-2026-11-01-avatar-on-friend-request.md`.

```
table friendreq {
    name       : string;   // 0
    descr      : string;   // 1
    hello      : string;   // 2
    gender     : string;   // 3  CryptoPunk id as a decimal string (= userinfo.gender); "" / absent = none
    avatar_url : string;   // 4  https URL of a custom avatar, <= 128 bytes; absent if longer or none
}
```

Append only, never reorder 0-2; a writer omits an empty field, so a request
without an avatar is byte-identical to a pre-2026-11 one (asserted by the test).
Readers draw a URL first, then the punk, then beagles.eth, then a generated picture.

### What this SDK does

| | |
|---|---|
| **send** | `carrier_add_friend` writes `me.gender` (the punk the app set with `carrier_set_self_info`) and `me_ext.avatar_url` (`carrier_set_self_profile_ext`) when the URL is at most `CARRIER_MAX_FRIEND_REQUEST_AVATAR_URL_LEN` (128). The encoded request must fit `tox_friend_add`: `CARRIER_MAX_FRIEND_REQUEST_PACKET_LEN` = toxcore's `TOX_MAX_FRIEND_REQUEST_LENGTH` = **1016 bytes** (`dht_friend_add` passes the bytes through unchanged). `packet_encode_fit` drops `avatar_url` first when it would not fit, never the punk, never name/descr/hello (`vlogW` says so). |
| **receive** | the existing `friend_request` callback keeps its signature. `info->gender` is the requester's punk id ("" from an old sender). The URL is read with **`carrier_get_friend_request_profile_ext(carrier, userid, &ext)`** → `ext.avatar_url` ("" when the request had none; `-1` / `ERROR_NOT_EXIST` when no request from that userid is remembered). The SDK keeps the last `CARRIER_FRIEND_REQUEST_EXT_SLOTS` (32) requesters in memory, not on disk: read it in the callback or when drawing the pending list and keep it with the app's own pending-request record. |
| **Express** | an offline friend request is the same bytes: `carrier_add_friend` hands the one encoded buffer to `dht_friend_add` and to `express_enqueue_post_request`, and the Express receive path (`handle_offline_friend_request_cb`) calls the same `carrier_notify_friend_request` as the DHT hook. |

Sizes (from `tests/unit/friendreq_test`, name 63 + descr 127 + punk `9999` + a 128-byte URL):
420 bytes with an empty hello, 278 without the URL, 260 for a legacy 3-field request; that leaves
**599 bytes of hello** beside the URL. The SDK puts no limit of its own on hello.

### Bindings

- iOS / Android: nothing to change for the punk, both already copy `gender` out of the
  `CarrierUserInfo` they hand to `onFriendRequest`. To show a custom-avatar URL on the request
  card, bind `carrier_get_friend_request_profile_ext` and call it inside `onFriendRequest`.
- Senders on iOS / Android write the fields by setting the user's punk as `gender` through
  `carrier_set_self_info` and the avatar URL through `carrier_set_self_profile_ext` before
  `carrier_add_friend`; nothing else.

### Compatibility, proven by `tests/unit/friendreq_test`

`tests/unit/packet_v1.fbs` is the pre-2026-11 schema generated into its own namespace, so the test
runs the OLD reader with the flatcc verifier on against a 5-field request (accepted, name/descr/hello
read), the NEW reader against an old 3-field request (fields come back NULL), the exact 1016-byte
cap with the drop-URL-first rule, and the real receive path (`carrier_notify_friend_request`) into
the callback and the getter. Run it like `identity_test`:
`DYLD_LIBRARY_PATH=src/carrier:intermediates/lib tests/unit/friendreq_test`.

## 5. Mailbox permits + registry v1.1 (2026-11-30)

Spec and shared vectors: decent-hq `docs/spec-mailbox-permits-v1.md`, `docs/vectors/mailbox-v1/` (copied to
`tests/vectors/mailbox-v1/`, test keys only). This SDK implements piece E:

| what | where |
|---|---|
| Packet `MAILBOX_PERMIT` = 37, friendmsg body, `msg` = the 140 permit bytes | `packet.h`, every `PACKET_TYPE_MESSAGE` case in `packet.c` |
| Permit `"BMP1"\|owner\|holder\|issued_ms BE\|XEdDSA(owner, bytes 0..75)`; issued = max(now, floor+1) | `mailbox.c` `mailbox_issue` |
| Issue on accept; on first connection after an add; on a new client's first run to every friend | `carrier.c` `carrier_accept_friend`, `permit_on_friend_seen`, `do_mailbox` |
| Deliver online only to a connected friend whose userinfo **in this session** said proto ≥ 3 (`FriendInfo.session_proto`, cleared on disconnect; never the saved proto, since a friend may have gone back to an old client that reads packet 37 as chat text); otherwise once per issue as an Express item | `carrier.c` `deliver_permit`, `friend_takes_permit_online` |
| Hold received permits per owner (verified, newer only), in `<data>/mailbox.json` | `mailbox_store_held` |
| `X-Mailbox-Permit: base58(permit)` on every offline-message POST (not on friend requests) | `express.c` `http_do` |
| 403 whose body opens as NF1 for our `to` and the SHA-256 of the exact body posted: stop (no next node), receipt `CarrierReceipt_Error` with `carrier_get_error()` = `ERROR_NOT_FRIEND` (0x24); any other 403 is an ordinary failure | `express.c` `http_do`, `postmsg_runner` |
| Registry: first run GET `<url>/r/<userid>`, then PUT the snapshot (policy legacy) with `X-Registry-Sig: base58(XEdDSA("BRG1"\|body))`; a served snapshot (GET 200 or the 409 body) is the base, and only this install's pending ops (`ops` in `mailbox.json`: floor raises and rule-2 deletions not yet in a good PUT) are applied on top, as in the JS peer, so a floor another install deleted is not PUT back; then PUT the next version; retries 15 s doubling to 1 h | `mailbox.c` `registry_sync` |
| `carrier_remove_friend[_ex]`: floor = max(now, floor+1) for the removed user, PUT queued; `CARRIER_REMOVE_FRIEND_SILENT` reserved | `carrier.c`, `mailbox_on_removed` |
| Rule 2: re-adding (accept or add) a removed user deletes its floor unless it is known to hold permits (proto ≥ 3); at accept/add time a peer's proto is not known yet, so in practice the floor goes | `mailbox_on_readded` |
| Proto version 3 advertised when the app advertises 2 (text ACKs); an app at 1 stays at 1 | `advertised_proto_version` |
| Registry URL: `carrier_set_mailbox_registry()`, default `https://registry.beagle.chat`, `""` = off | `carrier.h` |

A snapshot served by the registry is only adopted if its signature verifies with our own key and it passes the v1
limits (`mailbox_snapshot_body_valid`). Tests: `tests/unit/mailbox_test` (46), `tests/unit/mailbox_vectors_test`
(37, the shared vectors), `tests/express-multinode/run_mailbox_test.py` (22, real Express node + fake registry + fake
403 nodes).
