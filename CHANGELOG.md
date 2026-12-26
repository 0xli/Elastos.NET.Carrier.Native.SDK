## Express seen list (2026-12-25)

> **WARNING — group service: do not take this core as it is.** The group service's start-up repair
> (`repairExpressState` in the group repo, `Tools/ExpressCursor.h`) sets a bad Express cursor to "now". With the
> older core that hid the old mail left on the node. With this core every item still on the node at or below that
> cursor that is not in the seen list is handed over, so a group service would send those old messages out to all
> members again. The group service needs its own change and test before it uses this core.

- Per Express node, a list of the items already handled: (node timestamp, SHA-256 of the sender's sealed payload),
  30 days or 5,000 entries, in `<data dir>/express_seen_<host>_<port>.dat` (16-byte header, 56-byte records with a
  check value; written to `.tmp`, fsync, rename, directory sync)
- An item at or below the watermark that is not in the list is now handed over (it used to be dropped as "old"); an
  item in the list is not handed over again and only counts for the DELETE. The watermark never moves back
- Fixed on the way: an older item after a newer one in the same body, and two items with the same timestamp, were dropped
- Order in a pull: store barrier, seen file, `express_state.dat`, then `DELETE ?until=` (newest item handled), only after
  a GET that was read whole
- A missing, damaged, cut-off or unwritable seen file never loses mail and never stops the start; the worst case is one
  repeat per old item
- On a device's first start with this core: every item still on a node at or below its watermark comes once more, then is
  deleted (normally none; at most what the node keeps per receiver, 1,000 messages + 100 requests)
- No wire change, no API change. Tests: `express_parse_test` section 11 (30 checks), `run_seen_test.py`

## Mailbox permits + registry v1.1 (2026-11-30, piece E)

- Packet 37 `MAILBOX_PERMIT`; permits issued on accept / add-and-connect / first run, held per owner, sent as `X-Mailbox-Permit` on offline messages; sent over the session only after this session's userinfo says proto ≥ 3 (never the saved proto)
- An authenticated 403 (NF1 box over our `to` and the request-body hash) stops the post on every node: receipt error, `carrier_get_error()` = `ERROR_NOT_FRIEND`
- Registry snapshot (GET before PUT, signed, retried; a served snapshot is the base with only this install's pending ops on top); `carrier_remove_friend` raises the floor; `carrier_remove_friend_ex(flags)`; `carrier_set_mailbox_registry()`; proto 3 advertised when the app advertises 2
- See `docs/AGENTNET_PROTOCOL.md` section 5. Tests: `mailbox_test` (55), `mailbox_vectors_test` (37), `run_mailbox_test.py` (23)

## Requester's avatar on a friend request (2026-11-01)

- `friendreq` gains appended `gender` (CryptoPunk id) and `avatar_url` (<= 128 bytes), the wire format every client follows
- `carrier_add_friend` sends the local punk (`me.gender`) and avatar URL; the request is kept under toxcore's 1016-byte `tox_friend_add` cap, avatar URL dropped first (`packet_encode_fit`, `CARRIER_MAX_FRIEND_REQUEST_PACKET_LEN`)
- `friend_request` callback unchanged: `info->gender` carries the punk; new `carrier_get_friend_request_profile_ext` returns the URL of a pending requester (last 32 kept)
- `tests/unit/friendreq_test`: old reader (3-field schema, verifier on) accepts the new packet, new reader accepts the old one, cap, receive path

## AgentNet proto v2 (2026-09-18)

- `carrier_identity_sign` / `carrier_identity_verify` (XEdDSA, JS-compatible), `carrier_export_secret_key`
- userinfo: `avatar_url`, `url`, `ens`, `extra`; `carrier_set/get_self_profile_ext`, `carrier_get_friend_profile_ext`
- client metadata now sent and surfaced: `carrier_set/get_client_info`, `carrier_get_friend_client_info`; `CARRIER_AGENTNET_PROTO_VERSION` = 2
- unconfirmed messages fall back to Express after 30 s (`do_unconfirmed_expire`); Express HTTP timeout 15 s
- bulk messages over 5 MB refused toward legacy (proto 0) peers
- `tests/unit/identity_test` (`-DENABLE_UNIT_TESTS=ON`), vectors from curve25519-js

03/02/2019 Tang Zhilong stiartsly@gmail.com

**version 5.2.2**, main changes to previous version:

```markdown
- Update checksum SHA256 of depedency libcrystal and it's download address;
- Update License to be GPLv3 with regards to c-toxcore project.
```

01/25/2019 Tang Zhilong <stiartsly@gmail.com>
**Version 5.2.1**, main changes to previous version: 

	- Refactored origin scripts-based build system to CMake-based build system;
	- Support Carrier SDK implementation on Windows platform (x86/x64);
	- Support carrier group without central administration, and group peers should be required connected 		to carrier network;
	- Support file transfer between two peers with pull-driven and resume from break-point enabled.
	- Support for session to have it's own cookie or bundle data;
	- Enlarge the data capacity when using API of sending invitation request/reply with data;
	- Refactored error codes and added APIs to get error description from error number;
	- Add testsuite to verify feature of group and file transfer;
	- Add app demo "elafile" demonstrate how we use APIs of file transfers;
	- Add command tool "elaerr" to check what error description to specific carrier errno number;
	- Upgrade underlying dependency project - toxcore.
	- Optimizations and bugfixes to origin carrier/session/stream;
	- Support CI for all platforms (Linux/Macos/Windows/Android/iOS)

08/14/2018 Tang Zhilong <stiartsly@gmail.com>
**Version 5.1**, main changes listed:

	- Carrier: peer to peer message framework.
	- Session: peer to peer session framework (Oriented to stream of transferring data)

