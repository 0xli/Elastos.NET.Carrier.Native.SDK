/*
 * Mailbox permits + relationship registry, v1.1
 * (decent-hq docs/spec-mailbox-permits-v1.md).
 *
 * Owner side: when two nodes become friends each issues the other a permit,
 * "the holder may post to my Express mailbox". Removing a friend raises a
 * floor for that holder in the owner's registry snapshot; Express then refuses
 * the holder's posts whose permit is not newer than the floor.
 * Holder side: the permits received are kept per owner and sent with every
 * offline message as X-Mailbox-Permit.
 *
 * Internal to libcarrier. Thread-safe: every entry point takes the module
 * lock; registry I/O runs on the module's own worker thread.
 */
#ifndef __CARRIER_MAILBOX_H__
#define __CARRIER_MAILBOX_H__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "carrier.h"

#ifdef __cplusplus
extern "C" {
#endif

/* "BMP1" | owner(32) | holder(32) | issued_ms(u64 BE) | sig(64) */
#define MAILBOX_PERMIT_MAGIC            "BMP1"
#define MAILBOX_PERMIT_SIGNED_LEN       (4 + 32 + 32 + 8)
#define MAILBOX_PERMIT_LEN              (MAILBOX_PERMIT_SIGNED_LEN + 64)
/* base58 of 140 bytes: at most 192 characters */
#define MAILBOX_PERMIT_B58_MAX          200

/* Floor key: hex of the first 16 bytes of SHA-256(owner32 || holder32). */
#define MAILBOX_FLOOR_KEY_HEX_LEN       32

/* 403 body: nonce(24) | Box(nodeKey -> frm, "NF1" | to(32) | ts_ms(u64 BE) | SHA-256(request body)(32)) */
#define MAILBOX_NF1_PLAIN_LEN           (3 + 32 + 8 + 32)
#define MAILBOX_NF1_BODY_LEN            (24 + 16 + MAILBOX_NF1_PLAIN_LEN)

#define MAILBOX_SNAPSHOT_MAX_BYTES      (256 * 1024)
#define MAILBOX_SNAPSHOT_MAX_FLOORS     2000

#define MAILBOX_DEFAULT_REGISTRY_URL    "https://registry.beagle.chat"

typedef struct Mailbox Mailbox;

/* ---- pure helpers (no state; used by the tests too) ---- */

uint64_t mailbox_now_ms(void);

/* issued = max(now, floor + 1) (spec v1.1 rule 8). */
uint64_t mailbox_issue_time(uint64_t now_ms, bool has_floor, uint64_t floor_ms);

/* A snapshot body within the v1 limits and shape: v 1, version >= 1, a known
 * stranger policy, <= 2000 floors keyed by 32 lowercase hex, no nospam,
 * <= 256 KB. */
bool mailbox_snapshot_body_valid(const char *body, size_t len);

void mailbox_floor_key(const uint8_t owner[32], const uint8_t holder[32],
                       char hex[MAILBOX_FLOOR_KEY_HEX_LEN + 1]);

/* Fills the signed part; the caller signs it into out[MAILBOX_PERMIT_SIGNED_LEN..]. */
void mailbox_permit_fill(const uint8_t owner[32], const uint8_t holder[32],
                         uint64_t issued_ms, uint8_t out[MAILBOX_PERMIT_LEN]);

/* true if `permit` is BMP1, for exactly this owner and holder, and signed by
 * the owner. *issued_ms gets the issue time. */
bool mailbox_permit_check(const uint8_t *permit, size_t len,
                          const uint8_t owner[32], const uint8_t holder[32],
                          uint64_t *issued_ms);

/* true if `body` is an NF1 refusal from the node whose box key with us is
 * `shared_key` (crypto_box_beforenm(node_pk, our_sk)), for recipient `to`,
 * of the request whose body hashed to `request_hash`. */
bool mailbox_nf1_check(const uint8_t shared_key[32],
                       const uint8_t *body, size_t len,
                       const uint8_t to[32], const uint8_t request_hash[32]);

/* ---- per-instance state ---- */

/* Loads <data_dir>/mailbox.json if there is one. Does not start the worker. */
Mailbox *mailbox_create(Carrier *w, const char *data_dir);

/* Starts the worker (registry sync, first-run permits). Idempotent. */
void mailbox_start(Mailbox *m);

/* Asks the worker to stop; does not wait (carrier_kill). */
void mailbox_stop(Mailbox *m);

/* Saves and frees (from the Carrier's destructor). */
void mailbox_destroy(Mailbox *m);

/* NULL or "" turns registry I/O off (permits still work). */
int mailbox_set_registry_url(Mailbox *m, const char *url);

/* Owner side. Issues (or re-issues) the permit for `holder` with
 * issued = max(now, floor + 1), keeps it, and returns it in `permit`.
 * Returns 0, or -1 on a bad userid or a signing failure. */
int mailbox_issue(Mailbox *m, const char *holder, uint8_t permit[MAILBOX_PERMIT_LEN]);

/* Owner side. The last permit issued to `holder`, if any. */
bool mailbox_get_issued(Mailbox *m, const char *holder, uint8_t permit[MAILBOX_PERMIT_LEN]);

/* Owner side. Note that the permit for `holder` went out as an Express item
 * (so it is not posted again on every reconnect) / ask whether it did. */
void mailbox_mark_offline_sent(Mailbox *m, const char *holder);
bool mailbox_offline_sent(Mailbox *m, const char *holder);

/* Owner side: holder removed. floor = max(now, floor + 1), forget the permit
 * issued to it, PUT the snapshot (queued, retried). */
void mailbox_on_removed(Mailbox *m, const char *holder);

/* Owner side, spec v1.1 rule 2: a removed holder that is a friend again and
 * cannot hold permits (proto < CARRIER_AGENTNET_PROTO_VERSION_MAILBOX) has its
 * floor deleted in a new snapshot version. Returns true if a floor went. */
bool mailbox_on_readded(Mailbox *m, const char *holder, int holder_proto);

/* Holder side: a permit from `owner`. Kept if it checks out and is newer
 * than the one held. Returns true if kept. */
bool mailbox_store_held(Mailbox *m, const char *owner, const uint8_t *permit, size_t len);

/* Holder side: the permit from `owner`, base58, for X-Mailbox-Permit. */
bool mailbox_get_held_b58(Mailbox *m, const char *owner, char *buf, size_t buflen);

/* true once, after the first registry sync attempt of a new installation:
 * the caller issues permits to every current friend. */
bool mailbox_take_issue_all(Mailbox *m);

/* Test seams. */
bool mailbox_test_floor(Mailbox *m, const char *holder, uint64_t *floor_ms);
bool mailbox_test_registry_state(Mailbox *m, bool *registered, uint64_t *version, bool *dirty);
void mailbox_test_kick(Mailbox *m);

#ifdef __cplusplus
}
#endif

#endif /* __CARRIER_MAILBOX_H__ */
