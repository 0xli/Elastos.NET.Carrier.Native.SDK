/*
 * Mailbox permits v1.1 (decent-hq docs/spec-mailbox-permits-v1.md), the parts
 * that need no network:
 *
 *  (a) floor key: hex of the first 16 bytes of SHA-256(owner32 || holder32);
 *  (b) permit bytes: "BMP1" | owner | holder | issued_ms BE | XEdDSA sig, and
 *      the check refuses every tampered field;
 *  (c) issuing: issued = max(now, floor + 1), signed by the owner;
 *  (d) holding: a permit is kept only if it checks out and is newer;
 *  (e) removal raises the floor (only up); re-adding a holder that cannot
 *      hold permits (proto < 3) deletes it, proto 3 keeps it;
 *  (f) NF1 403 body: accepted only for the right node key, recipient and
 *      request hash, exact length;
 *  (g) state survives a restart (mailbox.json);
 *  (h) proto advertised: 3 when the app says 2, 1 when it says 1;
 *  (i) carrier_remove_friend_ex refuses unknown flags; packet 37 round-trips
 *      as a friendmsg body;
 *  (j) packet 37 goes online only after this session's userinfo said proto
 *      >= 3: a saved proto 3 (the friend downgraded) never counts;
 *  (k) a registry snapshot is the base and only this install's pending ops
 *      go on top: a floor another install deleted is not PUT back.
 * Carriers are created from fixed secrets in temp dirs and never run.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>

#include <sys/time.h>
#include <sodium.h>

/* White-box: advertised_proto_version, the carrier internals and the
 * Mailbox struct. Both files are compiled in; the static libcarrier supplies
 * the rest (its carrier.o and mailbox.o are then not pulled). */
#include "carrier.c"
#include "mailbox.c"

static int failures = 0;
#define CHECK(cond, what) do { if (cond) printf("  ok   %s\n", what); \
    else { printf("  FAIL %s (%s:%d)\n", what, __FILE__, __LINE__); failures++; } } while (0)

static Carrier *make_carrier(char *dir, uint8_t seed)
{
    CarrierOptions opts;
    BootstrapNode bs;
    CarrierCallbacks cbs;
    uint8_t secret[32];

    memset(&opts, 0, sizeof(opts)); memset(&bs, 0, sizeof(bs)); memset(&cbs, 0, sizeof(cbs));
    for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(seed + i);
    bs.ipv4 = "127.0.0.1"; bs.port = "33445";
    bs.public_key = "3KygiXesrAACKrF9cnWQrcWW5KqSRY9rKzVqkKUsEoWL";
    opts.persistent_location = dir;
    opts.secret_key = secret;
    opts.udp_enabled = true;
    opts.log_level = CarrierLogLevel_Error;
    opts.bootstraps_size = 1;
    opts.bootstraps = &bs;
    return carrier_new(&opts, &cbs, NULL);
}

static void key_of(Carrier *w, uint8_t out[32])
{
    base58_decode(w->me.userid, strlen(w->me.userid), out, 32);
}

int main(void)
{
    char dir_a[] = "/tmp/carrier-mbx-a-XXXXXX";
    char dir_b[] = "/tmp/carrier-mbx-b-XXXXXX";
    Carrier *a, *b;
    uint8_t ka[32], kb[32], permit[MAILBOX_PERMIT_LEN], bad[MAILBOX_PERMIT_LEN];
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    char a_id[CARRIER_MAX_ID_LEN + 1], b_id[CARRIER_MAX_ID_LEN + 1];
    uint64_t issued = 0, floor = 0, t0;

    if (!mkdtemp(dir_a) || !mkdtemp(dir_b)) { printf("mkdtemp failed\n"); return 1; }
    if (sodium_init() < 0) return 1;
    a = make_carrier(dir_a, 0x10);
    b = make_carrier(dir_b, 0x50);
    CHECK(a && b && a->mailbox && b->mailbox, "two carriers with a mailbox each");
    if (!a || !b || !a->mailbox || !b->mailbox) return 1;
    key_of(a, ka); key_of(b, kb);
    strcpy(a_id, a->me.userid); strcpy(b_id, b->me.userid);

    printf("(a) floor key\n");
    {
        uint8_t buf[64], h[32];
        char want[33];
        memcpy(buf, ka, 32); memcpy(buf + 32, kb, 32);
        crypto_hash_sha256(h, buf, 64);
        sodium_bin2hex(want, sizeof(want), h, 16);
        mailbox_floor_key(ka, kb, key);
        CHECK(strlen(key) == 32 && strcmp(key, want) == 0, "hex of the first 16 bytes of SHA-256(owner||holder)");
        mailbox_floor_key(kb, ka, want);
        CHECK(strcmp(key, want) != 0, "order matters (owner first)");
    }

    printf("(a2) a first registration's body is the shared vector's, byte for byte\n");
    {
        char *body;
        pthread_mutex_lock(&a->mailbox->lock);
        body = snapshot_body(a->mailbox, 1);
        pthread_mutex_unlock(&a->mailbox->lock);
        CHECK(body && strcmp(body, "{\"v\":1,\"version\":1,\"policy\":{\"stranger\":\"legacy\",\"quota\":0,"
                                   "\"retentionDays\":0,\"capacityMB\":0},\"floors\":{}}") == 0,
              "matches snapshots.json valid[0].body_utf8");
        CHECK(body && mailbox_snapshot_body_valid(body, strlen(body)), "and passes the limits check");
        cJSON_free(body);
    }

    printf("(b) permit bytes and check\n");
    t0 = mailbox_now_ms();
    CHECK(mailbox_issue(a->mailbox, b_id, permit) == 0, "A issues a permit to B");
    CHECK(memcmp(permit, "BMP1", 4) == 0 && memcmp(permit + 4, ka, 32) == 0 &&
          memcmp(permit + 36, kb, 32) == 0, "layout: BMP1 | owner | holder");
    CHECK(mailbox_permit_check(permit, sizeof(permit), ka, kb, &issued), "the check accepts it");
    CHECK(issued >= t0 && issued <= mailbox_now_ms(), "issued is now (no floor)");
    CHECK(carrier_identity_verify(a_id, permit, MAILBOX_PERMIT_SIGNED_LEN, permit + MAILBOX_PERMIT_SIGNED_LEN) == 1,
          "the signature is XEdDSA by the owner over the first 76 bytes");
    {
        static const int offsets[] = { 0, 4, 40, 70, 76, 139 };
        bool all = true;
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            memcpy(bad, permit, sizeof(bad));
            bad[offsets[i]] ^= 0x01;
            if (mailbox_permit_check(bad, sizeof(bad), ka, kb, NULL)) all = false;
        }
        CHECK(all, "a flipped bit in magic, owner, holder, issued or signature is refused");
        CHECK(!mailbox_permit_check(permit, sizeof(permit), kb, ka, NULL), "owner and holder swapped: refused");
        CHECK(!mailbox_permit_check(permit, sizeof(permit) - 1, ka, kb, NULL), "short: refused");
    }

    printf("(d) holding\n");
    CHECK(mailbox_store_held(b->mailbox, a_id, permit, sizeof(permit)), "B keeps A's permit");
    {
        char b58[MAILBOX_PERMIT_B58_MAX];
        uint8_t back[MAILBOX_PERMIT_LEN];
        CHECK(mailbox_get_held_b58(b->mailbox, a_id, b58, sizeof(b58)) &&
              base58_decode(b58, strlen(b58), back, sizeof(back)) == MAILBOX_PERMIT_LEN &&
              memcmp(back, permit, sizeof(back)) == 0, "B hands it back as base58 for X-Mailbox-Permit");
    }
    CHECK(!mailbox_store_held(b->mailbox, a_id, permit, sizeof(permit)), "the same permit again: not newer, not kept");
    CHECK(!mailbox_store_held(a->mailbox, b_id, permit, sizeof(permit)), "A cannot hold its own permit for B as B's");
    memcpy(bad, permit, sizeof(bad)); bad[100] ^= 1;
    CHECK(!mailbox_store_held(b->mailbox, a_id, bad, sizeof(bad)), "a forged permit is not kept");

    printf("(e) removal floor, (c) issued > floor, rule 2\n");
    mailbox_on_removed(a->mailbox, b_id);
    CHECK(mailbox_test_floor(a->mailbox, b_id, &floor) && floor >= issued, "removing B sets a floor >= the old permit");
    CHECK(!mailbox_get_issued(a->mailbox, b_id, bad), "the permit issued to B is forgotten");
    {
        uint64_t f2 = 0;
        mailbox_on_removed(a->mailbox, b_id);
        CHECK(mailbox_test_floor(a->mailbox, b_id, &f2) && f2 > floor, "a second removal only raises it");
        floor = f2;
    }
    {
        bool reg = true, dirty = false;
        uint64_t ver = 99;
        mailbox_test_registry_state(a->mailbox, &reg, &ver, &dirty);
        CHECK(dirty && !reg && ver == 0, "the snapshot is due for a PUT (never registered yet)");
    }
    CHECK(mailbox_issue(a->mailbox, b_id, permit) == 0 &&
          mailbox_permit_check(permit, sizeof(permit), ka, kb, &issued) && issued > floor,
          "a new permit is issued after the floor");
    CHECK(!mailbox_on_readded(a->mailbox, b_id, CARRIER_AGENTNET_PROTO_VERSION_MAILBOX),
          "re-added at proto 3: floor kept");
    CHECK(mailbox_test_floor(a->mailbox, b_id, NULL), "  (still there)");
    CHECK(mailbox_on_readded(a->mailbox, b_id, 2), "re-added at proto 2: floor deleted");
    CHECK(!mailbox_test_floor(a->mailbox, b_id, NULL), "  (gone)");
    CHECK(!mailbox_on_readded(a->mailbox, b_id, 0), "nothing to delete the second time");

    /* A floor in the future (a clock ahead elsewhere): issued = floor + 1. */
    {
        cJSON *f;
        mailbox_on_removed(a->mailbox, b_id);
        mailbox_floor_key(ka, kb, key);
        pthread_mutex_lock(&a->mailbox->lock);
        f = cJSON_GetObjectItem(a->mailbox->floors, key);
        cJSON_SetNumberValue(f, (double)(mailbox_now_ms() + 3600 * 1000));
        floor = (uint64_t)f->valuedouble;
        pthread_mutex_unlock(&a->mailbox->lock);
        CHECK(mailbox_issue(a->mailbox, b_id, permit) == 0 &&
              mailbox_permit_check(permit, sizeof(permit), ka, kb, &issued) && issued == floor + 1,
              "floor an hour ahead: issued = floor + 1");
    }

    printf("(f) NF1 403 body\n");
    {
        uint8_t node_pk[32], node_sk[32], a_sk[32], shared[32];
        uint8_t plain[MAILBOX_NF1_PLAIN_LEN], body[MAILBOX_NF1_BODY_LEN], hash[32], to[32];
        uint8_t other[32];

        crypto_box_keypair(node_pk, node_sk);
        carrier_export_secret_key(a, a_sk);
        crypto_box_beforenm(shared, node_pk, a_sk);     // what the SDK holds for the node
        memcpy(to, kb, 32);
        crypto_hash_sha256(hash, (const uint8_t *)"the posted body", 15);
        memcpy(plain, "NF1", 3);
        memcpy(plain + 3, to, 32);
        put_u64_be(plain + 35, mailbox_now_ms());
        memcpy(plain + 43, hash, 32);
        randombytes_buf(body, 24);
        crypto_box_easy(body + 24, plain, sizeof(plain), body, ka, node_sk);   // node -> A

        CHECK(mailbox_nf1_check(shared, body, sizeof(body), to, hash), "valid NF1 accepted");
        memcpy(other, hash, 32); other[0] ^= 1;
        CHECK(!mailbox_nf1_check(shared, body, sizeof(body), to, other), "another request's hash: refused (no replay)");
        memcpy(other, to, 32); other[5] ^= 1;
        CHECK(!mailbox_nf1_check(shared, body, sizeof(body), other, hash), "another recipient: refused");
        CHECK(!mailbox_nf1_check(shared, body, sizeof(body) - 1, to, hash), "wrong length: refused");
        body[60] ^= 1;
        CHECK(!mailbox_nf1_check(shared, body, sizeof(body), to, hash), "tampered: refused");
        body[60] ^= 1;
        {
            uint8_t npk2[32], nsk2[32], shared2[32];
            crypto_box_keypair(npk2, nsk2);
            crypto_box_beforenm(shared2, npk2, a_sk);
            CHECK(!mailbox_nf1_check(shared2, body, sizeof(body), to, hash), "from another node key: refused");
        }
    }

    printf("(g) restart\n");
    {
        uint64_t f_before = 0, f_after = 0;
        char b58[MAILBOX_PERMIT_B58_MAX];
        mailbox_test_floor(a->mailbox, b_id, &f_before);
        carrier_kill(a);
        carrier_kill(b);
        a = make_carrier(dir_a, 0x10);
        b = make_carrier(dir_b, 0x50);
        CHECK(a && b && a->mailbox && b->mailbox, "both come back");
        CHECK(mailbox_test_floor(a->mailbox, b_id, &f_after) && f_after == f_before, "A's floor for B survived");
        CHECK(mailbox_get_issued(a->mailbox, b_id, permit), "A's issued permit survived");
        CHECK(mailbox_get_held_b58(b->mailbox, a_id, b58, sizeof(b58)), "B's held permit survived");
    }

    printf("(h) advertised proto\n");
    a->me_client.proto_version = 1;
    CHECK(advertised_proto_version(a) == 1, "app at 1 (no text ACKs): 1");
    a->me_client.proto_version = 2;
    CHECK(advertised_proto_version(a) == 3, "app at 2: 3 (permits held by the SDK)");
    a->me_client.proto_version = 0;
    CHECK(advertised_proto_version(a) == 1, "unset: the SDK's 1");

    printf("(i) API edges\n");
    CHECK(carrier_remove_friend_ex(a, b_id, 0x80) == -1 &&
          carrier_get_error() == CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS), "remove_friend_ex: unknown flag refused");
    CHECK(carrier_set_mailbox_registry(a, "ftp://x") == -1, "registry: not http(s) refused");
    CHECK(carrier_set_mailbox_registry(a, "") == 0 && carrier_set_mailbox_registry(a, "http://127.0.0.1:1/") == 0,
          "registry: off, and a URL, accepted");
    {
        Packet *cp = packet_create(PACKET_TYPE_MAILBOX_PERMIT, NULL);
        uint8_t *data; size_t len;
        packet_set_raw_data(cp, permit, sizeof(permit));
        data = packet_encode(cp, &len);
        packet_free(cp);
        cp = data ? packet_decode(data, len) : NULL;
        CHECK(cp && packet_get_type(cp) == PACKET_TYPE_MAILBOX_PERMIT &&
              packet_get_raw_data_length(cp) == sizeof(permit) &&
              memcmp(packet_get_raw_data(cp), permit, sizeof(permit)) == 0, "packet 37 round-trips");
        if (cp) packet_free(cp);
        free(data);
    }

    printf("(j) online permit only on this session's userinfo\n");
    {
        char addr[CARRIER_MAX_ADDRESS_LEN + 1];
        uint32_t fn = UINT32_MAX;
        FriendInfo *fi = NULL;
        unsigned tries;

        a->me_client.proto_version = 2;
        a->is_ready = 1;   // as if connected: carrier_add_friend needs it, nothing goes out
        CHECK(carrier_get_address(b, addr, sizeof(addr)) &&
              carrier_add_friend(a, addr, "hi") == 0 &&
              get_friend_number(a, b_id, &fn) == 0 && fn != UINT32_MAX &&
              (fi = friends_get(a->friends, fn)) != NULL, "A adds B (a real friend entry)");
        if (fi) {
            fi->client.proto_version = 3;   // saved from an earlier session
            tries = permit_online_tries;
            notify_friend_connection_cb(fn, true, a);
            CHECK(fi->info.status == CarrierConnectionStatus_Connected && fi->session_proto == 0 &&
                  !friend_takes_permit_online(fi) && permit_online_tries == tries,
                  "saved proto 3, connected, no userinfo yet: no online packet 37");
            {
                Packet *cp = packet_create(PACKET_TYPE_USERINFO, NULL);
                uint8_t *d; size_t dl;
                packet_set_name(cp, "b"); packet_set_descr(cp, ""); packet_set_gender(cp, "");
                packet_set_phone(cp, ""); packet_set_email(cp, ""); packet_set_region(cp, "");
                packet_set_platform(cp, "test"); packet_set_os_version(cp, ""); packet_set_app_version(cp, "");
                packet_set_avatar_url(cp, ""); packet_set_url(cp, ""); packet_set_ens(cp, ""); packet_set_extra(cp, "");
                packet_set_proto_version(cp, 2);
                d = packet_encode(cp, &dl);
                packet_free(cp);
                notify_friend_description_cb(fn, d, dl, a);
                free(d);
            }
            CHECK(fi->session_proto == 2 && !friend_takes_permit_online(fi) && permit_online_tries == tries,
                  "live userinfo proto 2 (downgraded): still no online packet 37");
            {
                Packet *cp = packet_create(PACKET_TYPE_USERINFO, NULL);
                uint8_t *d; size_t dl;
                packet_set_name(cp, "b"); packet_set_descr(cp, ""); packet_set_gender(cp, "");
                packet_set_phone(cp, ""); packet_set_email(cp, ""); packet_set_region(cp, "");
                packet_set_platform(cp, "test"); packet_set_os_version(cp, ""); packet_set_app_version(cp, "");
                packet_set_avatar_url(cp, ""); packet_set_url(cp, ""); packet_set_ens(cp, ""); packet_set_extra(cp, "");
                packet_set_proto_version(cp, 3);
                d = packet_encode(cp, &dl);
                packet_free(cp);
                notify_friend_description_cb(fn, d, dl, a);
                free(d);
            }
            CHECK(fi->session_proto == 3 && friend_takes_permit_online(fi) && permit_online_tries == tries + 1,
                  "live userinfo proto 3: packet 37 tried over the session once");
            notify_friend_connection_cb(fn, false, a);
            CHECK(fi->session_proto == 0 && fi->client.proto_version == 3 && !friend_takes_permit_online(fi),
                  "disconnect clears the session flag (the saved 3 stays, unused)");
            tries = permit_online_tries;
            notify_friend_connection_cb(fn, true, a);
            CHECK(permit_online_tries == tries, "reconnect: nothing online until the new userinfo");
            deref(fi);
        }
    }

    printf("(k) registry merge: registry base + this install's pending ops\n");
    {
        Mailbox *m = a->mailbox;
        cJSON *remote;
        bool differs;
        char kx[] = "11111111111111111111111111111111";
        char ky[] = "22222222222222222222222222222222";
        char kz[] = "33333333333333333333333333333333";

        pthread_mutex_lock(&m->lock);
        cJSON_Delete(m->floors); m->floors = cJSON_CreateObject();
        cJSON_Delete(m->ops);    m->ops = cJSON_CreateArray();
        /* local view after an earlier sync: X and Y; no pending ops */
        cJSON_AddNumberToObject(m->floors, kx, 1000);
        cJSON_AddNumberToObject(m->floors, ky, 2000);
        /* the registry now: another install deleted X (rule 2) */
        remote = cJSON_Parse("{\"v\":1,\"version\":9,\"policy\":{\"stranger\":\"legacy\",\"quota\":0,"
                             "\"retentionDays\":0,\"capacityMB\":0},\"floors\":{\"22222222222222222222222222222222\":2000}}");
        differs = merge_remote(m, remote);
        CHECK(!differs && !cJSON_GetObjectItem(m->floors, kx) &&
              cJSON_GetObjectItem(m->floors, ky)->valuedouble == 2000 && m->version == 9,
              "a floor deleted by another install stays deleted, and no PUT is due");

        /* this install now removes Z and re-adds Y (rule 2) */
        cJSON_AddNumberToObject(m->floors, kz, 5000); push_op(m, "floor", kz, 5000);
        cJSON_DeleteItemFromObject(m->floors, ky);    push_op(m, "delete", ky, 0);
        cJSON_Delete(remote);
        /* a 409 copy: another install raised Y and set X again */
        remote = cJSON_Parse("{\"v\":1,\"version\":10,\"policy\":{\"stranger\":\"legacy\",\"quota\":0,"
                             "\"retentionDays\":0,\"capacityMB\":0},\"floors\":{\"22222222222222222222222222222222\":2500,"
                             "\"11111111111111111111111111111111\":3000}}");
        differs = merge_remote(m, remote);
        CHECK(differs && cJSON_GetArraySize(m->floors) == 2 &&
              cJSON_GetObjectItem(m->floors, kx)->valuedouble == 3000 &&
              cJSON_GetObjectItem(m->floors, kz)->valuedouble == 5000 &&
              !cJSON_GetObjectItem(m->floors, ky) && m->version == 10,
              "our ops go on top of the 409 copy (Z set, Y deleted), the rest is the registry's");
        drop_ops(m, 1);
        CHECK(cJSON_GetArraySize(m->ops) == 1, "a good PUT drops only the ops it carried");
        cJSON_Delete(remote);
        pthread_mutex_unlock(&m->lock);
    }

    carrier_kill(a);
    carrier_kill(b);
    printf("%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
