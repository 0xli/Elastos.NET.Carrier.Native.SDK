/*
 * Mailbox v1 shared test vectors (decent-hq docs/vectors/mailbox-v1, copied
 * to tests/vectors/mailbox-v1; TEST KEYS ONLY). The native side must:
 *   floor-keys.json   reproduce every valid key, never an invalid wrong_key;
 *   permits.json      accept valid (and its base58 and packet-37 forms),
 *                     refuse every invalid; issue-time rule;
 *   snapshots.json    verify valid X-Registry-Sig, refuse invalid_sig,
 *                     reject every invalid_body (and accept the valid ones);
 *   not-friend-403.json  accept valid with box.before(node pk, holder sk),
 *                     refuse every invalid.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include <sodium.h>
#include <cjson/cJSON.h>
#include <crystal.h>

#include "carrier.h"
#include "mailbox.h"
#include "packet.h"

#ifndef MAILBOX_VECTORS_DIR
#define MAILBOX_VECTORS_DIR "tests/vectors/mailbox-v1"
#endif

static int failures = 0, checks = 0;
#define CHECK(cond, what) do { checks++; if (cond) printf("  ok   %s\n", what); \
    else { printf("  FAIL %s (%s:%d)\n", what, __FILE__, __LINE__); failures++; } } while (0)

static cJSON *load(const char *name)
{
    char path[1024];
    FILE *fp;
    long n;
    char *text;
    cJSON *root;

    snprintf(path, sizeof(path), "%s/%s", MAILBOX_VECTORS_DIR, name);
    fp = fopen(path, "rb");
    if (!fp) { printf("cannot open %s\n", path); exit(1); }
    fseek(fp, 0, SEEK_END); n = ftell(fp); fseek(fp, 0, SEEK_SET);
    text = calloc(1, (size_t)n + 1);
    if (fread(text, 1, (size_t)n, fp) != (size_t)n) { printf("short read %s\n", path); exit(1); }
    fclose(fp);
    root = cJSON_Parse(text);
    free(text);
    if (!root) { printf("bad JSON %s\n", path); exit(1); }
    return root;
}

static const char *str(cJSON *o, const char *k)
{
    cJSON *it = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(it) ? it->valuestring : NULL;
}

static size_t unhex(const char *h, uint8_t *out, size_t max)
{
    size_t n = 0;
    if (!h || sodium_hex2bin(out, max, h, strlen(h), NULL, &n, NULL) != 0)
        return (size_t)-1;
    return n;
}

static bool key32(const char *userid, uint8_t out[32])
{
    return userid && base58_decode(userid, strlen(userid), out, 32) == 32;
}

/* base58 with leading zero bytes as '1's (the encoder used for the vectors). */
static bool b58_64(const char *text, uint8_t out[64])
{
    size_t ones = 0, tl = strlen(text);
    while (ones < tl && text[ones] == '1' && ones < 64) ones++;
    memset(out, 0, ones);
    return base58_decode(text + ones, tl - ones, out + ones, 64 - ones) == (ssize_t)(64 - ones);
}

static bool verify_snapshot(const char *owner, const uint8_t *body, size_t len, const char *sig_b58)
{
    uint8_t sig[64];
    uint8_t *msg;
    int ok;

    if (!sig_b58 || !b58_64(sig_b58, sig))
        return false;
    msg = malloc(4 + len);
    memcpy(msg, "BRG1", 4);
    memcpy(msg + 4, body, len);
    ok = carrier_identity_verify(owner, msg, 4 + len, sig);
    free(msg);
    return ok == 1;
}

static void floor_keys(void)
{
    cJSON *root = load("floor-keys.json"), *it;
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    uint8_t o[32], h[32];

    printf("floor-keys.json\n");
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "valid")) {
        bool ok = key32(str(it, "owner"), o) && key32(str(it, "holder"), h);
        if (ok) mailbox_floor_key(o, h, key);
        CHECK(ok && strcmp(key, str(it, "key")) == 0, str(it, "key"));
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "invalid")) {
        bool ok = key32(str(it, "owner"), o) && key32(str(it, "holder"), h);
        if (ok) mailbox_floor_key(o, h, key);
        CHECK(ok && strcmp(key, str(it, "wrong_key")) != 0, str(it, "case"));
    }
    cJSON_Delete(root);
}

static void permits(void)
{
    cJSON *root = load("permits.json"), *it;
    uint8_t p[256], o[32], h[32], b58bin[256], pkt[512];
    uint64_t issued;
    size_t n;

    printf("permits.json\n");
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "valid")) {
        cJSON *want = cJSON_GetObjectItem(it, "issued_ms");
        Packet *cp;
        n = unhex(str(it, "permit_hex"), p, sizeof(p));
        CHECK(key32(str(it, "owner"), o) && key32(str(it, "holder"), h) &&
              mailbox_permit_check(p, n, o, h, &issued) && (double)issued == want->valuedouble,
              "valid permit accepted, issued_ms read");
        CHECK(base58_decode(str(it, "permit_base58"), strlen(str(it, "permit_base58")), b58bin, sizeof(b58bin)) == (ssize_t)n &&
              memcmp(b58bin, p, n) == 0, "its base58 form decodes to the same bytes");
        n = unhex(str(it, "packet37_hex"), pkt, sizeof(pkt));
        cp = packet_decode(pkt, n);
        CHECK(cp && packet_get_type(cp) == PACKET_TYPE_MAILBOX_PERMIT &&
              packet_get_raw_data_length(cp) == MAILBOX_PERMIT_LEN &&
              memcmp(packet_get_raw_data(cp), p, MAILBOX_PERMIT_LEN) == 0,
              "the JS packet-37 bytes decode here to type 37 carrying the permit");
        if (cp) packet_free(cp);
        {
            /* and ours decodes to the same permit */
            uint8_t *mine;
            size_t ml;
            cp = packet_create(PACKET_TYPE_MAILBOX_PERMIT, NULL);
            packet_set_raw_data(cp, p, MAILBOX_PERMIT_LEN);
            mine = packet_encode(cp, &ml);
            packet_free(cp);
            cp = mine ? packet_decode(mine, ml) : NULL;
            CHECK(cp && packet_get_type(cp) == PACKET_TYPE_MAILBOX_PERMIT &&
                  memcmp(packet_get_raw_data(cp), p, MAILBOX_PERMIT_LEN) == 0,
                  "our packet-37 encoding round-trips");
            {
                uint8_t js[512];
                size_t jn = unhex(str(it, "packet37_hex"), js, sizeof(js));
                printf("  info our packet-37 is %zu bytes, the JS one %zu; %s\n", ml, jn,
                       (ml == jn && memcmp(mine, js, ml) == 0) ? "byte-identical" : "different bytes (flatbuffers layout)");
                if (getenv("MAILBOX_DUMP_PACKET37")) {
                    printf("PACKET37_NATIVE_HEX ");
                    for (size_t k = 0; k < ml; k++) printf("%02x", mine[k]);
                    printf("\n");
                }
            }
            if (cp) packet_free(cp);
            free(mine);
        }
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "invalid")) {
        n = unhex(str(it, "permit_hex"), p, sizeof(p));
        CHECK(key32(str(it, "expect_owner"), o) && key32(str(it, "expect_holder"), h) &&
              !mailbox_permit_check(p, n, o, h, NULL), str(it, "case"));
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "issue_time_rule")) {
        uint64_t now = (uint64_t)cJSON_GetObjectItem(it, "now_ms")->valuedouble;
        cJSON *f = cJSON_GetObjectItem(it, "floor_ms");
        uint64_t want = (uint64_t)cJSON_GetObjectItem(it, "issued_ms")->valuedouble;
        bool has = cJSON_IsNumber(f);
        CHECK(mailbox_issue_time(now, has, has ? (uint64_t)f->valuedouble : 0) == want, str(it, "case"));
    }
    /* floor_rule is the Express node's check; the SDK only issues, so it is
     * covered by the issue-time rule (issued > floor). */
    cJSON_Delete(root);
}

static void snapshots(void)
{
    cJSON *root = load("snapshots.json"), *it;
    static uint8_t body[300 * 1024];
    size_t n;

    printf("snapshots.json\n");
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "valid")) {
        n = unhex(str(it, "body_hex"), body, sizeof(body) - 1);
        body[n] = 0;
        CHECK(n == strlen(str(it, "body_utf8")) && memcmp(body, str(it, "body_utf8"), n) == 0 &&
              verify_snapshot(str(it, "owner"), body, n, str(it, "x_registry_sig")),
              str(it, "case"));
        CHECK(mailbox_snapshot_body_valid((const char *)body, n), "  and its body is within the limits");
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "invalid_sig")) {
        n = unhex(str(it, "body_hex"), body, sizeof(body) - 1);
        CHECK(n != (size_t)-1 && !verify_snapshot(str(it, "owner"), body, n, str(it, "x_registry_sig")),
              str(it, "case"));
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "invalid_body")) {
        const char *b = str(it, "body_utf8");
        CHECK(b && !mailbox_snapshot_body_valid(b, strlen(b)), str(it, "case"));
    }
    cJSON_Delete(root);
}

static void not_friend_403(void)
{
    cJSON *root = load("not-friend-403.json"), *keys = load("keys.json"), *it;
    uint8_t node_pk[32], holder_sk[32], shared[32], body[512], req[4096], hash[32], to[32];
    size_t n, rn;

    printf("not-friend-403.json\n");
    unhex(str(cJSON_GetObjectItem(root, "node"), "public_hex"), node_pk, 32);
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(keys, "keys"))
        if (strcmp(str(it, "name"), "holder") == 0)
            unhex(str(it, "secret_hex"), holder_sk, 32);
    crypto_box_beforenm(shared, node_pk, holder_sk);

    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "valid")) {
        n = unhex(str(it, "body_hex"), body, sizeof(body));
        rn = unhex(str(it, "request_body_hex"), req, sizeof(req));
        crypto_hash_sha256(hash, req, rn);
        CHECK(key32(str(it, "to"), to) && mailbox_nf1_check(shared, body, n, to, hash),
              "valid NF1 opened with box.before(node pk, holder sk)");
    }
    cJSON_ArrayForEach(it, cJSON_GetObjectItem(root, "invalid")) {
        const char *bh = str(it, "body_hex");
        n = bh ? unhex(bh, body, sizeof(body)) : 0;
        rn = unhex(str(it, "request_body_hex"), req, sizeof(req));
        crypto_hash_sha256(hash, req, rn);
        CHECK(key32(str(it, "to"), to) && !mailbox_nf1_check(shared, body, n == (size_t)-1 ? 0 : n, to, hash),
              str(it, "case"));
    }
    cJSON_Delete(keys);
    cJSON_Delete(root);
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    floor_keys();
    permits();
    snapshots();
    not_friend_403();
    printf("%s (%d of %d checks failed)\n", failures ? "FAILED" : "PASSED", failures, checks);
    return failures ? 1 : 0;
}
