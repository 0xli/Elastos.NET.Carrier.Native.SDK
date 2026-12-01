/*
 * Mailbox permits + relationship registry, v1.1. See mailbox.h and decent-hq
 * docs/spec-mailbox-permits-v1.md.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <inttypes.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>
#include <strings.h>

#include <sodium.h>
#include <cjson/cJSON.h>
#include <crystal.h>

#include "carrier.h"
#include "carrier_impl.h"
#include "http_client.h"
#include "mailbox.h"

#define MAILBOX_FILE                "mailbox.json"
#define REGISTRY_TIMEOUT_MS         (10 * 1000)  /* http_client_set_timeout takes ms */
#define RETRY_MIN_SEC               15
#define RETRY_MAX_SEC               3600
#define PUT_CONFLICT_ROUNDS         3

struct Mailbox {
    Carrier *w;
    char *path;                 // <data>/mailbox.json
    char *registry;             // base URL, NULL = off
    uint8_t me[32];
    char me_id[CARRIER_MAX_ID_LEN + 1];

    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t worker;
    bool started;
    bool quit;
    bool kicked;

    /* persisted */
    bool registered;            // the registry has a snapshot of ours
    double version;             // last version the registry accepted (or 0)
    bool dirty;                 // local snapshot differs from the registry's
    bool first_run_done;
    cJSON *policy;              // object, sent verbatim inside the snapshot
    cJSON *floors;              // { keyhex: floor_ms }
    cJSON *ops;                 // [ {op:"floor",key,ms} | {op:"delete",key} ]: this
                                // install's floor changes not yet in a good PUT
    cJSON *issued;              // { holder_userid: { "permit": b58, "offline": bool } }
    cJSON *held;                // { owner_userid: b58 }

    /* runtime */
    bool issue_all_pending;
    unsigned generation;        // bumped by every snapshot change
};

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

uint64_t mailbox_now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)(tv.tv_usec / 1000);
}

static void put_u64_be(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

static uint64_t get_u64_be(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static bool userid_to_key(const char *userid, uint8_t key[32])
{
    if (!userid || !*userid || strlen(userid) > CARRIER_MAX_ID_LEN)
        return false;
    return base58_decode(userid, strlen(userid), key, 32) == 32;
}

/* base58 with one '1' per leading zero byte, as every standard decoder
 * expects (crystal's encoder drops them; see express.c base58_encode_std). */
static char *b58_std(const uint8_t *data, size_t len, char *buf, size_t buf_size)
{
    size_t zeros = 0, rest;

    while (zeros < len && data[zeros] == 0)
        zeros++;
    if (zeros + 1 > buf_size)
        return NULL;
    memset(buf, '1', zeros);
    buf[zeros] = '\0';
    if (zeros == len)
        return buf;
    rest = buf_size - zeros;
    if (!base58_encode(data + zeros, len - zeros, buf + zeros, &rest))
        return NULL;
    return buf;
}

/* Inverse of b58_std for a value of known length. */
static bool b58_std_decode(const char *text, uint8_t *out, size_t want)
{
    size_t ones = 0, tl;
    ssize_t n;

    if (!text)
        return false;
    tl = strlen(text);
    while (ones < tl && text[ones] == '1' && ones < want)
        ones++;
    memset(out, 0, ones);
    if (ones == tl)
        return ones == want;
    n = base58_decode(text + ones, tl - ones, out + ones, want - ones);
    return n == (ssize_t)(want - ones);
}

void mailbox_floor_key(const uint8_t owner[32], const uint8_t holder[32],
                       char hex[MAILBOX_FLOOR_KEY_HEX_LEN + 1])
{
    uint8_t buf[64], h[32];

    memcpy(buf, owner, 32);
    memcpy(buf + 32, holder, 32);
    crypto_hash_sha256(h, buf, sizeof(buf));
    sodium_bin2hex(hex, MAILBOX_FLOOR_KEY_HEX_LEN + 1, h, 16);
}

uint64_t mailbox_issue_time(uint64_t now_ms, bool has_floor, uint64_t floor_ms)
{
    return (has_floor && floor_ms + 1 > now_ms) ? floor_ms + 1 : now_ms;
}

bool mailbox_snapshot_body_valid(const char *body, size_t len)
{
    cJSON *root, *v, *version, *policy, *stranger, *floors, *it;
    bool ok = false;
    int n = 0;

    if (!body || !len || len > MAILBOX_SNAPSHOT_MAX_BYTES || strlen(body) != len)
        return false;
    root = cJSON_ParseWithOpts(body, NULL, 1);
    if (!cJSON_IsObject(root))
        goto out;

    v = cJSON_GetObjectItemCaseSensitive(root, "v");
    version = cJSON_GetObjectItemCaseSensitive(root, "version");
    policy = cJSON_GetObjectItemCaseSensitive(root, "policy");
    floors = cJSON_GetObjectItemCaseSensitive(root, "floors");
    if (!cJSON_IsNumber(v) || v->valuedouble != 1)
        goto out;
    if (!cJSON_IsNumber(version) || version->valuedouble < 1 ||
        version->valuedouble != (double)(uint64_t)version->valuedouble)
        goto out;
    if (cJSON_GetObjectItemCaseSensitive(root, "nospam"))     // removed in v1.1
        goto out;
    if (!cJSON_IsObject(policy))
        goto out;
    stranger = cJSON_GetObjectItemCaseSensitive(policy, "stranger");
    if (!cJSON_IsString(stranger) ||
        (strcmp(stranger->valuestring, "legacy") && strcmp(stranger->valuestring, "none") &&
         strcmp(stranger->valuestring, "quota")))
        goto out;
    if (!cJSON_IsObject(floors))
        goto out;
    cJSON_ArrayForEach(it, floors) {
        const char *k = it->string;
        size_t i;
        if (++n > MAILBOX_SNAPSHOT_MAX_FLOORS || !k || strlen(k) != MAILBOX_FLOOR_KEY_HEX_LEN ||
            !cJSON_IsNumber(it) || it->valuedouble < 0)
            goto out;
        for (i = 0; i < MAILBOX_FLOOR_KEY_HEX_LEN; i++)
            if (!((k[i] >= '0' && k[i] <= '9') || (k[i] >= 'a' && k[i] <= 'f')))
                goto out;
    }
    ok = true;
out:
    cJSON_Delete(root);
    return ok;
}

void mailbox_permit_fill(const uint8_t owner[32], const uint8_t holder[32],
                         uint64_t issued_ms, uint8_t out[MAILBOX_PERMIT_LEN])
{
    memcpy(out, MAILBOX_PERMIT_MAGIC, 4);
    memcpy(out + 4, owner, 32);
    memcpy(out + 36, holder, 32);
    put_u64_be(out + 68, issued_ms);
    memset(out + MAILBOX_PERMIT_SIGNED_LEN, 0, 64);
}

bool mailbox_permit_check(const uint8_t *permit, size_t len,
                          const uint8_t owner[32], const uint8_t holder[32],
                          uint64_t *issued_ms)
{
    char owner_id[CARRIER_MAX_ID_LEN + 1];
    size_t idlen = sizeof(owner_id);

    if (!permit || len != MAILBOX_PERMIT_LEN ||
        memcmp(permit, MAILBOX_PERMIT_MAGIC, 4) != 0 ||
        memcmp(permit + 4, owner, 32) != 0 ||
        memcmp(permit + 36, holder, 32) != 0)
        return false;

    if (!base58_encode(owner, 32, owner_id, &idlen))
        return false;
    if (carrier_identity_verify(owner_id, permit, MAILBOX_PERMIT_SIGNED_LEN,
                                permit + MAILBOX_PERMIT_SIGNED_LEN) != 1)
        return false;

    if (issued_ms)
        *issued_ms = get_u64_be(permit + 68);
    return true;
}

bool mailbox_nf1_check(const uint8_t shared_key[32],
                       const uint8_t *body, size_t len,
                       const uint8_t to[32], const uint8_t request_hash[32])
{
    uint8_t plain[MAILBOX_NF1_PLAIN_LEN];

    if (!body || len != MAILBOX_NF1_BODY_LEN)
        return false;
    if (crypto_box_open_easy_afternm(plain, body + 24, len - 24, body, shared_key) != 0)
        return false;
    if (memcmp(plain, "NF1", 3) != 0 ||
        memcmp(plain + 3, to, 32) != 0 ||
        memcmp(plain + 3 + 32 + 8, request_hash, 32) != 0)
        return false;
    return true;
}

/* ------------------------------------------------------------------ */
/* persistence                                                         */
/* ------------------------------------------------------------------ */

static cJSON *obj_or_new(cJSON *parent, const char *name, bool array)
{
    cJSON *o = parent ? cJSON_DetachItemFromObject(parent, name) : NULL;
    if (o && (array ? cJSON_IsArray(o) : cJSON_IsObject(o)))
        return o;
    cJSON_Delete(o);
    return array ? cJSON_CreateArray() : cJSON_CreateObject();
}

/* The policy object of a first registration, as the shared vectors write it
 * (decent-hq docs/vectors/mailbox-v1/snapshots.json). */
static cJSON *default_policy(void)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "stranger", "legacy");
    cJSON_AddNumberToObject(p, "quota", 0);
    cJSON_AddNumberToObject(p, "retentionDays", 0);
    cJSON_AddNumberToObject(p, "capacityMB", 0);
    return p;
}

static void load(Mailbox *m)
{
    FILE *fp;
    long size;
    char *text = NULL;
    cJSON *root = NULL;

    fp = fopen(m->path, "rb");
    if (fp) {
        if (fseek(fp, 0, SEEK_END) == 0 && (size = ftell(fp)) > 0 && size < 8 * 1024 * 1024 &&
            fseek(fp, 0, SEEK_SET) == 0) {
            text = calloc(1, (size_t)size + 1);
            if (text && fread(text, 1, (size_t)size, fp) == (size_t)size)
                root = cJSON_Parse(text);
        }
        fclose(fp);
        free(text);
        if (!root)
            vlogW("Mailbox: %s unreadable, starting afresh", m->path);
    }

    if (root) {
        cJSON *it;
        m->registered = cJSON_IsTrue(cJSON_GetObjectItem(root, "registered"));
        m->dirty = cJSON_IsTrue(cJSON_GetObjectItem(root, "dirty"));
        m->first_run_done = cJSON_IsTrue(cJSON_GetObjectItem(root, "first_run_done"));
        it = cJSON_GetObjectItem(root, "version");
        m->version = cJSON_IsNumber(it) ? it->valuedouble : 0;
    }
    m->policy  = obj_or_new(root, "policy", false);
    if (!cJSON_GetObjectItem(m->policy, "stranger")) {
        cJSON_Delete(m->policy);
        m->policy = default_policy();
    }
    m->floors  = obj_or_new(root, "floors", false);
    m->ops     = obj_or_new(root, "ops", true);
    m->issued  = obj_or_new(root, "issued", false);
    m->held    = obj_or_new(root, "held", false);
    cJSON_Delete(root);
}

/* Caller holds the lock. Write to a temp file, fsync, rename. */
static void save(Mailbox *m)
{
    cJSON *root;
    char *text;
    char tmp[PATH_MAX];
    FILE *fp;
    bool ok = false;

    root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "registered", m->registered);
    cJSON_AddNumberToObject(root, "version", m->version);
    cJSON_AddBoolToObject(root, "dirty", m->dirty);
    cJSON_AddBoolToObject(root, "first_run_done", m->first_run_done);
    cJSON_AddItemReferenceToObject(root, "policy", m->policy);
    cJSON_AddItemReferenceToObject(root, "floors", m->floors);
    cJSON_AddItemReferenceToObject(root, "ops", m->ops);
    cJSON_AddItemReferenceToObject(root, "issued", m->issued);
    cJSON_AddItemReferenceToObject(root, "held", m->held);
    text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!text)
        return;

    snprintf(tmp, sizeof(tmp), "%s.tmp", m->path);
    fp = fopen(tmp, "wb");
    if (fp) {
        size_t n = strlen(text);
        ok = fwrite(text, 1, n, fp) == n && fflush(fp) == 0;
#if !defined(_WIN32)
        if (ok)
            fsync(fileno(fp));
#endif
        ok = (fclose(fp) == 0) && ok;
    }
    if (ok && rename(tmp, m->path) != 0)
        ok = false;
    if (!ok) {
        vlogE("Mailbox: saving %s failed: %s", m->path, strerror(errno));
        remove(tmp);
    }
    cJSON_free(text);
}

/* ------------------------------------------------------------------ */
/* snapshot                                                            */
/* ------------------------------------------------------------------ */

/* Caller holds the lock. The exact bytes that are signed and sent. */
static char *snapshot_body(Mailbox *m, double version)
{
    cJSON *root = cJSON_CreateObject();
    char *text;

    cJSON_AddNumberToObject(root, "v", 1);
    cJSON_AddNumberToObject(root, "version", version);
    cJSON_AddItemReferenceToObject(root, "policy", m->policy);
    cJSON_AddItemReferenceToObject(root, "floors", m->floors);
    text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return text;
}

/* Caller holds the lock. Record a local floor change for the next PUT. */
static void push_op(Mailbox *m, const char *op, const char *key, double ms)
{
    cJSON *o = cJSON_CreateObject();

    cJSON_AddStringToObject(o, "op", op);
    cJSON_AddStringToObject(o, "key", key);
    if (ms > 0)
        cJSON_AddNumberToObject(o, "ms", ms);
    cJSON_AddItemToArray(m->ops, o);
}

/* Apply this install's pending ops, in order, onto a floors object. */
static void apply_ops(Mailbox *m, cJSON *floors)
{
    cJSON *op;

    cJSON_ArrayForEach(op, m->ops) {
        cJSON *kind = cJSON_GetObjectItem(op, "op");
        cJSON *key = cJSON_GetObjectItem(op, "key");
        cJSON *ms = cJSON_GetObjectItem(op, "ms");
        cJSON *cur;

        if (!cJSON_IsString(kind) || !cJSON_IsString(key))
            continue;
        cur = cJSON_GetObjectItem(floors, key->valuestring);
        if (strcmp(kind->valuestring, "delete") == 0) {
            cJSON_DeleteItemFromObject(floors, key->valuestring);
        } else if (strcmp(kind->valuestring, "floor") == 0 && cJSON_IsNumber(ms)) {
            if (!cur)
                cJSON_AddNumberToObject(floors, key->valuestring, ms->valuedouble);
            else if (cur->valuedouble < ms->valuedouble)
                cJSON_SetNumberValue(cur, ms->valuedouble);
        }
    }
}

/* Drop the first n ops (the ones a good PUT carried). */
static void drop_ops(Mailbox *m, int n)
{
    while (n-- > 0 && cJSON_GetArraySize(m->ops) > 0)
        cJSON_DeleteItemFromArray(m->ops, 0);
}

/* Caller holds the lock. Adopt a snapshot the registry holds (a GET, or the
 * body of a 409) as the base: its version, policy and floors. Then apply
 * only this install's pending ops on top, as the JS peer does. A floor that
 * is local but neither in the registry's copy nor in a pending op was
 * deleted by another install (rule 2) and stays deleted. Returns true if the
 * result differs from the registry's copy (a PUT is due). */
static bool merge_remote(Mailbox *m, cJSON *remote)
{
    cJSON *version = cJSON_GetObjectItem(remote, "version");
    cJSON *policy = cJSON_GetObjectItem(remote, "policy");
    cJSON *floors = cJSON_GetObjectItem(remote, "floors");
    cJSON *base, *it;
    bool differs = false;

    if (cJSON_IsNumber(version) && version->valuedouble > m->version)
        m->version = version->valuedouble;

    if (cJSON_IsObject(policy) && cJSON_GetObjectItem(policy, "stranger")) {
        cJSON_Delete(m->policy);
        m->policy = cJSON_Duplicate(policy, 1);
    }

    base = cJSON_CreateObject();
    if (cJSON_IsObject(floors)) {
        cJSON_ArrayForEach(it, floors)
            if (cJSON_IsNumber(it) && it->string)
                cJSON_AddNumberToObject(base, it->string, it->valuedouble);
    }
    apply_ops(m, base);

    /* differs: any key added, removed or changed against the registry's copy */
    cJSON_ArrayForEach(it, base) {
        cJSON *theirs = cJSON_IsObject(floors) ? cJSON_GetObjectItem(floors, it->string) : NULL;
        if (!cJSON_IsNumber(theirs) || theirs->valuedouble != it->valuedouble)
            differs = true;
    }
    if (cJSON_IsObject(floors)) {
        cJSON_ArrayForEach(it, floors)
            if (cJSON_IsNumber(it) && it->string && !cJSON_GetObjectItem(base, it->string))
                differs = true;
    }

    cJSON_Delete(m->floors);
    m->floors = base;
    return differs;
}

/* ------------------------------------------------------------------ */
/* registry I/O (worker thread, no lock held)                          */
/* ------------------------------------------------------------------ */

typedef struct {
    char sig[160];
} RespHeaders;

static size_t on_header(char *buffer, size_t size, size_t nitems, void *userdata)
{
    RespHeaders *h = (RespHeaders *)userdata;
    size_t n = size * nitems;
    static const char name[] = "x-registry-sig:";
    size_t nl = sizeof(name) - 1;

    if (n > nl && strncasecmp(buffer, name, nl) == 0) {
        size_t i = nl, j = 0;
        while (i < n && (buffer[i] == ' ' || buffer[i] == '\t'))
            i++;
        while (i < n && buffer[i] != '\r' && buffer[i] != '\n' && j + 1 < sizeof(h->sig))
            h->sig[j++] = buffer[i++];
        h->sig[j] = '\0';
    }
    return n;
}

/* One request. Returns the HTTP status (or -1 on a transport failure);
 * *body (malloc'd, NUL-terminated) and the signature header on success. */
static long registry_request(Mailbox *m, http_method_t method, const char *url,
                             const char *req_body, const char *req_sig,
                             char **body, size_t *body_len, RespHeaders *hdr)
{
    http_client_t *c;
    long status = -1;
    int rc;

    *body = NULL;
    *body_len = 0;
    memset(hdr, 0, sizeof(*hdr));

    c = http_client_new();
    if (!c)
        return -1;

    rc = http_client_set_url(c, url);
    if (rc == 0) rc = http_client_set_method(c, method);
    if (rc == 0 && req_body) {
        http_client_set_header(c, "Content-Type", "application/json");
        if (req_sig)
            http_client_set_header(c, "X-Registry-Sig", req_sig);
        rc = http_client_set_request_body_instant(c, (void *)req_body, strlen(req_body));
    }
    if (rc == 0) rc = http_client_set_response_header(c, on_header, hdr);
    if (rc == 0) rc = http_client_enable_response_body(c);
    if (rc == 0) http_client_set_timeout(c, REGISTRY_TIMEOUT_MS);
    if (rc == 0) rc = http_client_request(c);
    if (rc == 0 && http_client_get_response_code(c, &status) != 0)
        status = -1;
    if (rc != 0) {
        vlogW("Mailbox: registry %s %s failed (CURLE %d)",
              method == HTTP_METHOD_GET ? "GET" : "PUT", url, rc);
        status = -1;
    }
    if (status > 0) {
        const char *b = http_client_get_response_body(c);
        size_t len = http_client_get_response_body_length(c);
        if (b && len) {
            *body = calloc(1, len + 1);
            if (*body) {
                memcpy(*body, b, len);
                *body_len = len;
            }
        }
    }
    http_client_close(c);
    return status;
}

/* A snapshot the registry served for us: signature valid with our key. */
static cJSON *parse_own_snapshot(Mailbox *m, const char *body, size_t len,
                                 const RespHeaders *hdr)
{
    uint8_t sig[64];
    uint8_t *signed_bytes;
    cJSON *root;
    int ok;

    if (!body || !len || len > MAILBOX_SNAPSHOT_MAX_BYTES)
        return NULL;
    if (!b58_std_decode(hdr->sig, sig, sizeof(sig))) {
        vlogW("Mailbox: registry snapshot without a usable X-Registry-Sig, ignored");
        return NULL;
    }
    signed_bytes = malloc(4 + len);
    if (!signed_bytes)
        return NULL;
    memcpy(signed_bytes, "BRG1", 4);
    memcpy(signed_bytes + 4, body, len);
    ok = carrier_identity_verify(m->me_id, signed_bytes, 4 + len, sig);
    free(signed_bytes);
    if (ok != 1) {
        vlogW("Mailbox: registry snapshot signature does not verify, ignored");
        return NULL;
    }
    /* Limits and shape (vectors snapshots.json invalid_body). */
    if (!mailbox_snapshot_body_valid(body, len)) {
        vlogW("Mailbox: registry snapshot breaks the v1 limits or shape, ignored");
        return NULL;
    }
    root = cJSON_ParseWithOpts(body, NULL, 1);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

/* GET (until registered), then PUT while dirty. Returns 0 when the registry
 * holds our current snapshot, -1 to retry later. */
static int registry_sync(Mailbox *m)
{
    char url[512];
    char *body = NULL;
    size_t body_len = 0;
    RespHeaders hdr;
    long status;
    bool registered;
    int round;

    pthread_mutex_lock(&m->lock);
    if (!m->registry) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    snprintf(url, sizeof(url), "%s/r/%s", m->registry, m->me_id);
    registered = m->registered;
    pthread_mutex_unlock(&m->lock);

    if (!registered) {
        /* Always GET before the first PUT: a reinstall must not overwrite. */
        status = registry_request(m, HTTP_METHOD_GET, url, NULL, NULL, &body, &body_len, &hdr);
        if (status == 200) {
            cJSON *remote = parse_own_snapshot(m, body, body_len, &hdr);
            if (!remote) {
                free(body);
                return -1;
            }
            pthread_mutex_lock(&m->lock);
            m->registered = true;
            m->dirty = merge_remote(m, remote);
            m->generation++;
            save(m);
            pthread_mutex_unlock(&m->lock);
            cJSON_Delete(remote);
            vlogI("Mailbox: registry already holds our snapshot (version %.0f)", m->version);
        } else if (status == 404) {
            pthread_mutex_lock(&m->lock);
            m->dirty = true;    // first PUT creates it
            pthread_mutex_unlock(&m->lock);
            vlogI("Mailbox: not registered yet, registering");
        } else {
            vlogW("Mailbox: registry GET answered %ld", status);
            free(body);
            return -1;
        }
        free(body);
        body = NULL;
    }

    for (round = 0; round < PUT_CONFLICT_ROUNDS; round++) {
        char *snap;
        char sig_b58[128];
        uint8_t sig[64];
        uint8_t *to_sign;
        size_t snap_len;
        double version;
        unsigned gen;
        int nops;

        pthread_mutex_lock(&m->lock);
        if (!m->dirty) {
            pthread_mutex_unlock(&m->lock);
            return 0;
        }
        if (cJSON_GetArraySize(m->floors) > MAILBOX_SNAPSHOT_MAX_FLOORS)
            vlogW("Mailbox: %d floors, over the registry's %d",
                  cJSON_GetArraySize(m->floors), MAILBOX_SNAPSHOT_MAX_FLOORS);
        version = m->version + 1;
        gen = m->generation;
        nops = cJSON_GetArraySize(m->ops);
        snap = snapshot_body(m, version);
        pthread_mutex_unlock(&m->lock);
        if (!snap)
            return -1;

        snap_len = strlen(snap);
        to_sign = malloc(4 + snap_len);
        if (!to_sign) {
            cJSON_free(snap);
            return -1;
        }
        memcpy(to_sign, "BRG1", 4);
        memcpy(to_sign + 4, snap, snap_len);
        if (carrier_identity_sign(m->w, to_sign, 4 + snap_len, sig) != 0 ||
            !b58_std(sig, sizeof(sig), sig_b58, sizeof(sig_b58))) {
            free(to_sign);
            cJSON_free(snap);
            return -1;
        }
        free(to_sign);

        status = registry_request(m, HTTP_METHOD_PUT, url, snap, sig_b58, &body, &body_len, &hdr);
        cJSON_free(snap);

        if (status == 200 || status == 201 || status == 204) {
            pthread_mutex_lock(&m->lock);
            m->registered = true;
            if (version > m->version)
                m->version = version;
            drop_ops(m, nops);  // later ops (made during the PUT) stay
            if (m->generation == gen)
                m->dirty = false;
            save(m);
            pthread_mutex_unlock(&m->lock);
            free(body);
            vlogI("Mailbox: registry snapshot version %.0f stored", version);
            continue;   // loops back; returns 0 unless it changed meanwhile
        }

        if (status == 409) {
            cJSON *remote = parse_own_snapshot(m, body, body_len, &hdr);
            free(body);
            body = NULL;
            if (!remote) {
                /* No usable copy: start over from a GET next time. */
                pthread_mutex_lock(&m->lock);
                m->registered = false;
                pthread_mutex_unlock(&m->lock);
                return -1;
            }
            pthread_mutex_lock(&m->lock);
            merge_remote(m, remote);
            m->registered = true;
            m->dirty = true;
            m->generation++;
            save(m);
            pthread_mutex_unlock(&m->lock);
            cJSON_Delete(remote);
            vlogI("Mailbox: registry had a newer snapshot, merged; PUT again");
            continue;
        }

        vlogW("Mailbox: registry PUT answered %ld", status);
        free(body);
        return -1;
    }

    return -1;
}

/* The worker holds a reference on the Carrier (taken in mailbox_start), so
 * carrier_kill() never waits for a registry request in flight: it only asks
 * the worker to stop (mailbox_stop), and the last deref, here or in the
 * application, frees both. */
static void *worker_main(void *arg)
{
    Mailbox *m = (Mailbox *)arg;
    Carrier *w = m->w;
    unsigned backoff = RETRY_MIN_SEC;

    for (;;) {
        bool failed;
        struct timespec until;
        struct timeval now;

        failed = registry_sync(m) < 0;

        pthread_mutex_lock(&m->lock);
        if (!m->first_run_done) {
            /* Permits are issued after the first attempt whether or not the
             * registry answered: issued = max(now, floor + 1) is right in
             * both cases, and the floors only matter to the registry. */
            m->first_run_done = true;
            m->issue_all_pending = true;
            save(m);
        }

        if (!failed)
            backoff = RETRY_MIN_SEC;
        gettimeofday(&now, NULL);
        until.tv_sec = now.tv_sec + (failed ? backoff : RETRY_MAX_SEC);
        until.tv_nsec = now.tv_usec * 1000;
        while (!m->quit && !m->kicked) {
            if (pthread_cond_timedwait(&m->cond, &m->lock, &until) == ETIMEDOUT)
                break;
        }
        m->kicked = false;
        if (m->quit) {
            pthread_mutex_unlock(&m->lock);
            break;
        }
        pthread_mutex_unlock(&m->lock);

        if (failed) {
            backoff *= 2;
            if (backoff > RETRY_MAX_SEC)
                backoff = RETRY_MAX_SEC;
        }
    }
    deref(w);   // may free the Carrier and this Mailbox: nothing after it
    return NULL;
}

static void kick_locked(Mailbox *m)
{
    m->kicked = true;
    pthread_cond_signal(&m->cond);
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

Mailbox *mailbox_create(Carrier *w, const char *data_dir)
{
    Mailbox *m;
    size_t len;

    m = calloc(1, sizeof(*m));
    if (!m)
        return NULL;

    m->w = w;
    len = strlen(data_dir) + sizeof(MAILBOX_FILE) + 2;
    m->path = malloc(len);
    if (!m->path) {
        free(m);
        return NULL;
    }
    snprintf(m->path, len, "%s/%s", data_dir, MAILBOX_FILE);
    m->registry = strdup(MAILBOX_DEFAULT_REGISTRY_URL);
    strncpy(m->me_id, w->me.userid, sizeof(m->me_id) - 1);
    if (!userid_to_key(m->me_id, m->me)) {
        free(m->registry);
        free(m->path);
        free(m);
        return NULL;
    }

    pthread_mutex_init(&m->lock, NULL);
    pthread_cond_init(&m->cond, NULL);
    load(m);
    return m;
}

void mailbox_start(Mailbox *m)
{
    if (!m)
        return;
    pthread_mutex_lock(&m->lock);
    if (!m->started && !m->quit) {
        ref(m->w);
        if (pthread_create(&m->worker, NULL, worker_main, m) == 0) {
            m->started = true;
        } else {
            deref(m->w);
            vlogE("Mailbox: cannot start the worker thread");
        }
    }
    pthread_mutex_unlock(&m->lock);
}

void mailbox_stop(Mailbox *m)
{
    if (!m)
        return;
    pthread_mutex_lock(&m->lock);
    m->quit = true;
    pthread_cond_signal(&m->cond);
    pthread_mutex_unlock(&m->lock);
}

void mailbox_destroy(Mailbox *m)
{
    bool started;

    if (!m)
        return;

    pthread_mutex_lock(&m->lock);
    m->quit = true;
    started = m->started;
    pthread_cond_signal(&m->cond);
    pthread_mutex_unlock(&m->lock);
    /* With a started worker this runs on the worker itself (its deref was
     * the last one): detach instead of joining ourselves. */
    if (started) {
        if (pthread_equal(pthread_self(), m->worker))
            pthread_detach(m->worker);
        else
            pthread_join(m->worker, NULL);
    }

    pthread_mutex_lock(&m->lock);
    save(m);
    pthread_mutex_unlock(&m->lock);

    cJSON_Delete(m->policy);
    cJSON_Delete(m->floors);
    cJSON_Delete(m->ops);
    cJSON_Delete(m->issued);
    cJSON_Delete(m->held);
    pthread_cond_destroy(&m->cond);
    pthread_mutex_destroy(&m->lock);
    free(m->registry);
    free(m->path);
    free(m);
}

int mailbox_set_registry_url(Mailbox *m, const char *url)
{
    char *copy = NULL;
    size_t n;

    if (!m)
        return -1;
    if (url && *url) {
        if (strncmp(url, "https://", 8) != 0 && strncmp(url, "http://", 7) != 0)
            return -1;
        copy = strdup(url);
        if (!copy)
            return -1;
        n = strlen(copy);
        while (n > 0 && copy[n - 1] == '/')
            copy[--n] = '\0';
    }
    pthread_mutex_lock(&m->lock);
    free(m->registry);
    m->registry = copy;
    kick_locked(m);
    pthread_mutex_unlock(&m->lock);
    return 0;
}

/* ------------------------------------------------------------------ */
/* owner side                                                          */
/* ------------------------------------------------------------------ */

static double floor_of(Mailbox *m, const uint8_t holder[32], char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1])
{
    cJSON *f;

    mailbox_floor_key(m->me, holder, key);
    f = cJSON_GetObjectItem(m->floors, key);
    return cJSON_IsNumber(f) ? f->valuedouble : -1;
}

int mailbox_issue(Mailbox *m, const char *holder, uint8_t permit[MAILBOX_PERMIT_LEN])
{
    uint8_t hk[32];
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    char b58[MAILBOX_PERMIT_B58_MAX];
    size_t b58len = sizeof(b58);
    uint64_t issued, now;
    double floor;
    cJSON *rec;

    if (!m || !userid_to_key(holder, hk))
        return -1;

    pthread_mutex_lock(&m->lock);
    now = mailbox_now_ms();
    floor = floor_of(m, hk, key);
    issued = mailbox_issue_time(now, floor >= 0, floor >= 0 ? (uint64_t)floor : 0);

    mailbox_permit_fill(m->me, hk, issued, permit);
    if (carrier_identity_sign(m->w, permit, MAILBOX_PERMIT_SIGNED_LEN,
                              permit + MAILBOX_PERMIT_SIGNED_LEN) != 0 ||
        !base58_encode(permit, MAILBOX_PERMIT_LEN, b58, &b58len)) {
        pthread_mutex_unlock(&m->lock);
        vlogE("Mailbox: signing a permit for %s failed", holder);
        return -1;
    }

    cJSON_DeleteItemFromObject(m->issued, holder);
    rec = cJSON_CreateObject();
    cJSON_AddStringToObject(rec, "permit", b58);
    cJSON_AddBoolToObject(rec, "offline", false);
    cJSON_AddItemToObject(m->issued, holder, rec);
    save(m);
    pthread_mutex_unlock(&m->lock);

    vlogI("Mailbox: permit issued to %s (issued %" PRIu64 ")", holder, issued);
    return 0;
}

bool mailbox_get_issued(Mailbox *m, const char *holder, uint8_t permit[MAILBOX_PERMIT_LEN])
{
    cJSON *rec, *p;
    bool ok = false;

    if (!m || !holder)
        return false;
    pthread_mutex_lock(&m->lock);
    rec = cJSON_GetObjectItem(m->issued, holder);
    p = rec ? cJSON_GetObjectItem(rec, "permit") : NULL;
    if (cJSON_IsString(p))
        ok = base58_decode(p->valuestring, strlen(p->valuestring), permit,
                           MAILBOX_PERMIT_LEN) == MAILBOX_PERMIT_LEN;
    pthread_mutex_unlock(&m->lock);
    return ok;
}

void mailbox_mark_offline_sent(Mailbox *m, const char *holder)
{
    cJSON *rec;

    if (!m || !holder)
        return;
    pthread_mutex_lock(&m->lock);
    rec = cJSON_GetObjectItem(m->issued, holder);
    if (rec) {
        cJSON_DeleteItemFromObject(rec, "offline");
        cJSON_AddBoolToObject(rec, "offline", true);
        save(m);
    }
    pthread_mutex_unlock(&m->lock);
}

bool mailbox_offline_sent(Mailbox *m, const char *holder)
{
    cJSON *rec;
    bool sent = false;

    if (!m || !holder)
        return false;
    pthread_mutex_lock(&m->lock);
    rec = cJSON_GetObjectItem(m->issued, holder);
    sent = rec && cJSON_IsTrue(cJSON_GetObjectItem(rec, "offline"));
    pthread_mutex_unlock(&m->lock);
    return sent;
}

void mailbox_on_removed(Mailbox *m, const char *holder)
{
    uint8_t hk[32];
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    double floor, now;

    if (!m || !userid_to_key(holder, hk))
        return;

    pthread_mutex_lock(&m->lock);
    now = (double)mailbox_now_ms();
    floor = floor_of(m, hk, key);
    if (floor >= now)
        now = floor + 1;     // floors only rise
    cJSON_DeleteItemFromObject(m->floors, key);
    cJSON_AddNumberToObject(m->floors, key, now);
    push_op(m, "floor", key, now);

    cJSON_DeleteItemFromObject(m->issued, holder);
    m->dirty = true;
    m->generation++;
    save(m);
    kick_locked(m);
    pthread_mutex_unlock(&m->lock);

    vlogI("Mailbox: floor set for removed friend %s; registry update queued", holder);
}

bool mailbox_on_readded(Mailbox *m, const char *holder, int holder_proto)
{
    uint8_t hk[32];
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    bool gone = false;

    if (!m || !userid_to_key(holder, hk) ||
        holder_proto >= CARRIER_AGENTNET_PROTO_VERSION_MAILBOX)
        return false;

    pthread_mutex_lock(&m->lock);
    if (floor_of(m, hk, key) >= 0) {
        cJSON_DeleteItemFromObject(m->floors, key);
        push_op(m, "delete", key, 0);
        m->dirty = true;
        m->generation++;
        save(m);
        kick_locked(m);
        gone = true;
    }
    pthread_mutex_unlock(&m->lock);

    if (gone)
        vlogI("Mailbox: %s is a friend again and cannot hold permits (proto %d): floor deleted",
              holder, holder_proto);
    return gone;
}

bool mailbox_take_issue_all(Mailbox *m)
{
    bool take;

    if (!m)
        return false;
    pthread_mutex_lock(&m->lock);
    take = m->issue_all_pending;
    m->issue_all_pending = false;
    pthread_mutex_unlock(&m->lock);
    return take;
}

/* ------------------------------------------------------------------ */
/* holder side                                                         */
/* ------------------------------------------------------------------ */

bool mailbox_store_held(Mailbox *m, const char *owner, const uint8_t *permit, size_t len)
{
    uint8_t ok_[32];
    uint64_t issued = 0, have = 0;
    uint8_t old[MAILBOX_PERMIT_LEN];
    char b58[MAILBOX_PERMIT_B58_MAX];
    size_t b58len = sizeof(b58);
    cJSON *cur;

    if (!m || !userid_to_key(owner, ok_))
        return false;
    if (!mailbox_permit_check(permit, len, ok_, m->me, &issued)) {
        vlogW("Mailbox: permit from %s does not check out, ignored", owner);
        return false;
    }
    if (!base58_encode(permit, MAILBOX_PERMIT_LEN, b58, &b58len))
        return false;

    pthread_mutex_lock(&m->lock);
    cur = cJSON_GetObjectItem(m->held, owner);
    if (cJSON_IsString(cur) &&
        base58_decode(cur->valuestring, strlen(cur->valuestring), old, sizeof(old)) == MAILBOX_PERMIT_LEN)
        have = get_u64_be(old + 68);
    if (cJSON_IsString(cur) && have >= issued) {
        pthread_mutex_unlock(&m->lock);
        return false;
    }
    cJSON_DeleteItemFromObject(m->held, owner);
    cJSON_AddStringToObject(m->held, owner, b58);
    save(m);
    pthread_mutex_unlock(&m->lock);

    vlogI("Mailbox: permit from %s kept (issued %" PRIu64 ")", owner, issued);
    return true;
}

bool mailbox_get_held_b58(Mailbox *m, const char *owner, char *buf, size_t buflen)
{
    cJSON *cur;
    bool ok = false;

    if (!m || !owner || !buf || !buflen)
        return false;
    pthread_mutex_lock(&m->lock);
    cur = cJSON_GetObjectItem(m->held, owner);
    if (cJSON_IsString(cur) && strlen(cur->valuestring) < buflen) {
        strcpy(buf, cur->valuestring);
        ok = true;
    }
    pthread_mutex_unlock(&m->lock);
    return ok;
}

/* ------------------------------------------------------------------ */
/* test seams                                                          */
/* ------------------------------------------------------------------ */

bool mailbox_test_floor(Mailbox *m, const char *holder, uint64_t *floor_ms)
{
    uint8_t hk[32];
    char key[MAILBOX_FLOOR_KEY_HEX_LEN + 1];
    double f;

    if (!m || !userid_to_key(holder, hk))
        return false;
    pthread_mutex_lock(&m->lock);
    f = floor_of(m, hk, key);
    pthread_mutex_unlock(&m->lock);
    if (f < 0)
        return false;
    if (floor_ms)
        *floor_ms = (uint64_t)f;
    return true;
}

bool mailbox_test_registry_state(Mailbox *m, bool *registered, uint64_t *version, bool *dirty)
{
    if (!m)
        return false;
    pthread_mutex_lock(&m->lock);
    if (registered) *registered = m->registered;
    if (version) *version = (uint64_t)m->version;
    if (dirty) *dirty = m->dirty;
    pthread_mutex_unlock(&m->lock);
    return true;
}

void mailbox_test_kick(Mailbox *m)
{
    if (!m)
        return;
    pthread_mutex_lock(&m->lock);
    kick_locked(m);
    pthread_mutex_unlock(&m->lock);
}
