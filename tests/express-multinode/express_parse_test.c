/*
 * express_parse_test — drive the Express pull parser directly.
 *
 * Includes express.c so the libcurl write callback (http_read_data), the
 * frame parser and the hold store can be fed crafted bytes deterministically:
 * each bad kind of offline item first, in the middle and last between valid
 * ones; the terminator alone in its own callback; the response split at
 * every byte boundary; a cut-off transfer and its retry; injected local
 * failures; hostile lengths; hold caps; release on accept and after a
 * restart. No network: the carrier has no bootstraps and its one Express
 * node is 127.0.0.1:1 (connection refused).
 *
 * Built with -DOLD_EXPRESS and the express.c of b746ffe it shows the old
 * behaviour (one bad item fails the whole body, nothing behind it arrives).
 *
 * Run with the same cmake tree as express_multinode_test; it links the
 * static libcarrier.a, so the extern names of the included express.c are
 * renamed to avoid clashing with the archive's copy. The carrier itself uses
 * the archive's connector (same source, same layout); this file's copy of the
 * parser is what the test calls.
 */
#define express_connector_create             test_express_connector_create
#define express_connector_kill               test_express_connector_kill
#define express_enqueue_post_request         test_express_enqueue_post_request
#define express_enqueue_post_message_with_receipt test_express_enqueue_post_message_with_receipt
#define express_enqueue_pull_messages        test_express_enqueue_pull_messages
#define express_enqueue_hold_release         test_express_enqueue_hold_release
#define express_offline_message_done         test_express_offline_message_done
#define express_get_status                   test_express_get_status
#define http_read_data                       test_http_read_data
#define http_write_data                      test_http_write_data

#ifndef OLD_EXPRESS
#define EXPRESS_TEST_HOOKS 1
#include "express.c"
#else
#include EXPRESS_C_PATH
#endif

#include "packet_generated.h"
#include <sys/stat.h>
#include <sys/wait.h>
#include <sodium.h>

#ifndef EXP_PULL_MAX_BUFFER            /* the old express.c has no cap */
#define EXP_PULL_MAX_BUFFER (16u * 1024 * 1024)
#endif

/* ------------------------------------------------------------------ */

static int g_failures;
static int g_checks;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (cond) { printf("  [ok  ] " __VA_ARGS__); printf("\n"); } \
    else { g_failures++; printf("  [FAIL] " __VA_ARGS__); printf("   (%s:%d)\n", __FILE__, __LINE__); } \
    fflush(stdout); \
} while (0)

typedef struct {
    char from[CARRIER_MAX_ID_LEN + 1];
    char text[64];
    uint64_t ts;
} Delivered;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static Delivered g_msgs[2048];
static int g_nmsgs;
static Delivered g_reqs[2048];
static int g_nreqs;

static volatile int g_request_die;   // section 10: the process dies in the request callback

static void on_request(Carrier *w, const char *userid, const CarrierUserInfo *info,
                       const char *hello, void *ctx)
{
    (void)w; (void)info; (void)ctx;
    if (g_request_die) {
        usleep(300000);
        _exit(0);
    }
    pthread_mutex_lock(&g_lock);
    if (g_nreqs < (int)(sizeof(g_reqs) / sizeof(g_reqs[0]))) {
        strncpy(g_reqs[g_nreqs].from, userid, CARRIER_MAX_ID_LEN);
        strncpy(g_reqs[g_nreqs].text, hello ? hello : "", sizeof(g_reqs[0].text) - 1);
        g_nreqs++;
    }
    pthread_mutex_unlock(&g_lock);
}

static void on_message(Carrier *w, const char *from, const void *msg, size_t len,
                       int64_t timestamp, bool offline, void *ctx)
{
    (void)w; (void)offline; (void)ctx;
    pthread_mutex_lock(&g_lock);
    if (g_nmsgs < (int)(sizeof(g_msgs) / sizeof(g_msgs[0]))) {
        size_t n = len < sizeof(g_msgs[0].text) - 1 ? len : sizeof(g_msgs[0].text) - 1;
        strncpy(g_msgs[g_nmsgs].from, from, CARRIER_MAX_ID_LEN);
        memcpy(g_msgs[g_nmsgs].text, msg, n);
        g_msgs[g_nmsgs].text[n] = '\0';
        g_msgs[g_nmsgs].ts = (uint64_t)timestamp;
        g_nmsgs++;
    }
    pthread_mutex_unlock(&g_lock);
}

/* The friend_offline_message callback (section 9): records like on_message
 * and answers by g_offline_mode. */
enum { OFFLINE_TAKE = 0, OFFLINE_REFUSE = 1, OFFLINE_DIE = 2 };
static volatile int g_use_offline_cb;
static volatile int g_offline_mode;
static volatile int g_offline_calls;

static bool on_offline_message(Carrier *w, const char *from, const void *msg, size_t len,
                               int64_t timestamp, void *ctx)
{
    g_offline_calls++;
    if (g_offline_mode == OFFLINE_DIE) {
        // the process dies after the pull and before the app stored it
        usleep(300000);
        _exit(0);
    }
    on_message(w, from, msg, len, timestamp, true, ctx);
    return g_offline_mode == OFFLINE_TAKE;
}

static int msgs_count(void) { int n; pthread_mutex_lock(&g_lock); n = g_nmsgs; pthread_mutex_unlock(&g_lock); return n; }
static int reqs_count(void) { int n; pthread_mutex_lock(&g_lock); n = g_nreqs; pthread_mutex_unlock(&g_lock); return n; }
static void reset_counts(void) { pthread_mutex_lock(&g_lock); g_nmsgs = 0; g_nreqs = 0; pthread_mutex_unlock(&g_lock); }

/* Wait until at least `m` messages and `r` requests arrived, or time out. */
static void settle(int m, int r, int timeout_ms)
{
    int waited = 0;
    int quiet = 0, lm = -1, lr = -1;
    while ((msgs_count() < m || reqs_count() < r) && waited < timeout_ms) {
        usleep(20000);
        waited += 20;
    }
    // then wait until nothing new arrives for 300 ms (stragglers, duplicates)
    while (quiet < 300 && waited < timeout_ms + 3000) {
        int cm = msgs_count(), cr = reqs_count();
        if (cm == lm && cr == lr)
            quiet += 50;
        else
            quiet = 0;
        lm = cm; lr = cr;
        usleep(50000);
        waited += 50;
    }
}

/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t pk[PUBLIC_KEY_BYTES];
    uint8_t sk[SECRET_KEY_BYTES];
    char userid[CARRIER_MAX_ID_LEN + 1];
    uint8_t shared[SYMMETRIC_KEY_BYTES];   // with the receiver
} Identity;

static Carrier *g_w;
static pthread_t g_run_thread;
static char g_data_dir[PATH_MAX];
static uint8_t g_node_key[SYMMETRIC_KEY_BYTES];   // the "node shared key" the frames are encrypted with
static char g_node_pk_b58[CARRIER_MAX_ID_LEN + 1];
static char g_my_address[CARRIER_MAX_ADDRESS_LEN + 1];
static uint8_t g_my_pk[PUBLIC_KEY_BYTES];

static void identity_new(Identity *id)
{
    size_t len = sizeof(id->userid);
    // The shared base58 drops a leading zero byte, so a key that starts with
    // 0x00 (1 in 256) gets an id nothing accepts. Not what this test is about.
    do {
        crypto_create_keypair(id->pk, id->sk);
    } while (id->pk[0] == 0);
    base58_encode(id->pk, sizeof(id->pk), id->userid, &len);
    crypto_compute_symmetric_key(g_my_pk, id->sk, id->shared);
}

static void *run_thread(void *arg)
{
    carrier_run((Carrier *)arg, 50);
    return NULL;
}

static void start_carrier(void)
{
    CarrierOptions opts;
    CarrierCallbacks cbs;
    ExpressNode node;
    size_t len;

    memset(&node, 0, sizeof(node));
    node.ipv4 = "127.0.0.1";
    node.port = "1";
    node.public_key = g_node_pk_b58;

    memset(&opts, 0, sizeof(opts));
    opts.persistent_location = g_data_dir;
    opts.udp_enabled = true;
    opts.log_level = getenv("EXPRESS_TEST_LOGLEVEL") ? atoi(getenv("EXPRESS_TEST_LOGLEVEL")) : CarrierLogLevel_Warning;
    opts.express_nodes_size = 1;
    opts.express_nodes = &node;

    memset(&cbs, 0, sizeof(cbs));
    cbs.friend_request = on_request;
    cbs.friend_message = on_message;
    if (g_use_offline_cb)
        cbs.friend_offline_message = on_offline_message;

    g_w = carrier_new(&opts, &cbs, NULL);
    if (!g_w) {
        fprintf(stderr, "carrier_new failed: 0x%x\n", carrier_get_error());
        exit(2);
    }
    carrier_get_address(g_w, g_my_address, sizeof(g_my_address));
    len = sizeof(g_my_pk);
    base58_decode(g_w->me.userid, strlen(g_w->me.userid), g_my_pk, len);
    g_w->is_ready = true;   // carrier_accept_friend needs it; no DHT here
    pthread_create(&g_run_thread, NULL, run_thread, g_w);
    // carrier_kill before carrier_run has set `running` neither stops the
    // loop nor keeps the core alive under it (a hang, or a crash in the
    // loop): wait for it, as the iOS app does (CarrierLoopWatch).
    {
        int waited = 0;
        while (!g_w->running && waited < 5000) {
            usleep(5000);
            waited += 5;
        }
    }
}

static void stop_carrier(void)
{
    carrier_kill(g_w);
    pthread_join(g_run_thread, NULL);
    g_w = NULL;
}

static ExpressConnector *conn(void) { return g_w->connector; }

/* ---- run a function on the connector's laundry thread ------------- */

typedef struct {
    ExpTasklet base;
    void (*fn)(void *);
    void *arg;
    pthread_mutex_t m;
    pthread_cond_t c;
    int done;
} TestTasklet;

static int test_runner(ExpTasklet *b)
{
    TestTasklet *t = (TestTasklet *)b;
    t->fn(t->arg);
    pthread_mutex_lock(&t->m);
    t->done = 1;
    pthread_cond_signal(&t->c);
    pthread_mutex_unlock(&t->m);
    return 0;
}

static void on_laundry(void (*fn)(void *), void *arg)
{
    ExpressConnector *c = conn();
    TestTasklet *t = rc_zalloc(sizeof(*t), NULL);
    t->base.entry.data = t;
    t->base.connector = c;
    t->base.runner = test_runner;
    t->fn = fn;
    t->arg = arg;
    pthread_mutex_init(&t->m, NULL);
    pthread_cond_init(&t->c, NULL);

    pthread_mutex_lock(&c->lock);
    linked_list_push_head(c->task_list, &t->base.entry);
    pthread_mutex_unlock(&c->lock);
    pthread_cond_signal(&c->cond);

    pthread_mutex_lock(&t->m);
    while (!t->done)
        pthread_cond_wait(&t->c, &t->m);
    pthread_mutex_unlock(&t->m);
    pthread_mutex_destroy(&t->m);
    pthread_cond_destroy(&t->c);
    deref(t);
}

/* ---- building bodies ---------------------------------------------- */

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
} Body;

static void body_init(Body *b) { b->cap = 1 << 20; b->buf = malloc(b->cap); b->len = 0; }
static void body_free(Body *b) { free(b->buf); b->buf = NULL; }
static void body_grow(Body *b, size_t need)
{
    while (b->len + need > b->cap) {
        b->cap *= 2;
        b->buf = realloc(b->buf, b->cap);
    }
}

static void body_raw_frame(Body *b, uint32_t magic_net, uint32_t len_host, const uint8_t *cipher, size_t clen)
{
    uint32_t len_net = htonl(len_host);
    body_grow(b, 8 + clen);
    memcpy(b->buf + b->len, &magic_net, 4);
    memcpy(b->buf + b->len + 4, &len_net, 4);
    memcpy(b->buf + b->len + 8, cipher, clen);
    b->len += 8 + clen;
}

/* One frame: encrypt `plain` with the node key. */
static void body_frame(Body *b, const uint8_t *plain, size_t plen)
{
    uint8_t *cipher = malloc(plen + NONCE_BYTES + ZERO_BYTES);
    ssize_t clen = encrypt_data(g_node_key, (uint8_t *)plain, plen, cipher);
    assert(clen > 0);
    body_raw_frame(b, conn()->magic_num, (uint32_t)clen, cipher, (size_t)clen);
    free(cipher);
}

static void body_terminator(Body *b)
{
    body_raw_frame(b, conn()->magic_num, 0, NULL, 0);
}

/* The pullmsg flatbuffer as the server builds it. from/address may be NULL. */
static size_t build_pullmsg(uint8_t **out, const char *from, uint8_t type, uint64_t ts,
                            const char *address, const uint8_t *payload, size_t plen)
{
    flatcc_builder_t B;
    flatbuffers_string_ref_t from_ref = 0, addr_ref = 0;
    flatbuffers_uint8_vec_ref_t payload_ref = 0;
    flatcc_builder_ref_t root;
    size_t size = 0;

    flatcc_builder_init(&B);
    flatcc_builder_start_buffer(&B, 0, 0, 0);
    if (from)
        from_ref = flatcc_builder_create_string_str(&B, from);
    if (address)
        addr_ref = flatcc_builder_create_string_str(&B, address);
    if (payload)
        payload_ref = flatbuffers_uint8_vec_create(&B, payload, plen);
    // start/add/end, not _create: the server omits absent fields, and a
    // zero offset for an absent string is (rightly) rejected by the verifier.
    carrier_pullmsg_start(&B);
    carrier_pullmsg_id_add(&B, ts);
    if (from_ref)
        carrier_pullmsg_from_add(&B, from_ref);
    carrier_pullmsg_type_add(&B, type);
    carrier_pullmsg_timestamp_add(&B, ts);
    if (addr_ref)
        carrier_pullmsg_address_add(&B, addr_ref);
    if (payload_ref)
        carrier_pullmsg_payload_add(&B, payload_ref);
    root = carrier_pullmsg_end(&B);
    flatcc_builder_end_buffer(&B, root);
    *out = flatcc_builder_finalize_buffer(&B, &size);
    flatcc_builder_clear(&B);
    return size;
}

/* A carrier MESSAGE packet carrying `text`, encrypted for the receiver by `sender`. */
static size_t friend_payload(uint8_t **out, const Identity *sender, const char *text)
{
    Packet *cp = packet_create(PACKET_TYPE_MESSAGE, NULL);
    size_t plen = 0;
    uint8_t *packet;
    ssize_t clen;

    packet_set_raw_data(cp, text, strlen(text));
    packet = packet_encode(cp, &plen);
    packet_free(cp);
    *out = malloc(plen + NONCE_BYTES + ZERO_BYTES);
    clen = encrypt_data((uint8_t *)sender->shared, packet, plen, *out);
    free(packet);
    assert(clen > 0);
    return (size_t)clen;
}

static void add_item_M(Body *b, const Identity *sender, const char *text, uint64_t ts)
{
    uint8_t *payload, *fb;
    size_t plen = friend_payload(&payload, sender, text);
    size_t flen = build_pullmsg(&fb, sender->userid, 'M', ts, NULL, payload, plen);
    body_frame(b, fb, flen);
    free(fb);
    free(payload);
}

static void add_item_R(Body *b, const Identity *sender, const char *hello, uint64_t ts, const char *address)
{
    Packet *cp = packet_create(PACKET_TYPE_FRIEND_REQUEST, NULL);
    size_t plen = 0;
    uint8_t *packet, *fb;
    size_t flen;

    packet_set_name(cp, "parse-test");
    packet_set_descr(cp, "");
    packet_set_hello(cp, hello);
    packet = packet_encode(cp, &plen);
    packet_free(cp);
    flen = build_pullmsg(&fb, sender->userid, 'R', ts, address ? address : g_my_address, packet, plen);
    body_frame(b, fb, flen);
    free(fb);
    free(packet);
}

/* The bad kinds. `decodable_ts` says whether the item's timestamp survives
 * to the watermark (the flatbuffer and outer frame are readable). */
typedef enum {
    BAD_UNDECRYPTABLE_FRAME,   // random bytes where the node ciphertext should be
    BAD_EMPTY_PLAINTEXT,       // a frame whose plaintext is zero bytes
    BAD_GARBAGE_FLATBUFFER,    // decrypts to bytes that are not a pullmsg
    BAD_UNKNOWN_TYPE,          // type 'X'
    BAD_R_OTHER_ADDRESS,       // a friend request for another nospam
    BAD_R_EMPTY,               // a friend request with no payload
    BAD_R_NO_ADDRESS,          // a friend request without address
    BAD_M_SHORT,               // a message payload shorter than nonce+MAC
    BAD_M_NO_FROM,             // no sender
    BAD_M_UNDECRYPTABLE,       // from a friend, but the friend payload is garbage
    BAD_M_BAD_FROM,            // sender id that is not base58 of a key
    BAD_KINDS
} BadKind;

static const char *bad_name[BAD_KINDS] = {
    "undecryptable frame", "empty plaintext", "garbage flatbuffer", "unknown type",
    "R other address", "R empty payload", "R no address", "M short payload",
    "M no from", "M undecryptable (friend)", "M bad from",
};

static int bad_decodable_ts[BAD_KINDS] = { 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 };

static Identity g_friend, g_stranger;

static void add_bad(Body *b, BadKind kind, uint64_t ts)
{
    uint8_t junk[64];
    uint8_t *fb;
    size_t flen;
    char other_addr[CARRIER_MAX_ADDRESS_LEN + 1];
    int i;

    for (i = 0; i < (int)sizeof(junk); i++)
        junk[i] = (uint8_t)(i * 7 + 3);

    switch (kind) {
    case BAD_UNDECRYPTABLE_FRAME:
        body_raw_frame(b, conn()->magic_num, sizeof(junk), junk, sizeof(junk));
        break;
    case BAD_EMPTY_PLAINTEXT: {
        // nonce + MAC of an empty message (NaCl allows it; crystal does not build it)
        uint8_t cipher[NONCE_BYTES + MAC_BYTES];
        crypto_random_nonce(cipher);
        crypto_secretbox_easy(cipher + NONCE_BYTES, junk, 0, cipher, g_node_key);
        body_raw_frame(b, conn()->magic_num, sizeof(cipher), cipher, sizeof(cipher));
        break;
    }
    case BAD_GARBAGE_FLATBUFFER:
        body_frame(b, junk, sizeof(junk));
        break;
    case BAD_UNKNOWN_TYPE:
        flen = build_pullmsg(&fb, g_friend.userid, 'X', ts, NULL, junk, sizeof(junk));
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_R_OTHER_ADDRESS: {
        // same key, other nospam: decode our address, flip nospam, fix checksum
        uint8_t addr[DHT_ADDRESS_SIZE];
        size_t alen = sizeof(other_addr);
        base58_decode(g_my_address, strlen(g_my_address), addr, sizeof(addr));
        addr[32] ^= 0x5a;
        addr[36] = 0; addr[37] = 0;
        for (i = 0; i < 36; i++)
            addr[36 + (i % 2)] ^= addr[i];
        base58_encode(addr, sizeof(addr), other_addr, &alen);
        add_item_R(b, &g_stranger, "wrong-address", ts, other_addr);
        break;
    }
    case BAD_R_EMPTY:
        flen = build_pullmsg(&fb, g_stranger.userid, 'R', ts, g_my_address, junk, 0);
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_R_NO_ADDRESS:
        flen = build_pullmsg(&fb, g_stranger.userid, 'R', ts, NULL, junk, sizeof(junk));
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_M_SHORT:
        flen = build_pullmsg(&fb, g_friend.userid, 'M', ts, NULL, junk, 5);
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_M_NO_FROM:
        flen = build_pullmsg(&fb, NULL, 'M', ts, NULL, junk, sizeof(junk));
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_M_UNDECRYPTABLE:
        flen = build_pullmsg(&fb, g_friend.userid, 'M', ts, NULL, junk, sizeof(junk));
        body_frame(b, fb, flen); free(fb);
        break;
    case BAD_M_BAD_FROM:
        flen = build_pullmsg(&fb, "not-a-key!!", 'M', ts, NULL, junk, sizeof(junk));
        body_frame(b, fb, flen); free(fb);
        break;
    default:
        abort();
    }
}

/* ---- feeding the parser on the laundry thread ---------------------- */

typedef struct {
    ExpPullTasklet task;
    const uint8_t *buf;
    size_t len;
    size_t split;        // 0: all at once; else two calls split here
    size_t chunk;        // >0: fixed chunk size (overrides split)
    size_t ret;          // return of the last callback (0 = aborted)
    size_t fed;          // bytes handed over before an abort
} Feed;

static void feed_fn(void *arg)
{
    Feed *f = (Feed *)arg;
    size_t off = 0;

    f->ret = 1;
    f->fed = 0;
    while (off < f->len) {
        size_t n;
        if (f->chunk)
            n = f->chunk;
        else if (f->split && off == 0)
            n = f->split;
        else
            n = f->len - off;
        if (n > f->len - off)
            n = f->len - off;
        f->ret = http_read_data((char *)f->buf + off, 1, n, &f->task);
        if (f->ret != n)
            break;   // aborted: curl would stop the transfer here
        off += n;
        f->fed = off;
    }
    if (f->task.data) {            // what the pull runner does between nodes
        deref(f->task.data);
        f->task.data = NULL;
        f->task.len = 0;
    }
}

static void feed_init(Feed *f, const Body *b, uint64_t last_ts)
{
    memset(f, 0, sizeof(*f));
    f->task.base.connector = conn();
    f->task.shared_key_cache = g_node_key;
    f->task.last_timestamp = last_ts;
    f->buf = b->buf;
    f->len = b->len;
}

static void feed(Feed *f) { on_laundry(feed_fn, f); }

/* ---- hold helpers ---------------------------------------------------- */

#ifndef OLD_EXPRESS
typedef struct { ExpStore *st; const char *from; int count; } HeldCount;

static void held_count_fn(void *arg)
{
    HeldCount *hc = (HeldCount *)arg;
    linked_list_iterator_t it;
    ExpHeldItem *cur;
    hc->count = 0;
    pthread_mutex_lock(&conn()->store_lock);
    if (hc->st->items) {
        linked_list_iterate(hc->st->items, &it);
        while (linked_list_iterator_next(&it, (void **)&cur) == 1) {
            if (!hc->from || strcmp(cur->from, hc->from) == 0)
                hc->count++;
            deref(cur);
        }
    }
    pthread_mutex_unlock(&conn()->store_lock);
}

static int held_count(const char *from)
{
    HeldCount hc = { &conn()->hold, from, 0 };
    on_laundry(held_count_fn, &hc);
    return hc.count;
}

static int inbox_count(const char *from)
{
    HeldCount hc = { &conn()->inbox, from, 0 };
    held_count_fn(&hc);   // under store_lock, any thread
    return hc.count;
}

static int dir_files(const char *dirname)
{
    char dir[PATH_MAX];
    DIR *d;
    struct dirent *de;
    int n = 0;
    snprintf(dir, sizeof(dir), "%s/%s", g_data_dir, dirname);
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l > 5 && strcmp(de->d_name + l - 5, ".held") == 0)   // not *.held.bad, not *.tmp
            n++;
    }
    closedir(d);
    return n;
}

static int inbox_files(void) { return dir_files(EXP_INBOX_DIRNAME); }

static int request_files(void) { return dir_files(EXP_REQUESTS_DIRNAME); }

/* Files ending in `suffix` (".bad") in a store directory. */
static int dir_files_ending(const char *dirname, const char *suffix)
{
    char dir[PATH_MAX];
    DIR *d;
    struct dirent *de;
    int n = 0;
    size_t sl = strlen(suffix);
    snprintf(dir, sizeof(dir), "%s/%s", g_data_dir, dirname);
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l > sl && strcmp(de->d_name + l - sl, suffix) == 0)
            n++;
    }
    closedir(d);
    return n;
}

static int hold_files(void) { return dir_files(EXP_HOLD_DIRNAME); }
#endif

/* ================================================================== */

static uint64_t g_ts_base = 1700000000000000ULL;
static uint64_t next_ts_round(void) { g_ts_base += 1000000; return g_ts_base; }

/* 1. each bad kind first, middle, last, between valid items */
static void test_bad_kinds(void)
{
    static const char *posname[3] = { "first", "middle", "last" };
    int kind, pos;

    printf("\n== 1. one bad item never blocks the valid ones behind it\n");
    for (kind = 0; kind < BAD_KINDS; kind++) {
        for (pos = 0; pos < 3; pos++) {
            Body b;
            Feed f;
            uint64_t t0 = next_ts_round();
            uint64_t ts[3] = { t0 + 1, t0 + 2, t0 + 3 };
            uint64_t expect_wm;
            int msgs_before = msgs_count(), reqs_before = reqs_count();

            body_init(&b);
            if (pos == 0) add_bad(&b, kind, ts[0]);
            add_item_R(&b, &g_stranger, "hello-r", pos == 0 ? ts[1] : ts[0], NULL);
            if (pos == 1) add_bad(&b, kind, ts[1]);
            add_item_M(&b, &g_friend, "msg-m", pos == 2 ? ts[1] : ts[2]);
            if (pos == 2) add_bad(&b, kind, ts[2]);
            body_terminator(&b);

            expect_wm = (pos == 2 && !bad_decodable_ts[kind]) ? ts[1] : ts[2];

            feed_init(&f, &b, 0);
            feed(&f);
            settle(msgs_before + 1, reqs_before + 1, 3000);

            CHECK(f.ret != 0 && msgs_count() == msgs_before + 1 && reqs_count() == reqs_before + 1 &&
                  f.task.last_timestamp == expect_wm,
                  "%-26s %-6s: body accepted=%d, +msgs=%d +reqs=%d, watermark %s",
                  bad_name[kind], posname[pos], f.ret != 0,
                  msgs_count() - msgs_before, reqs_count() - reqs_before,
                  f.task.last_timestamp == expect_wm ? "right" : "WRONG");
            body_free(&b);
        }
    }
#ifndef OLD_EXPRESS
    // the stranger's requests were delivered; nothing was held by this test
    CHECK(held_count(NULL) == 0, "nothing held after the bad-kind rounds");
#endif
}

/* 2. the terminator alone in its own callback must not move the watermark */
static void test_terminator_alone(void)
{
    Body b;
    Feed f;
    uint64_t t0 = next_ts_round();

    printf("\n== 2. terminator alone in its own callback\n");
    body_init(&b);
    body_terminator(&b);
    feed_init(&f, &b, 777);
    feed(&f);
    CHECK(f.ret != 0 && f.task.last_timestamp == 777,
          "terminator-only body: watermark stays 777 (got %" PRIu64 ")", f.task.last_timestamp);
    body_free(&b);

    body_init(&b);
    add_item_R(&b, &g_stranger, "r-before-term", t0 + 1, NULL);
    body_terminator(&b);
    feed_init(&f, &b, 0);
    f.split = b.len - 8;    // first call: the request frame; second call: terminator only
    feed(&f);
    CHECK(f.ret != 0 && f.task.last_timestamp == t0 + 1,
          "request then terminator in its own callback: watermark = request ts (got %" PRIu64 ", want %" PRIu64 ")",
          f.task.last_timestamp, t0 + 1);
    settle(0, reqs_count() + 1, 2000);   // let that request land before the next test counts
    body_free(&b);
}

/* 3. the body split at every byte boundary, and byte by byte */
static void test_splits(void)
{
    Body b;
    uint64_t t0 = next_ts_round();
    size_t k;
    int bad_rounds = 0, rounds = 0;
    int m0, r0;

    printf("\n== 3. response split at every boundary\n");
    body_init(&b);
    add_item_R(&b, &g_stranger, "s1", t0 + 1, NULL);
    add_item_M(&b, &g_friend, "s2", t0 + 2);
    add_item_R(&b, &g_stranger, "s3", t0 + 3, NULL);
    body_terminator(&b);

    for (k = 1; k < b.len; k++) {
        Feed f;
        m0 = msgs_count(); r0 = reqs_count();
        feed_init(&f, &b, 0);
        f.split = k;
        feed(&f);
        settle(m0 + 1, r0 + 2, 3000);
        rounds++;
        if (!(f.ret != 0 && msgs_count() == m0 + 1 && reqs_count() == r0 + 2 && f.task.last_timestamp == t0 + 3)) {
            bad_rounds++;
            printf("     split at %zu: ret=%zu msgs+%d reqs+%d wm=%" PRIu64 "\n", k, f.ret,
                   msgs_count() - m0, reqs_count() - r0, f.task.last_timestamp);
            { int q; for (q = r0; q < reqs_count(); q++) printf("        req[%d]=%s\n", q - r0, g_reqs[q].text); }
        }
    }
    CHECK(bad_rounds == 0, "%d split positions (%zu-byte body): every round 1 msg + 2 reqs, watermark t+3",
          rounds, b.len);

    {
        Feed f;
        m0 = msgs_count(); r0 = reqs_count();
        feed_init(&f, &b, 0);
        f.chunk = 1;
        feed(&f);
        settle(m0 + 1, r0 + 2, 3000);
        CHECK(f.ret != 0 && msgs_count() == m0 + 1 && reqs_count() == r0 + 2 && f.task.last_timestamp == t0 + 3,
              "byte-by-byte: 1 msg + 2 reqs, watermark t+3");
    }
    body_free(&b);
}

/* 4. a cut-off transfer acknowledges only what was handled; the retry does not deliver twice */
static void test_cutoff_retry(void)
{
    Body b;
    Feed f;
    uint64_t t0 = next_ts_round();
    int m0 = msgs_count();
    size_t first_frame_end;

    printf("\n== 4. cut-off transfer and retry\n");
    body_init(&b);
    add_item_M(&b, &g_friend, "c1", t0 + 1);
    first_frame_end = b.len;
    add_item_M(&b, &g_friend, "c2", t0 + 2);
    body_terminator(&b);

    // the connection drops in the middle of the second frame
    feed_init(&f, &b, 0);
    f.len = first_frame_end + 20;
    feed(&f);
    settle(m0 + 1, 0, 2000);
    CHECK(msgs_count() == m0 + 1 && f.task.last_timestamp == t0 + 1,
          "cut inside frame 2: 1 delivered, watermark = ts1 (nothing past it acknowledged)");

    // retry from the committed watermark: the server still has both
    feed_init(&f, &b, t0 + 1);
    feed(&f);
    settle(m0 + 2, 0, 2000);
    CHECK(msgs_count() == m0 + 2 && strcmp(g_msgs[m0 + 1].text, "c2") == 0 && f.task.last_timestamp == t0 + 2,
          "retry: only c2 delivered (c1 not twice), watermark = ts2");
    body_free(&b);
}

#ifndef OLD_EXPRESS
/* 5. local transient failures: never acknowledge the item or anything after it */
static void test_transient(void)
{
    Body b;
    Feed f;
    uint64_t t0 = next_ts_round();
    int r0 = reqs_count();
    int h0 = held_count(NULL);

    printf("\n== 5. local transient failure stops at the safely handled prefix\n");
    body_init(&b);
    add_item_R(&b, &g_stranger, "t1", t0 + 1, NULL);
    add_item_M(&b, &g_stranger, "held-t2", t0 + 2);     // stranger: goes to the hold
    add_item_R(&b, &g_stranger, "t3", t0 + 3, NULL);
    body_terminator(&b);

    express_test_fail_hold = 1;
    feed_init(&f, &b, 0);
    feed(&f);
    settle(0, r0 + 1, 2000);
    CHECK(f.ret == 0 && reqs_count() == r0 + 1 && f.task.last_timestamp == t0 + 1 && held_count(NULL) == h0,
          "hold write fails: transfer aborted, t1 delivered, watermark = ts1, nothing held, t3 not delivered");
    express_test_fail_hold = 0;

    feed_init(&f, &b, t0 + 1);
    feed(&f);
    settle(0, r0 + 2, 2000);
    CHECK(f.ret != 0 && reqs_count() == r0 + 2 && held_count(g_stranger.userid) == 1 && f.task.last_timestamp == t0 + 3,
          "retry: message held, t3 delivered once, watermark = ts3");

    express_test_fail_alloc = 1;
    feed_init(&f, &b, 0);
    feed(&f);
    CHECK(f.ret == 0 && f.task.last_timestamp == 0, "buffer growth fails: aborted before anything, watermark unchanged");
    express_test_fail_alloc = 0;
    body_free(&b);
}
#endif

/* 6. hostile input in the frame layer */
static void test_hostile(void)
{
    Body b;
    Feed f;
    uint8_t junk[32] = {0};
    uint64_t t0 = next_ts_round();
    int r0;

    printf("\n== 6. hostile lengths and headers\n");

    body_init(&b);
    add_item_R(&b, &g_stranger, "h1", t0 + 1, NULL);
    body_raw_frame(&b, conn()->magic_num, 0xFFFFFFF0u, junk, sizeof(junk));
    r0 = reqs_count();
    feed_init(&f, &b, 0);
    feed(&f);
    settle(0, r0 + 1, 2000);
    CHECK(f.ret == 0 && reqs_count() == r0 + 1 && f.task.last_timestamp == t0 + 1,
          "frame length 0xFFFFFFF0: transfer aborted, the valid item before it kept");
    body_free(&b);

    body_init(&b);
    body_raw_frame(&b, 0x12345678u, 8, junk, 8);
    feed_init(&f, &b, 0);
    feed(&f);
    CHECK(f.ret == 0, "bad magic: transfer aborted");
    body_free(&b);

    {
        size_t big = (size_t)EXP_PULL_MAX_BUFFER + 1;
        uint8_t *zeros = calloc(1, big);
        Body z = { zeros, big, big };
        feed_init(&f, &z, 0);
        feed(&f);
        CHECK(f.ret == 0, "%zu bytes in one callback: over the buffer cap, aborted", big);
        free(zeros);
    }

    // an incomplete frame that never completes: nothing delivered, nothing acknowledged
    body_init(&b);
    add_item_R(&b, &g_stranger, "h2", t0 + 2, NULL);
    b.len -= 1;
    feed_init(&f, &b, 0);
    feed(&f);
    CHECK(f.ret != 0 && f.task.last_timestamp == 0, "frame short by one byte: waits, watermark unchanged");
    body_free(&b);
}

#ifndef OLD_EXPRESS
/* 7. the hold: kept, bounded, released on accept, survives a restart */
static void test_hold(void)
{
    Body b;
    Feed f;
    Identity s2, s3;
    uint64_t t0 = next_ts_round();
    int m0, i;
    int files_before;

    printf("\n== 7. hold for not-yet-friends\n");

    identity_new(&s2);
    identity_new(&s3);

    // one message from s2, then s2's friend request (the real queue's shape)
    body_init(&b);
    add_item_M(&b, &s2, "early-from-s2", t0 + 1);
    add_item_R(&b, &s2, "please-add-me", t0 + 2, NULL);
    body_terminator(&b);
    m0 = msgs_count();
    feed_init(&f, &b, 0);
    feed(&f);
    settle(0, 0, 500);
    CHECK(f.ret != 0 && held_count(s2.userid) == 1 && hold_files() >= 1 && msgs_count() == m0 &&
          f.task.last_timestamp == t0 + 2,
          "message from a non-friend is held on disk, not delivered, queue acknowledged past it");
    body_free(&b);

    // accept s2 -> the held message arrives
    CHECK(carrier_accept_friend(g_w, s2.userid) == 0, "carrier_accept_friend(s2)");
    settle(m0 + 1, 0, 3000);
    CHECK(msgs_count() == m0 + 1 && strcmp(g_msgs[m0].text, "early-from-s2") == 0 &&
          strcmp(g_msgs[m0].from, s2.userid) == 0 && g_msgs[m0].ts == t0 + 1,
          "after accept: the held message is delivered once, with its original timestamp");
    CHECK(held_count(s2.userid) == 0, "and removed from the hold");

    // a flood from one stranger is capped per sender
    body_init(&b);
    for (i = 0; i < EXP_HOLD_SENDER_MAX_ITEMS + 8; i++) {
        char text[32];
        snprintf(text, sizeof(text), "flood-%d", i);
        add_item_M(&b, &s3, text, t0 + 100 + i);
    }
    body_terminator(&b);
    feed_init(&f, &b, 0);
    feed(&f);
    CHECK(f.ret != 0 && held_count(s3.userid) == EXP_HOLD_SENDER_MAX_ITEMS,
          "%d messages from one stranger: %d held (per-sender cap %d), queue acknowledged",
          EXP_HOLD_SENDER_MAX_ITEMS + 8, held_count(s3.userid), EXP_HOLD_SENDER_MAX_ITEMS);
    body_free(&b);

    // a flood of strangers is capped in total and does not touch s3's newest
    {
        int strangers = EXP_HOLD_MAX_ITEMS + 20;
        Identity *ids = calloc(strangers, sizeof(Identity));
        body_init(&b);
        for (i = 0; i < strangers; i++) {
            identity_new(&ids[i]);
            add_item_M(&b, &ids[i], "flood", t0 + 1000 + i);
        }
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        CHECK(f.ret != 0 && held_count(NULL) <= EXP_HOLD_MAX_ITEMS && held_count(NULL) >= EXP_HOLD_MAX_ITEMS - 1,
              "%d strangers: %d held in total (cap %d)", strangers, held_count(NULL), EXP_HOLD_MAX_ITEMS);
        CHECK(held_count(s3.userid) == 0 && held_count(ids[strangers - 1].userid) == 1,
              "oldest evicted first: s3's older items gone, the newest stranger kept");
        body_free(&b);
        free(ids);
    }

    // restart: the hold is loaded from disk and released on accept
    body_init(&b);
    add_item_M(&b, &s2, "after-restart-s2-is-friend", t0 + 5000);   // s2 is a friend now: direct
    identity_new(&s3);
    add_item_M(&b, &s3, "survives-restart", t0 + 5001);
    body_terminator(&b);
    m0 = msgs_count();
    feed_init(&f, &b, 0);
    feed(&f);
    settle(m0 + 1, 0, 2000);
    CHECK(msgs_count() == m0 + 1 && strcmp(g_msgs[m0].text, "after-restart-s2-is-friend") == 0,
          "a message from the now-friend s2 is delivered directly");
    files_before = hold_files();
    body_free(&b);

    stop_carrier();
    start_carrier();
    usleep(300000);
    CHECK(held_count(s3.userid) == 1 && hold_files() == files_before,
          "after restart: s3's message is back in the hold (%d files)", hold_files());
    m0 = msgs_count();
    CHECK(carrier_accept_friend(g_w, s3.userid) == 0, "carrier_accept_friend(s3)");
    settle(m0 + 1, 0, 3000);
    CHECK(msgs_count() == m0 + 1 && strcmp(g_msgs[m0].text, "survives-restart") == 0,
          "the held message is delivered after the restart + accept");
    CHECK(held_count(s3.userid) == 0, "and removed from the hold");
}
#endif

#ifndef OLD_EXPRESS
/* The delete-until value is nonce + ciphertext, base58 in the URL. The node
 * decodes it with a standard base58 decoder, so leading zero bytes must be
 * kept as leading '1's (an encoder that drops them made 1 delete in 256 fail
 * with HTTP 400). Checked against fixed vectors and a round trip. */
static void test_until_encoding(void)
{
    static const struct { uint8_t in[4]; size_t len; const char *out; } vec[] = {
        { { 0x00 },                   1, "1"     },
        { { 0x00, 0x00 },             2, "11"    },
        { { 0x00, 0x01 },             2, "12"    },
        { { 0x00, 0x00, 0x01 },       3, "112"   },
        { { 0x61 },                   1, "2g"    },
        { { 0x00, 0x61 },             2, "12g"   },
        { { 0x62, 0x62, 0x62 },       3, "a3gV"  },
        { { 0x00, 0x62, 0x62, 0x62 }, 4, "1a3gV" },
    };
    char buf[128];
    uint8_t data[40], back[64];
    size_t i;
    int ok = 1, lead;

    printf("\n== 8. delete-until value keeps leading zero bytes\n");

    for (i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        char *r = base58_encode_std(vec[i].in, vec[i].len, buf, sizeof(buf));
        if (!r || strcmp(r, vec[i].out) != 0) {
            printf("    vector %zu: got \"%s\", want \"%s\"\n", i, r ? r : "(null)", vec[i].out);
            ok = 0;
        }
    }
    CHECK(ok, "fixed vectors, with and without leading zero bytes");

    // nonce + ciphertext of a timestamp is 40 bytes; 0, 1 and 2 leading zeros
    ok = 1;
    for (lead = 0; lead <= 2; lead++) {
        char *r;
        ssize_t n;

        for (i = 0; i < sizeof(data); i++)
            data[i] = (uint8_t)(0xA0 + i);
        memset(data, 0, lead);
        r = base58_encode_std(data, sizeof(data), buf, sizeof(buf));
        n = r ? base58_decode(r, strlen(r), back, sizeof(back)) : -1;
        if (!r || strspn(r, "1") != (size_t)lead || n != (ssize_t)sizeof(data) ||
            memcmp(back, data, sizeof(data)) != 0) {
            printf("    %d leading zero byte(s): \"%s\" decodes to %zd bytes\n", lead, r ? r : "(null)", n);
            ok = 0;
        }
    }
    CHECK(ok, "40-byte value with 0, 1, 2 leading zero bytes: one '1' per zero byte, decodes back whole");

    CHECK(base58_encode_std(data, sizeof(data), buf, 2) == NULL, "a buffer that is too small is refused");
}
#endif


#ifndef OLD_EXPRESS
/* Wait until the inbox holds `n` items (any thread can read it). */
static int inbox_settle(int n, int timeout_ms)
{
    int waited = 0;
    while (inbox_count(NULL) != n && waited < timeout_ms) {
        usleep(20000);
        waited += 20;
    }
    return inbox_count(NULL);
}

typedef struct { ExpPullTasklet task; int rc; } RunnerArg;

static void backoff_passed(void);

static void test_inbox(void)
{
    Body b;
    Feed f;
    uint64_t t0 = next_ts_round();
    int m0, i;
    char status[1024];
    pid_t pid;
    int wstatus = 0;

    printf("\n== 9. friends' messages stay on disk until the app has them\n");


    // the new callback, answering for each message
    stop_carrier();
    g_use_offline_cb = 1;
    g_offline_mode = OFFLINE_TAKE;
    start_carrier();
    usleep(200000);
    reset_counts();

    // taken: delivered once, gone from disk after the answer
    body_init(&b);
    add_item_M(&b, &g_friend, "inbox-taken", t0 + 1);
    body_terminator(&b);
    feed_init(&f, &b, 0);
    feed(&f);
    settle(1, 0, 3000);
    CHECK(msgs_count() == 1 && strcmp(g_msgs[0].text, "inbox-taken") == 0 && g_msgs[0].ts == t0 + 1,
          "a friend's message is delivered once with its Express timestamp");
    CHECK(inbox_settle(0, 2000) == 0 && inbox_files() == 0,
          "taken: the inbox copy is gone (%d indexed, %d files)", inbox_count(NULL), inbox_files());
    body_free(&b);

    // refused: kept on disk, handed out again by the next release, then taken
    {
    reset_counts();
    g_offline_mode = OFFLINE_REFUSE;
    body_init(&b);
    add_item_M(&b, &g_friend, "inbox-refused-once", t0 + 2);
    body_terminator(&b);
    feed_init(&f, &b, 0);
    feed(&f);
    settle(1, 0, 3000);
    usleep(200000);
    CHECK(msgs_count() == 1 && inbox_count(NULL) == 1 && inbox_files() == 1 &&
          f.task.last_timestamp == t0 + 2,
          "refused: still on disk (%d file), the pull is acknowledged past it", inbox_files());
    g_offline_mode = OFFLINE_TAKE;
    backoff_passed();   // a refused item waits (1 min, growing) before it is handed out again
    test_express_enqueue_hold_release(conn());
    settle(2, 0, 3000);
    CHECK(msgs_count() == 2 && strcmp(g_msgs[1].text, "inbox-refused-once") == 0 && g_msgs[1].ts == t0 + 2,
          "the next release hands it out again, same text and timestamp");
    CHECK(inbox_settle(0, 2000) == 0 && inbox_files() == 0, "taken the second time: gone from disk");
    body_free(&b);
    }

    // the same item twice in one pull while the app has not answered: one copy
    {
    reset_counts();
    body_init(&b);
    add_item_M(&b, &g_friend, "inbox-dup", t0 + 3);
    body_terminator(&b);
    feed_init(&f, &b, 0);
    feed(&f);
    feed_init(&f, &b, 0);   // an unacknowledged node serves it again
    feed(&f);
    settle(1, 0, 3000);
    CHECK(msgs_count() >= 1 && msgs_count() <= 2 && inbox_settle(0, 2000) == 0,
          "served twice: delivered %d time(s) (app dedupes on from+ts), nothing left on disk", msgs_count());
    body_free(&b);
    }

    // the process dies after the pull, before the app stored anything
    {
    reset_counts();
    stop_carrier();
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        g_offline_mode = OFFLINE_DIE;
        start_carrier();
        usleep(200000);
        body_init(&b);
        for (i = 0; i < 3; i++) {
            char text[32];
            snprintf(text, sizeof(text), "survives-death-%d", i);
            add_item_M(&b, &g_friend, text, t0 + 10 + i);
        }
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);                 // the first answer never comes: _exit
        sleep(5);
        _exit(3);                 // the callback was not reached
    }
    waitpid(pid, &wstatus, 0);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "child: pulled 3 messages and died inside the app's callback (exit %d)", WEXITSTATUS(wstatus));
    CHECK(inbox_files() == 3, "the 3 messages are on disk after the death (%d files)", inbox_files());
    g_offline_mode = OFFLINE_TAKE;
    start_carrier();
    settle(3, 0, 5000);
    {
        int seen = 0;
        for (i = 0; i < msgs_count(); i++)
            if (strncmp(g_msgs[i].text, "survives-death-", 15) == 0 && g_msgs[i].ts >= t0 + 10 && g_msgs[i].ts <= t0 + 12)
                seen++;
        CHECK(msgs_count() == 3 && seen == 3,
              "after restart: all 3 delivered from the inbox (%d messages)", msgs_count());
        CHECK(g_msgs[0].ts == t0 + 10 && g_msgs[2].ts == t0 + 12, "in timestamp order");
    }
    CHECK(inbox_settle(0, 2000) == 0 && inbox_files() == 0, "and taken: inbox empty");
    }

    // a file another core on the same data location wrote: indexed and handed out
    reset_counts();
    {
        ExpStore other;
        uint8_t *payload;
        size_t plen = friend_payload(&payload, &g_friend, "from-the-other-core");
        int rc;

        memset(&other, 0, sizeof(other));
        other = conn()->inbox;
        other.items = linked_list_create(0, NULL);
        other.count = 0;
        other.bytes = 0;
        rc = store_put(conn(), &other, g_friend.userid, t0 + 20, content_hash((const uint8_t *)"x", 1), payload, plen, NULL);
        deref(other.items);
        free(payload);
        CHECK(rc == EXP_ITEM_OK && inbox_files() == 1 && inbox_count(NULL) == 0,
              "another core's inbox file is on disk, not in this core's index");
        test_express_enqueue_hold_release(conn());
        settle(1, 0, 3000);
        CHECK(msgs_count() == 1 && strcmp(g_msgs[0].text, "from-the-other-core") == 0 && g_msgs[0].ts == t0 + 20,
              "the next release finds it and hands it out");
        CHECK(inbox_settle(0, 2000) == 0 && inbox_files() == 0, "taken: gone");
    }

    // status text
    CHECK(carrier_get_express_status(g_w, status, sizeof(status)) > 0 &&
          strstr(status, "node 127.0.0.1:1 watermark") && strstr(status, "inbox 0 message(s)") &&
          strstr(status, "held for non-friends"),
          "carrier_get_express_status:\n%s", status);

    // shutdown: a pull ending while the core is being killed acknowledges nothing
    {
        RunnerArg ra;
        ExpNode *node = &conn()->express_nodes[0];
        uint64_t wm = node->last_timestamp, owed;

        node->pending_del = wm + 1;           // a DELETE would be owed
        owed = node->pending_del;
        reset_counts();
        body_init(&b);
        add_item_M(&b, &g_friend, "during-shutdown", t0 + 30);
        body_terminator(&b);

        pthread_mutex_lock(&conn()->lock);
        conn()->stop_flag = 1;                // what carrier_kill does first
        pthread_mutex_unlock(&conn()->lock);

        feed_init(&f, &b, 0);
        f.task.last_timestamp = wm;
        feed_fn(&f);                          // on this thread: the laundry is stopping
        CHECK(f.ret == 0 && f.task.last_timestamp == wm && inbox_files() == 0,
              "a transfer during shutdown is aborted before any item is handled");

        memset(&ra, 0, sizeof(ra));
        ra.task.base.connector = conn();
        ra.rc = pullmsgs_runner(&ra.task.base);
        CHECK(node->last_timestamp == wm && node->pending_del == owed,
              "the runner during shutdown commits no watermark and sends no DELETE (owed delete kept)");
        body_free(&b);
        node->pending_del = 0;
    }
    // the connector is stopping: stop the carrier for real
    stop_carrier();
    g_use_offline_cb = 0;
    start_carrier();
}
#endif

#ifndef OLD_EXPRESS
/* ---- section 10 helpers ----------------------------------------------- */

/* Write a message into the inbox directory as another core would: on disk,
 * not in this core's index (the next release finds it). */
static void put_unindexed(const Identity *sender, const char *text, uint64_t ts)
{
    ExpStore other;
    uint8_t *payload;
    size_t plen = friend_payload(&payload, sender, text);
    Packet *cp = packet_create(PACKET_TYPE_MESSAGE, NULL);
    uint8_t *packet;
    size_t pl = 0;

    packet_set_raw_data(cp, text, strlen(text));
    packet = packet_encode(cp, &pl);
    packet_free(cp);
    pthread_mutex_lock(&conn()->store_lock);
    other = conn()->inbox;
    other.items = linked_list_create(0, NULL);
    other.count = 0;
    other.bytes = 0;
    store_put(conn(), &other, sender->userid, ts, content_hash(packet, pl), payload, plen, NULL);
    deref(other.items);
    pthread_mutex_unlock(&conn()->store_lock);
    free(packet);
    free(payload);
}

/* Make every refused item due now (its backoff has passed). */
static void backoff_passed(void)
{
    linked_list_iterator_t it;
    ExpHeldItem *cur;
    pthread_mutex_lock(&conn()->store_lock);
    linked_list_iterate(conn()->inbox.items, &it);
    while (linked_list_iterator_next(&it, (void **)&cur) == 1) {
        cur->next_try = 0;
        deref(cur);
    }
    pthread_mutex_unlock(&conn()->store_lock);
}

/* The first inbox item's fields (all < 0 / UINT64_MAX: leave as is). */
typedef struct { int refused; int handed; uint64_t first_refused_at, next_try, last_handed_at; int found; } ItemFields;

static void inbox_item_get(ItemFields *f)
{
    linked_list_iterator_t it;
    ExpHeldItem *cur;
    memset(f, 0, sizeof(*f));
    pthread_mutex_lock(&conn()->store_lock);
    linked_list_iterate(conn()->inbox.items, &it);
    if (linked_list_iterator_next(&it, (void **)&cur) == 1) {
        f->found = 1;
        f->refused = (int)cur->refused;
        f->handed = (int)cur->handed;
        f->first_refused_at = cur->first_refused_at;
        f->next_try = cur->next_try;
        f->last_handed_at = cur->last_handed_at;
        deref(cur);
    }
    pthread_mutex_unlock(&conn()->store_lock);
}

static void inbox_item_set(int refused, uint64_t first_refused_at, uint64_t next_try)
{
    linked_list_iterator_t it;
    ExpHeldItem *cur;
    pthread_mutex_lock(&conn()->store_lock);
    linked_list_iterate(conn()->inbox.items, &it);
    if (linked_list_iterator_next(&it, (void **)&cur) == 1) {
        if (refused >= 0)
            cur->refused = (unsigned)refused;
        if (first_refused_at != UINT64_MAX)
            cur->first_refused_at = first_refused_at;
        if (next_try != UINT64_MAX)
            cur->next_try = next_try;
        deref(cur);
    }
    pthread_mutex_unlock(&conn()->store_lock);
}

/* The (only) inbox file's path. */
static int inbox_file_path(char *path, size_t len)
{
    char dir[PATH_MAX];
    DIR *d;
    struct dirent *de;
    int n = 0;
    snprintf(dir, sizeof(dir), "%s/%s", g_data_dir, EXP_INBOX_DIRNAME);
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL)
        if (strlen(de->d_name) > 5 && strcmp(de->d_name + strlen(de->d_name) - 5, ".held") == 0) {
            snprintf(path, len, "%s/%s", dir, de->d_name);
            n++;
        }
    closedir(d);
    return n;
}

static void release_and_wait(int ms)
{
    test_express_enqueue_hold_release(conn());
    usleep(ms * 1000);
}

static int offline_calls_settled(int timeout_ms)
{
    int last = -1, quiet = 0, waited = 0;
    while (quiet < 600 && waited < timeout_ms) {
        int c = g_offline_calls;
        if (c == last)
            quiet += 50;
        else
            quiet = 0;
        last = c;
        usleep(50000);
        waited += 50;
    }
    return g_offline_calls;
}

/* 10. the review of the durable inbox */
static void test_review(void)
{
    Body b;
    Feed f;
    uint64_t t0 = next_ts_round();
    char path[PATH_MAX], status[2048];
    pid_t pid;
    int wstatus = 0, i, calls;

    printf("\n== 10. inbox review: refusals, transient errors, TTL, sync, requests, same timestamp\n");
    stop_carrier();
    g_use_offline_cb = 1;
    g_offline_mode = OFFLINE_TAKE;
    start_carrier();
    usleep(200000);

    /* -- 1. an app that refuses everything, more than one release's worth -- */
    {
        static char big[3][12 * 1024 * 1024 + 1];
        reset_counts();
        g_offline_calls = 0;
        g_offline_mode = OFFLINE_REFUSE;
        for (i = 0; i < 3; i++) {
            memset(big[i], 'a' + i, sizeof(big[i]) - 1);
            big[i][sizeof(big[i]) - 1] = '\0';
            put_unindexed(&g_friend, big[i], t0 + 1 + i);   // 3 x 12 MB, more than the 32 MB a release hands out
        }
        CHECK(inbox_files() == 3 && inbox_count(NULL) == 0, "1: 3 x 12 MB messages on disk, not handed out yet");
        test_express_enqueue_hold_release(conn());
        calls = offline_calls_settled(8000);
        CHECK(calls == 3 && inbox_count(NULL) == 3 && inbox_files() == 3,
              "1: the app refuses all: each handed out once (%d calls), all kept, no spinning", calls);
        usleep(1500000);
        CHECK(g_offline_calls == 3, "1: still %d calls 1.5 s later (the old core re-released at once, forever)", g_offline_calls);

        // a newer message still gets through while the refused ones back off
        put_unindexed(&g_friend, "newer-than-the-refused", t0 + 10);
        g_offline_mode = OFFLINE_TAKE;
        test_express_enqueue_hold_release(conn());
        calls = offline_calls_settled(5000);
        CHECK(calls == 4 && msgs_count() == 4 && strcmp(g_msgs[3].text, "newer-than-the-refused") == 0 &&
              inbox_count(NULL) == 3,
              "1: a new message is handed out first and taken; the refused ones wait for their backoff (%d calls)", calls);

        // backoff over, the app takes them again: all three, across releases
        backoff_passed();
        test_express_enqueue_hold_release(conn());
        CHECK(inbox_settle(0, 20000) == 0 && inbox_files() == 0,
              "1: after the backoff they are handed out again and taken (%d calls), inbox empty", g_offline_calls);
        CHECK(refused_backoff(1) == 60 && refused_backoff(2) == 120 && refused_backoff(7) == 3600 &&
              refused_backoff(40) == 3600, "1: backoff 1, 2, 4... minutes, at most an hour");
    }

    /* -- 2. a file that can not be opened right now is kept -- */
    {
        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;
        body_init(&b);
        add_item_M(&b, &g_friend, "kept-through-eacces", t0 + 20);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        usleep(200000);
        CHECK(inbox_file_path(path, sizeof(path)) == 1 && chmod(path, 0) == 0,
              "2: a refused message on disk, made unreadable (EACCES)");
        g_offline_mode = OFFLINE_TAKE;
        backoff_passed();
        release_and_wait(500);
        CHECK(msgs_count() == 1 && inbox_count(NULL) == 1 && access(path, F_OK) == 0,
              "2: the release can not open it: still indexed and on disk (the old core unlinked it)");
        chmod(path, 0600);
        backoff_passed();
        test_express_enqueue_hold_release(conn());
        settle(2, 0, 3000);
        CHECK(msgs_count() == 2 && strcmp(g_msgs[1].text, "kept-through-eacces") == 0 &&
              inbox_settle(0, 2000) == 0 && inbox_files() == 0,
              "2: readable again: delivered and taken");

        // another core's file, unreadable when this core first scans it
        reset_counts();
        put_unindexed(&g_friend, "scanned-through-eacces", t0 + 21);
        inbox_file_path(path, sizeof(path));
        chmod(path, 0);
        release_and_wait(500);
        CHECK(msgs_count() == 0 && access(path, F_OK) == 0 && dir_files_ending(EXP_INBOX_DIRNAME, ".bad") == 0,
              "2: an unreadable file at scan: skipped, kept, not set aside");
        chmod(path, 0600);
        test_express_enqueue_hold_release(conn());
        settle(1, 0, 3000);
        CHECK(msgs_count() == 1 && inbox_settle(0, 2000) == 0, "2: readable again: found and delivered");

        // a file that is provably not ours: set aside as .bad, never unlinked
        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;
        body_init(&b);
        add_item_M(&b, &g_friend, "cut-short-on-disk", t0 + 22);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        usleep(200000);
        inbox_file_path(path, sizeof(path));
        CHECK(truncate(path, (off_t)held_payload_offset(2) + 4) == 0, "2: an indexed file cut short (EOF inside the payload)");
        backoff_passed();
        release_and_wait(500);
        CHECK(inbox_count(NULL) == 0 && inbox_files() == 0 && dir_files_ending(EXP_INBOX_DIRNAME, ".bad") == 1 &&
              msgs_count() == 1,
              "2: set aside as *.bad, not delivered, not deleted");
        g_offline_mode = OFFLINE_TAKE;
    }

    /* -- 3. TTL: only what the app saw and refused expires; clock skew -- */
    {
        reset_counts();
        put_unindexed(&g_friend, "never-seen-for-a-month", t0 + 30);
        express_test_clock_offset = 31 * 24 * 3600;
        test_express_enqueue_hold_release(conn());
        settle(1, 0, 3000);
        CHECK(msgs_count() == 1 && strcmp(g_msgs[0].text, "never-seen-for-a-month") == 0 && inbox_settle(0, 2000) == 0,
              "3: an app not opened for 31 days still gets a message it never saw");
        express_test_clock_offset = 0;

        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;
        body_init(&b);
        add_item_M(&b, &g_friend, "refused-for-a-month", t0 + 31);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        usleep(200000);
        for (i = 0; i < 2; i++) {          // refused 3 times in all
            backoff_passed();
            release_and_wait(500);
        }
        express_test_clock_offset = 31 * 24 * 3600;
        backoff_passed();
        release_and_wait(500);
        CHECK(msgs_count() == 3 && inbox_count(NULL) == 0 && inbox_files() == 0,
              "3: one the app refused 3 times and kept refusing for 31 days expires");
        express_test_clock_offset = 0;

        // stored "in the future": the clock was then corrected back two days
        reset_counts();
        express_test_clock_offset = 2 * 24 * 3600;
        put_unindexed(&g_friend, "stored-in-the-future", t0 + 32);
        express_test_clock_offset = 0;
        test_express_enqueue_hold_release(conn());
        settle(1, 0, 3000);
        usleep(300000);
        backoff_passed();
        release_and_wait(500);
        CHECK(msgs_count() == 2 && inbox_count(NULL) == 1 && inbox_files() == 1,
              "3: a stored_at 2 days ahead is young, not expired: refused, kept, handed out again");
        g_offline_mode = OFFLINE_TAKE;
        backoff_passed();
        test_express_enqueue_hold_release(conn());
        CHECK(inbox_settle(0, 3000) == 0 && inbox_files() == 0, "3: then taken");
    }

    /* -- 4. directory sync after rename; one device flush before acknowledging -- */
    {
        unsigned syncs = express_test_dir_syncs, barriers = express_test_barriers;
        char dir[PATH_MAX], moved[PATH_MAX];
        int brc;

        reset_counts();
        body_init(&b);
        add_item_M(&b, &g_friend, "synced", t0 + 40);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        CHECK(express_test_dir_syncs == syncs + 1 && conn()->inbox.dirty,
              "4: the directory is synced after the rename (%u), a flush is owed", express_test_dir_syncs - syncs);
        pthread_mutex_lock(&conn()->store_lock);
        brc = store_barrier(conn());
        pthread_mutex_unlock(&conn()->store_lock);
        CHECK(brc == 0 && express_test_barriers == barriers + 1 && !conn()->inbox.dirty,
              "4: store_barrier flushes the written store once (F_FULLFSYNC on Apple)");

        // a flush that fails: the runner must not acknowledge; shown in the status
        snprintf(dir, sizeof(dir), "%s/%s", g_data_dir, EXP_INBOX_DIRNAME);
        snprintf(moved, sizeof(moved), "%s.away", dir);
        pthread_mutex_lock(&conn()->store_lock);
        conn()->inbox.dirty = 1;
        rename(dir, moved);
        brc = store_barrier(conn());
        rename(moved, dir);
        pthread_mutex_unlock(&conn()->store_lock);
        test_express_get_status(conn(), status, sizeof(status));
        CHECK(brc < 0 && conn()->inbox.write_errno != 0 && strstr(status, "ERROR: the inbox can not be written"),
              "4/8: a failed flush says so (not acknowledged) and the status shows it:\n%s", status);
        pthread_mutex_lock(&conn()->store_lock);
        brc = store_barrier(conn());
        conn()->inbox.write_errno = 0;
        pthread_mutex_unlock(&conn()->store_lock);
        CHECK(brc == 0, "4: the next flush works");
    }

    /* -- 5. an offline friend request survives a death after the pull -- */
    {
        Identity asker;
        identity_new(&asker);
        reset_counts();
        stop_carrier();
        fflush(stdout);
        pid = fork();
        if (pid == 0) {
            g_request_die = 1;
            start_carrier();
            usleep(200000);
            body_init(&b);
            add_item_R(&b, &asker, "hello-after-death", t0 + 50, NULL);
            body_terminator(&b);
            feed_init(&f, &b, 0);
            feed(&f);
            sleep(5);
            _exit(f.task.last_timestamp == t0 + 50 ? 3 : 4);   // the callback was not reached
        }
        waitpid(pid, &wstatus, 0);
        CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
              "5: child pulled a friend request and died in the app's callback (exit %d)", WEXITSTATUS(wstatus));
        CHECK(request_files() == 1, "5: the request is on disk after the death (%d file)", request_files());
        start_carrier();
        settle(0, 1, 5000);
        CHECK(reqs_count() == 1 && strcmp(g_reqs[0].from, asker.userid) == 0 &&
              strcmp(g_reqs[0].text, "hello-after-death") == 0,
              "5: after restart the request is delivered from disk");
        {
            int waited = 0;
            while (request_files() != 0 && waited < 2000) { usleep(20000); waited += 20; }
        }
        CHECK(request_files() == 0, "5: and its copy is gone once handed over");

        // a request that can not be written stops the pull before it
        reset_counts();
        express_test_fail_requests = 1;
        body_init(&b);
        add_item_M(&b, &g_friend, "before-the-request", t0 + 51);
        add_item_R(&b, &asker, "unwritable", t0 + 52, NULL);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 2000);
        CHECK(f.ret == 0 && f.task.last_timestamp == t0 + 51 && reqs_count() == 0 && request_files() == 0,
              "5: request write fails: transfer aborted, watermark stays before it");
        express_test_fail_requests = 0;
        body_free(&b);
        inbox_settle(0, 2000);
    }

    /* -- 6. two different messages, one sender, one microsecond, two nodes -- */
    {
        Body b2;
        Feed f2;
        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;   // keep both on disk while the second arrives
        body_init(&b);
        add_item_M(&b, &g_friend, "same-ts-node-a", t0 + 60);
        body_terminator(&b);
        body_init(&b2);
        add_item_M(&b2, &g_friend, "same-ts-node-b", t0 + 60);
        body_terminator(&b2);
        feed_init(&f, &b, 0);              // node A's pull
        feed(&f);
        feed_init(&f2, &b2, 0);            // node B's pull: its own watermark
        feed(&f2);
        settle(2, 0, 3000);
        CHECK(msgs_count() == 2 && strcmp(g_msgs[0].text, "same-ts-node-a") == 0 &&
              strcmp(g_msgs[1].text, "same-ts-node-b") == 0 && inbox_count(NULL) == 2 && inbox_files() == 2 &&
              f2.task.last_timestamp == t0 + 60,
              "6: same sender and timestamp, different content: both kept and handed out (%d)", msgs_count());
        feed_init(&f, &b, 0);              // node A serves its message again
        feed(&f);
        usleep(500000);
        CHECK(msgs_count() == 2 && inbox_files() == 2, "6: the same message again is one copy");
        g_offline_mode = OFFLINE_TAKE;
        backoff_passed();
        test_express_enqueue_hold_release(conn());
        CHECK(inbox_settle(0, 3000) == 0 && inbox_files() == 0, "6: both taken");
        body_free(&b);
        body_free(&b2);
    }

    /* -- R2-1. a message the application dies on: crash loop ends -- */
    {
        ItemFields itf;
        int k, deaths = 0, bad0 = dir_files_ending(EXP_INBOX_DIRNAME, ".bad");
        uint64_t now;

        reset_counts();
        stop_carrier();
        for (k = 0; k < EXP_POISON_HANDOUTS; k++) {
            fflush(stdout);
            pid = fork();
            if (pid == 0) {
                g_offline_mode = OFFLINE_DIE;
                start_carrier();
                usleep(200000);
                if (k == 0) {
                    body_init(&b);
                    add_item_M(&b, &g_friend, "poison", t0 + 80);
                    body_terminator(&b);
                    feed_init(&f, &b, 0);
                    feed(&f);
                } else {
                    backoff_passed();   // the test does not wait the minutes
                    test_express_enqueue_hold_release(conn());
                }
                sleep(5);
                _exit(3);              // the callback was not reached
            }
            waitpid(pid, &wstatus, 0);
            if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0)
                deaths++;
            if (k == 1) {
                // after 2 unanswered hand-outs: counted, and it backs off at start
                g_offline_mode = OFFLINE_REFUSE;
                g_offline_calls = 0;
                start_carrier();
                usleep(1000000);
                inbox_item_get(&itf);
                now = (uint64_t)time(NULL);
                CHECK(itf.found && itf.handed == 2 && itf.refused == 2 && itf.first_refused_at &&
                      itf.next_try > now && g_offline_calls == 0,
                      "R2-1: 2 hand-outs never answered: on disk (handed %d), counted as refusals (%d), "
                      "next try in %d s, not handed out at start", itf.handed, itf.refused,
                      (int)(itf.next_try - now));
                stop_carrier();
            }
        }
        CHECK(deaths == EXP_POISON_HANDOUTS, "R2-1: the app died on it %d times in a row", deaths);
        g_offline_mode = OFFLINE_TAKE;
        g_offline_calls = 0;
        start_carrier();
        usleep(1000000);
        test_express_get_status(conn(), status, sizeof(status));
        CHECK(inbox_files() == 0 && dir_files_ending(EXP_INBOX_DIRNAME, ".bad") == bad0 + 1 &&
              g_offline_calls == 0 && carrier_get_express_status(g_w, status, sizeof(status)) > 0 &&
              strstr(status, "set aside after 5 hand-outs never answered"),
              "R2-1: after %d the next start sets it aside as *.bad (kept, not delivered), status:\n%s",
              EXP_POISON_HANDOUTS, status);
    }

    /* -- R2-2. TTL from the first refusal, and only after 3 refusals -- */
    {
        ItemFields itf;
        uint64_t now = (uint64_t)time(NULL), stale = now - 40 * 24 * 3600;

        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;
        body_init(&b);
        add_item_M(&b, &g_friend, "refused-then-clock-fixed", t0 + 90);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        usleep(200000);
        inbox_item_get(&itf);
        CHECK(itf.refused == 1 && itf.first_refused_at >= now && itf.first_refused_at <= now + 5,
              "R2-2: the first refusal is dated (first_refused_at)");
        // the clock was 40 days off when it refused, then corrected
        inbox_item_set(-1, stale, 0);
        release_and_wait(500);
        CHECK(inbox_files() == 1 && msgs_count() == 2,
              "R2-2: refused once 40 days ago (by the clock): not expired, handed out again");
        inbox_item_set(-1, now, UINT64_MAX);   // first refusal: today again
        backoff_passed();
        release_and_wait(500);
        inbox_item_get(&itf);
        CHECK(itf.refused == 3 && inbox_files() == 1 && itf.first_refused_at == now,
              "R2-2: third refusal, the first today: kept");
        // refusals and their first date survive a restart
        stop_carrier();
        start_carrier();
        usleep(300000);
        inbox_item_get(&itf);
        CHECK(itf.found && itf.refused == 3 && itf.handed == 3 && itf.first_refused_at == now,
              "R2-2: after a restart: refused %d, handed %d, first refusal kept", itf.refused, itf.handed);
        // a first refusal dated in the future counts as now
        inbox_item_set(-1, now + 40 * 24 * 3600, UINT64_MAX);
        release_and_wait(500);
        CHECK(inbox_files() == 1, "R2-2: 3 refusals, the first dated 40 days ahead: not expired");
        inbox_item_set(-1, stale, UINT64_MAX);
        release_and_wait(500);
        CHECK(inbox_files() == 0 && inbox_count(NULL) == 0,
              "R2-2: 3 refusals, the first 40 days ago: expired");
    }

    /* -- R2-3. a backwards clock jump can not hold a refused item for long -- */
    {
        ItemFields itf;
        uint64_t now;

        reset_counts();
        g_offline_mode = OFFLINE_REFUSE;
        body_init(&b);
        add_item_M(&b, &g_friend, "next-try-clamped", t0 + 100);
        body_terminator(&b);
        feed_init(&f, &b, 0);
        feed(&f);
        settle(1, 0, 3000);
        body_free(&b);
        usleep(200000);
        now = (uint64_t)time(NULL);
        inbox_item_set(-1, UINT64_MAX, now + 10 * 24 * 3600);   // set before the clock went back 10 days
        release_and_wait(500);
        inbox_item_get(&itf);
        CHECK(msgs_count() == 1 && itf.next_try <= now + 3600 + 5,
              "R2-3: a next try 10 days ahead is cut to an hour (%d s)", (int)(itf.next_try - now));
        express_test_clock_offset = 3601;
        g_offline_mode = OFFLINE_TAKE;
        release_and_wait(500);
        express_test_clock_offset = 0;
        CHECK(msgs_count() == 2 && inbox_settle(0, 2000) == 0,
              "R2-3: an hour later it is handed out and taken");
    }

    /* -- a version 1 hold file (what 0096465 shipped) is still read -- */
    {
        Identity v1sender;
        ExpHeldHeader hdr;
        char dir[PATH_MAX], name[256];
        uint8_t *payload;
        size_t plen;
        FILE *fp;
        uint64_t now = (uint64_t)time(NULL);

        identity_new(&v1sender);
        plen = friend_payload(&payload, &v1sender, "written-by-0096465");
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = EXP_HOLD_MAGIC;
        hdr.version = 1;
        hdr.timestamp = t0 + 70;
        hdr.stored_at = now;
        hdr.size = (uint32_t)plen;
        strncpy(hdr.from, v1sender.userid, sizeof(hdr.from) - 1);
        snprintf(dir, sizeof(dir), "%s/%s", g_data_dir, EXP_HOLD_DIRNAME);
        mkdir(dir, 0700);
        snprintf(name, sizeof(name), "%s/%" PRIu64 "-%" PRIu64 "-%s.held", dir, now, t0 + 70, v1sender.userid);
        fp = fopen(name, "wb");
        fwrite(&hdr, sizeof(hdr), 1, fp);
        fwrite(payload, 1, plen, fp);
        fclose(fp);
        free(payload);
        test_express_enqueue_hold_release(conn());
        usleep(300000);
        CHECK(held_count(v1sender.userid) == 1 && access(name, F_OK) == 0 &&
              dir_files_ending(EXP_HOLD_DIRNAME, ".bad") == 0,
              "a version 1 hold file is indexed as it is (not set aside)");
        // its sender becomes a friend: rewritten as version 3, handed out, taken
        reset_counts();
        g_offline_mode = OFFLINE_TAKE;
        CHECK(carrier_accept_friend(g_w, v1sender.userid) == 0, "the version 1 file's sender is a friend now");
        test_express_enqueue_hold_release(conn());
        settle(1, 0, 3000);
        usleep(300000);
        CHECK(msgs_count() == 1 && strcmp(g_msgs[0].text, "written-by-0096465") == 0 &&
              access(name, F_OK) != 0 && held_count(v1sender.userid) == 0 &&
              dir_files_ending(EXP_HOLD_DIRNAME, ".bad") == 0,
              "it is rewritten as version 3, delivered and taken; the version 1 file is gone");
    }

    /* -- 9. status text cut short stays inside the buffer -- */
    {
        char small[48];
        int n;
        memset(small, 'X', sizeof(small));
        n = carrier_get_express_status(g_w, small, 40);
        CHECK(n == 39 && small[39] == '\0' && small[40] == 'X',
              "9: a 40-byte buffer gets 39 characters and a NUL, nothing past it (%d)", n);
    }

    stop_carrier();
    g_use_offline_cb = 0;
    start_carrier();
}
#endif

#ifndef OLD_EXPRESS
/* ---- 11. the seen list (items at or below the watermark) ---------- */

static ExpNode *node0(void) { return &conn()->express_nodes[0]; }

static void seen_save_fn(void *arg) { *(int *)arg = seen_save(conn(), node0()); }
static int seen_save_now(void) { int rc = 0; on_laundry(seen_save_fn, &rc); return rc; }

static void seen_reload_fn(void *arg)
{
    (void)arg;
    seen_free(&node0()->seen);
    seen_load(conn(), node0());
}
/* What a restart does to the list: drop the memory, read the file. */
static void seen_reload(void) { on_laundry(seen_reload_fn, NULL); }

static int seen_count(void) { return node0()->seen.count; }

static void seen_file(char *path, size_t len) { seen_path(conn(), node0(), path, len, NULL); }

static long file_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

static int msgs_with_text(const char *text)
{
    int i, n = 0;
    pthread_mutex_lock(&g_lock);
    for (i = 0; i < g_nmsgs; i++)
        if (strcmp(g_msgs[i].text, text) == 0)
            n++;
    pthread_mutex_unlock(&g_lock);
    return n;
}

typedef struct { int n; uint64_t ts0; uint64_t now; } SeenFill;
static void seen_fill_fn(void *arg)
{
    SeenFill *sf = (SeenFill *)arg;
    int i;
    for (i = 0; i < sf->n; i++) {
        uint8_t h[32];
        uint64_t ts = sf->ts0 + (uint64_t)i;
        crypto_hash_sha256(h, (const uint8_t *)&ts, sizeof(ts));
        seen_add(&node0()->seen, ts, h, sf->now + (uint64_t)i);
    }
}
typedef struct { uint64_t ts; int found; } SeenProbe;
static void seen_probe_fn(void *arg)
{
    SeenProbe *sp = (SeenProbe *)arg;
    uint8_t h[32];
    crypto_hash_sha256(h, (const uint8_t *)&sp->ts, sizeof(sp->ts));
    sp->found = seen_find(&node0()->seen, sp->ts, h);
}
static int seen_has_fill(uint64_t ts) { SeenProbe sp = { ts, 0 }; on_laundry(seen_probe_fn, &sp); return sp.found; }

static void test_seen(void)
{
    Body b, b2, first, b3;
    Feed f;
    uint64_t t0 = next_ts_round();
    uint64_t wm;
    char path[PATH_MAX];
    int rc, m0;
    pid_t pid;
    int wstatus = 0;

    printf("\n== 11. seen list: what is at or below the watermark\n");
    g_offline_mode = OFFLINE_TAKE;
    reset_counts();
    seen_file(path, sizeof(path));

    // An item below the watermark that was never handled: delivered now
    // (the old code dropped it and never deleted it: fetched forever).
    body_init(&b);
    add_item_M(&b, &g_friend, "below-never-seen", t0 + 1);
    add_item_M(&b, &g_friend, "above", t0 + 20);
    body_terminator(&b);
    wm = t0 + 10;
    feed_init(&f, &b, wm); f.task.seen = &node0()->seen;
    feed(&f);
    settle(2, 0, 3000);
    CHECK(msgs_with_text("below-never-seen") == 1 && msgs_with_text("above") == 1,
          "below the watermark and never handled: delivered (%d), the newer one too (%d)",
          msgs_with_text("below-never-seen"), msgs_with_text("above"));
    CHECK(f.task.last_timestamp == t0 + 20 && f.task.handled_upto == t0 + 20 && f.task.old_handled == 1,
          "watermark moves to the newest only (%s), the delete covers both (%s), 1 old item handled (%u)",
          f.task.last_timestamp == t0 + 20 ? "yes" : "NO", f.task.handled_upto == t0 + 20 ? "yes" : "NO",
          f.task.old_handled);

    // The same body again: nothing delivered, everything counted for the delete.
    feed_init(&f, &b, t0 + 20); f.task.seen = &node0()->seen;
    feed(&f);
    settle(3, 0, 800);
    CHECK(msgs_count() == 2 && f.task.handled_upto == t0 + 20 && f.task.last_timestamp == t0 + 20,
          "served again: nothing delivered twice (%d), counted for the delete up to the newest", msgs_count());

    // A watermark at 0 (a repaired cursor): what was handled stays handled.
    feed_init(&f, &b, 0); f.task.seen = &node0()->seen;
    feed(&f);
    settle(3, 0, 800);
    CHECK(msgs_count() == 2 && f.task.last_timestamp == t0 + 20,
          "watermark 0: nothing delivered twice (%d), watermark back to the newest", msgs_count());
    first = b;   // the node serves these same bytes again below

    // Out of order, and two items with one timestamp: all delivered.
    reset_counts();
    body_init(&b);
    add_item_M(&b, &g_friend, "order-31", t0 + 31);
    add_item_M(&b, &g_friend, "order-30", t0 + 30);
    add_item_M(&b, &g_friend, "same-ts-a", t0 + 40);
    add_item_M(&b, &g_friend, "same-ts-b", t0 + 40);
    body_terminator(&b);
    feed_init(&f, &b, t0 + 20); f.task.seen = &node0()->seen;
    feed(&f);
    settle(4, 0, 3000);
    CHECK(msgs_with_text("order-30") == 1 && msgs_with_text("order-31") == 1,
          "an older item after a newer one in the same body: both delivered");
    CHECK(msgs_with_text("same-ts-a") == 1 && msgs_with_text("same-ts-b") == 1,
          "two items with the same timestamp: both delivered (the watermark alone dropped the second)");
    body_free(&b);

    // Saved beside the state file, and read back after a restart.
    rc = seen_save_now();
    CHECK(rc == 0 && file_size(path) == (long)(sizeof(ExpSeenHeader) + sizeof(ExpSeenRecord) * (size_t)seen_count()),
          "saved: %s, %d entries, %ld bytes", rc == 0 ? "ok" : "FAILED", seen_count(), file_size(path));
    {
        int before = seen_count();
        stop_carrier();
        start_carrier();
        CHECK(seen_count() == before, "restart: the list is read back (%d of %d)", seen_count(), before);
    }
    reset_counts();
    feed_init(&f, &first, 0); f.task.seen = &node0()->seen;
    feed(&f);
    settle(1, 0, 800);
    CHECK(msgs_count() == 0 && f.task.handled_upto == t0 + 20,
          "after the restart, a handled item served again is not delivered (%d), only counted for the delete",
          msgs_count());

    // Damaged: one record changed on disk. That one item comes again once;
    // nothing is lost, the rest is kept, and the file is written clean.
    {
        FILE *fp;
        int before = seen_count();
        long off = (long)sizeof(ExpSeenHeader);   // the first record: "below-never-seen"
        fp = fopen(path, "r+b");
        if (fp) {
            fseek(fp, off + 3, SEEK_SET);
            fputc(0x5a, fp);
            fclose(fp);
        }
        seen_reload();
        CHECK(node0()->seen.loaded_bad == 1 && seen_count() == before - 1 && node0()->seen.dirty,
              "one damaged record: skipped (%d), %d of %d kept, marked for a clean rewrite",
              node0()->seen.loaded_bad, seen_count(), before);
        feed_init(&f, &first, t0 + 40); f.task.seen = &node0()->seen;
        feed(&f);
        settle(1, 0, 3000);
        CHECK(msgs_with_text("below-never-seen") == 1 && msgs_with_text("above") == 0,
              "the damaged one's item is handed over once more (%d), not lost", msgs_with_text("below-never-seen"));
        CHECK(seen_save_now() == 0, "and the list is written clean");
        seen_reload();
        CHECK(node0()->seen.loaded_bad == 0 && seen_count() == before,
              "read back clean: %d entries, %d damaged", seen_count(), node0()->seen.loaded_bad);
    }
    body_free(&first);

    // Garbage, a cut-off file and a stale temp file: the core still starts.
    {
        FILE *fp;
        char tmp[PATH_MAX + 8];
        long full = file_size(path);
        int before = seen_count();

        if (truncate(path, full - (long)sizeof(ExpSeenRecord) / 2) == 0)
            seen_reload();
        CHECK(seen_count() == before - 1, "file cut in its last record: the complete ones are kept (%d of %d)",
              seen_count(), before);

        snprintf(tmp, sizeof(tmp), "%s.tmp", path);
        fp = fopen(tmp, "wb");
        if (fp) { fputs("half a save", fp); fclose(fp); }
        fp = fopen(path, "wb");
        if (fp) { fputs("not a seen list at all", fp); fclose(fp); }
        stop_carrier();
        start_carrier();
        CHECK(g_w && conn() && seen_count() == 0 && access(tmp, F_OK) != 0,
              "garbage file: the core starts, with an empty list (%d); the stale temp file is gone", seen_count());
    }

    // An empty list after damage: an old item still on the node comes once
    // more, then is remembered. Never lost.
    reset_counts();
    body_init(&b);
    add_item_M(&b, &g_friend, "after-garbage", t0 + 50);
    body_terminator(&b);
    feed_init(&f, &b, t0 + 60); f.task.seen = &node0()->seen;
    feed(&f);
    settle(1, 0, 3000);
    feed_init(&f, &b, t0 + 60); f.task.seen = &node0()->seen;
    feed(&f);
    settle(2, 0, 800);
    CHECK(msgs_with_text("after-garbage") == 1, "below the watermark with an empty list: delivered once, not twice (%d)",
          msgs_with_text("after-garbage"));
    body_free(&b);

    // Full: 5,000 entries per node; the oldest go first; a save writes 5,000.
    {
        SeenFill sf = { EXP_SEEN_MAX + 300, t0 + 100000, now_seconds() - 1000 };
        on_laundry(seen_fill_fn, &sf);
        CHECK(seen_count() <= EXP_SEEN_MAX + EXP_SEEN_SLACK, "growing past the cap trims in memory (%d entries)", seen_count());
        CHECK(seen_save_now() == 0 && seen_count() == EXP_SEEN_MAX &&
              file_size(path) == (long)(sizeof(ExpSeenHeader) + sizeof(ExpSeenRecord) * EXP_SEEN_MAX),
              "full: saved with exactly %d entries (%d, %ld bytes)", EXP_SEEN_MAX, seen_count(), file_size(path));
        CHECK(seen_has_fill(t0 + 100000 + EXP_SEEN_MAX + 299) && !seen_has_fill(t0 + 100000),
              "the newest is kept, the oldest went first");
        seen_reload();
        CHECK(seen_count() == EXP_SEEN_MAX, "read back: %d entries", seen_count());
    }
    // 30 days: older entries go at the next save.
    {
        int before = seen_count();
        SeenFill sf = { 3, t0 + 900000, now_seconds() - (uint64_t)EXP_SEEN_TTL_SEC - 3600 };
        on_laundry(seen_fill_fn, &sf);
        CHECK(seen_has_fill(t0 + 900000) && seen_count() == before + 3, "entries 31 days old are there until the next save");
        seen_save_now();
        CHECK(!seen_has_fill(t0 + 900000) && seen_count() == before,
              "after the save they are gone (%d entries)", seen_count());
    }

    // Disk full: the save fails, the old file stays whole, the list stays
    // in memory and the next save writes it.
    {
        long before_size = file_size(path);
        int before = seen_count();
        reset_counts();
        body_init(&b);
        add_item_M(&b, &g_friend, "disk-full", t0 + 70);
        body_terminator(&b);
        feed_init(&f, &b, t0 + 60); f.task.seen = &node0()->seen;
        feed(&f);
        settle(1, 0, 3000);
        express_test_fail_seen_save = 1;
        rc = seen_save_now();
        CHECK(rc < 0 && file_size(path) == before_size && node0()->seen.dirty && node0()->seen.save_errno == ENOSPC,
              "save fails: reported (%d), the old file is untouched, the list is still marked to save", rc);
        feed_init(&f, &b, t0 + 70); f.task.seen = &node0()->seen;
        feed(&f);
        settle(2, 0, 800);
        CHECK(msgs_with_text("disk-full") == 1, "meanwhile the item is still known in memory: not delivered twice");
        CHECK(seen_save_now() == 0 && seen_count() >= before && node0()->seen.save_errno == 0,
              "the next save works (%d entries)", seen_count());
        body_free(&b);
    }

    // Killed between handing the message over and saving the list: after
    // the restart it is handed over once more (the apps drop that repeat),
    // never lost.
    reset_counts();
    body_init(&b2);
    add_item_M(&b2, &g_friend, "killed-before-save", t0 + 80);
    body_terminator(&b2);
    m0 = seen_count();
    stop_carrier();
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        start_carrier();
        usleep(200000);
        feed_init(&f, &b2, t0 + 70); f.task.seen = &node0()->seen;
        feed(&f);
        settle(1, 0, 3000);
        _exit(msgs_with_text("killed-before-save") == 1 ? 0 : 5);   // no save: killed here
    }
    waitpid(pid, &wstatus, 0);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "child: handed the message over, then died before saving the list (exit %d)", WEXITSTATUS(wstatus));
    start_carrier();
    CHECK(seen_count() == m0, "after the restart the list does not have it (%d entries)", seen_count());
    feed_init(&f, &b2, t0 + 80); f.task.seen = &node0()->seen;   // the watermark was not saved either; worst case it was
    feed(&f);
    settle(1, 0, 3000);
    CHECK(msgs_with_text("killed-before-save") == 1 && f.task.handled_upto == t0 + 80,
          "the node serves it again: handed over once more (%d), counted for the delete", msgs_with_text("killed-before-save"));

    // Killed after saving the list, before the watermark and the DELETE:
    // after the restart it is not handed over again, only deleted.
    reset_counts();
    body_init(&b3);
    add_item_M(&b3, &g_friend, "killed-after-save", t0 + 90);
    body_terminator(&b3);
    stop_carrier();
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        start_carrier();
        usleep(200000);
        feed_init(&f, &b3, t0 + 80); f.task.seen = &node0()->seen;
        feed(&f);
        settle(1, 0, 3000);
        _exit(msgs_with_text("killed-after-save") == 1 && seen_save_now() == 0 ? 0 : 5);
    }
    waitpid(pid, &wstatus, 0);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "child: handed the message over, saved the list, died before the watermark (exit %d)", WEXITSTATUS(wstatus));
    start_carrier();
    feed_init(&f, &b3, t0 + 80); f.task.seen = &node0()->seen;    // the old watermark
    feed(&f);
    settle(1, 0, 800);
    CHECK(msgs_count() == 0 && f.task.handled_upto == t0 + 90 && f.task.last_timestamp == t0 + 90,
          "after the restart: not handed over again (%d), watermark and delete move past it", msgs_count());
    body_free(&b3);
    body_free(&b2);
}
#endif

int main(int argc, char *argv[])
{
    uint8_t node_pk[PUBLIC_KEY_BYTES], node_sk[SECRET_KEY_BYTES];
    size_t len = sizeof(g_node_pk_b58);
    char cmd[PATH_MAX + 32];

    (void)argc; (void)argv;
    setvbuf(stdout, NULL, _IOLBF, 0);

    snprintf(g_data_dir, sizeof(g_data_dir), "%s/express-parse-test-data",
             getenv("EXPRESS_TEST_WORKDIR") ? getenv("EXPRESS_TEST_WORKDIR") : "/tmp");
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_data_dir);
    system(cmd);
    mkdir(g_data_dir, 0700);

    do {
        crypto_create_keypair(node_pk, node_sk);
    } while (node_pk[0] == 0);          // see identity_new
    base58_encode(node_pk, sizeof(node_pk), g_node_pk_b58, &len);
    memcpy(g_node_key, node_sk, sizeof(g_node_key));   // any 32 random bytes will do

    start_carrier();
    identity_new(&g_friend);
    identity_new(&g_stranger);
    if (carrier_accept_friend(g_w, g_friend.userid) != 0) {
        fprintf(stderr, "carrier_accept_friend(friend) failed: 0x%x\n", carrier_get_error());
        return 2;
    }
    printf("receiver %s, friend %s, stranger %s\n", g_w->me.userid, g_friend.userid, g_stranger.userid);

    {
        // EXPRESS_TEST_SECTIONS="1 2 6": run only those (the old code dies early)
        const char *only = getenv("EXPRESS_TEST_SECTIONS");
#define WANT(n) (!only || strstr(only, #n))
        if (WANT(1)) test_bad_kinds();
        if (WANT(2)) test_terminator_alone();
        if (WANT(3)) test_splits();
        if (WANT(4)) test_cutoff_retry();
#ifndef OLD_EXPRESS
        if (WANT(5)) test_transient();
#endif
        if (WANT(6)) test_hostile();
#ifndef OLD_EXPRESS
        if (WANT(7)) test_hold();
        if (WANT(8)) test_until_encoding();
        if (WANT(9)) test_inbox();
        if (WANT(10)) test_review();
        if (WANT(11)) test_seen();
#endif
    }

    stop_carrier();

    printf("\n%s: %d checks, %d failed\n", g_failures ? "FAIL" : "PASS", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
