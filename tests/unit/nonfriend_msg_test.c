/*
 * Message requests (2026-11-30): an offline (Express) message from someone who
 * is not a friend reaches carrier_set_nonfriend_message_callback() instead of
 * waiting in the hold store, at most CARRIER_NONFRIEND_MESSAGES_PER_DAY per
 * sender per 24 hours, and the sender is never added as a friend.
 *
 *  (a) no callback set: carrier_nonfriend_message_take() says hold (old path);
 *  (b) callback set: the queued message is delivered there with sender, body,
 *      timestamp and context; not through friend_message; sender still not a
 *      friend;
 *  (c) 7 from one sender: 5 taken, 2 refused;
 *  (d) a second sender has its own 5;
 *  (e) 24 hours after the first counted one, the first sender gets 5 more;
 *  (f) a friend's offline messages still go to friend_message, unlimited, and
 *      the old friend handler still drops a non-friend's;
 *  (g) a non-friend message addressed to an extension is dropped;
 *  (h) 300 senders (more than the table's 256 slots): each one taken;
 *  (i) the setter: NULL carrier refused; NULL callback turns it off again;
 *  (j) a sender who became a friend between pull and delivery gets
 *      friend_message.
 * No network: a Carrier is created from a fixed secret in a temp dir and
 * never run; the handlers are called directly. The Express side (decrypt,
 * hold when refused) is covered by tests/express-multinode/run_nonfriend_test.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>

#include <sys/time.h>

/* White-box: the handlers and the quota are static. */
#include "carrier.c"

static int failures = 0;
#define CHECK(cond, what) do { if (cond) printf("  ok   %s\n", what); \
    else { printf("  FAIL %s (%s:%d)\n", what, __FILE__, __LINE__); failures++; } } while (0)

static int friend_calls = 0;
static int nonfriend_calls = 0;
static char last_from[CARRIER_MAX_ID_LEN + 1];
static char last_body[256];
static int64_t last_ts;
static void *last_ctx;

static void on_friend_message(Carrier *w, const char *from, const void *msg, size_t len,
                              int64_t timestamp, bool offline, void *ctx)
{
    friend_calls++;
}

static void on_nonfriend_message(Carrier *w, const char *from, const void *msg, size_t len,
                                 int64_t timestamp, void *ctx)
{
    nonfriend_calls++;
    snprintf(last_from, sizeof(last_from), "%s", from);
    snprintf(last_body, sizeof(last_body), "%.*s", (int)len, (const char *)msg);
    last_ts = timestamp;
    last_ctx = ctx;
}

static void make_userid(int seed, char *out, size_t outlen)
{
    uint8_t pk[32];
    for (int i = 0; i < 32; i++) pk[i] = (uint8_t)(seed * 7 + i * 13 + 1);
    pk[0] = (uint8_t)(0x20 + (seed >> 8));   /* no leading zero byte */
    pk[1] = (uint8_t)seed;
    pk[31] &= 0x7f;     /* toxcore refuses a public key with the top bit set */
    base58_encode(pk, sizeof(pk), out, &outlen);
}

/* The decrypted packet the Express pull hands the carrier thread. */
static OfflineEvent *make_event(const char *from, const char *ext, const char *body, int64_t ts)
{
    Packet *cp = packet_create(PACKET_TYPE_MESSAGE, ext);
    uint8_t *buf;
    size_t len;
    OfflineEvent *ev;

    packet_set_raw_data(cp, body, strlen(body));
    buf = packet_encode(cp, &len);
    packet_free(cp);

    ev = rc_zalloc(sizeof(OfflineEvent) + len, NULL);
    strcpy(ev->from, from);
    ev->timestamp = ts;
    ev->length = len;
    memcpy(ev->data, buf, len);
    free(buf);
    return ev;
}

/* Through the message-request path, as the pull does when _take says yes. */
static void deliver(Carrier *w, const char *from, const char *ext, const char *body, int64_t ts)
{
    OfflineEvent *ev = make_event(from, ext, body, ts);
    handle_offline_nonfriend_message_cb(&ev->base, w);
    deref(ev);
}

/* Through the friend-message path (what a friend's pulled message takes). */
static void deliver_friend_path(Carrier *w, const char *from, const char *body, int64_t ts)
{
    OfflineEvent *ev = make_event(from, NULL, body, ts);
    handle_offline_friend_message_cb(&ev->base, w);
    deref(ev);
}

/* n messages from one sender as the pull sees them: take, then deliver. */
static int pull_n(Carrier *w, const char *from, int n)
{
    int before = nonfriend_calls;
    for (int i = 0; i < n; i++)
        if (carrier_nonfriend_message_take(w, from))
            deliver(w, from, NULL, "hi", 1764500000000000LL + i);
    return nonfriend_calls - before;
}

static NonFriendQuota *slot_of(Carrier *w, const char *from)
{
    for (int i = 0; i < CARRIER_NONFRIEND_QUOTA_SLOTS; i++)
        if (strcmp(w->nonfriend_quota[i].userid, from) == 0)
            return &w->nonfriend_quota[i];
    return NULL;
}

int main(void)
{
    char dir[] = "/tmp/carrier-nonfriend-XXXXXX";
    CarrierOptions opts;
    BootstrapNode bs;
    CarrierCallbacks cbs;
    Carrier *w;
    uint8_t secret[32];
    char x[64], y[64], f[64], z[64];
    int ctx_marker;
    int n;

    if (!mkdtemp(dir)) { printf("mkdtemp failed\n"); return 1; }
    memset(&opts, 0, sizeof(opts)); memset(&bs, 0, sizeof(bs)); memset(&cbs, 0, sizeof(cbs));
    for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(0x41 + i);
    bs.ipv4 = "127.0.0.1"; bs.port = "33445";
    bs.public_key = "3KygiXesrAACKrF9cnWQrcWW5KqSRY9rKzVqkKUsEoWL";
    opts.persistent_location = dir;
    opts.secret_key = secret;
    opts.udp_enabled = true;
    opts.log_level = CarrierLogLevel_Error;
    opts.bootstraps_size = 1;
    opts.bootstraps = &bs;
    cbs.friend_message = on_friend_message;

    w = carrier_new(&opts, &cbs, &ctx_marker);
    CHECK(w != NULL, "carrier_new");
    if (!w) return 1;

    make_userid(1, x, sizeof(x));
    make_userid(2, y, sizeof(y));
    make_userid(3, f, sizeof(f));
    make_userid(4, z, sizeof(z));

    /* f is a friend; no DHT, so the readiness check is satisfied by hand. */
    w->is_ready = true;
    CHECK(carrier_accept_friend(w, f) == 0, "friend f added");
    CHECK(carrier_is_friend(w, f) && !carrier_is_friend(w, x), "f is a friend, x is not");

    printf("(a) no callback: the pull holds it, as before\n");
    CHECK(!carrier_nonfriend_message_take(w, x), "take says no");
    CHECK(slot_of(w, x) == NULL, "nothing counted");
    deliver(w, x, NULL, "hello", 1764500000000000LL);
    CHECK(friend_calls == 0 && nonfriend_calls == 0, "a queued one is dropped, not misrouted");

    printf("(b) callback set: delivered as a message request\n");
    CHECK(carrier_set_nonfriend_message_callback(w, on_nonfriend_message) == 0, "setter returns 0");
    CHECK(carrier_nonfriend_message_take(w, x), "take says yes");
    deliver(w, x, NULL, "hello there", 1764500123456789LL);
    CHECK(nonfriend_calls == 1, "nonfriend callback fired");
    CHECK(friend_calls == 0, "friend_message not called");
    CHECK(strcmp(last_from, x) == 0, "from = sender userid");
    CHECK(strcmp(last_body, "hello there") == 0, "body intact");
    CHECK(last_ts == 1764500123456789LL, "timestamp passed through (microseconds)");
    CHECK(last_ctx == &ctx_marker, "context from carrier_new");
    CHECK(!carrier_is_friend(w, x), "sender NOT added as a friend");

    printf("(c) limit: 5 a day per sender\n");
    n = pull_n(w, x, 6);     /* 1 already counted in (b) */
    CHECK(n == 4, "4 more of 6 delivered (5 in all)");
    CHECK(slot_of(w, x) && slot_of(w, x)->count == 5, "count is 5");

    printf("(d) another sender has its own quota\n");
    CHECK(pull_n(w, y, 7) == 5, "5 of 7 from y delivered");

    printf("(e) after 24 hours, 5 more\n");
    slot_of(w, x)->window_start -= CARRIER_NONFRIEND_QUOTA_WINDOW - 60;
    CHECK(pull_n(w, x, 1) == 0, "23h59m after: still refused");
    slot_of(w, x)->window_start -= 60;
    CHECK(pull_n(w, x, 7) == 5, "24h after: 5 of 7 delivered");

    printf("(f) friends: unlimited, friend_message; old handler still drops non-friends\n");
    n = nonfriend_calls;
    for (int i = 0; i < 10; i++)
        deliver_friend_path(w, f, "from a friend", 1764500000000000LL + i);
    CHECK(friend_calls == 10, "10 of 10 to friend_message");
    CHECK(nonfriend_calls == n, "none to the nonfriend callback");
    deliver_friend_path(w, z, "stray", 1764500000000000LL);
    CHECK(friend_calls == 10 && nonfriend_calls == n, "a non-friend on the friend path: dropped");

    printf("(g) a non-friend message to an extension is dropped\n");
    deliver(w, z, "someext", "x", 1764500000000000LL);
    CHECK(nonfriend_calls == n && friend_calls == 10, "not delivered");

    printf("(h) more senders than table slots\n");
    {
        int ok = 0;
        for (int s = 0; s < 300; s++) {
            char u[64];
            make_userid(10 + s, u, sizeof(u));
            ok += pull_n(w, u, 1);
        }
        CHECK(ok == 300, "300 of 300 senders delivered once");
    }

    printf("(i) setter edge cases\n");
    CHECK(carrier_set_nonfriend_message_callback(NULL, on_nonfriend_message) == -1 &&
          carrier_get_error() == CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS), "NULL carrier refused");
    CHECK(carrier_set_nonfriend_message_callback(w, NULL) == 0, "NULL callback accepted");
    CHECK(!carrier_nonfriend_message_take(w, z), "take says no again (held)");
    n = nonfriend_calls;
    deliver(w, z, NULL, "x", 1764500000000000LL);
    CHECK(nonfriend_calls == n, "a queued one is dropped once cleared");

    printf("(j) became a friend between pull and delivery\n");
    carrier_set_nonfriend_message_callback(w, on_nonfriend_message);
    n = nonfriend_calls;
    deliver(w, f, NULL, "late", 1764500000000000LL);
    CHECK(friend_calls == 11 && nonfriend_calls == n, "delivered through friend_message");

    carrier_kill(w);
    printf("%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
