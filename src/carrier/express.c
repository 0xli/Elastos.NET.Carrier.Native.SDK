/*
 * Copyright (c) 2018 Elastos Foundation
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_MALLOC_H
#include <malloc.h>
#endif
#ifdef HAVE_ALLOCA_H
#include <alloca.h>
#endif
#if defined(_WIN32) || defined(_WIN64)
#include <io.h>
#else
#include <sys/time.h>
#endif
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <time.h>

#include <cjson/cJSON.h>
#include <sodium.h>
#include <crystal.h>

//#include "dht.h"
#include "carrier.h"
#include "carrier_error.h"
#include "carrier_impl.h"
#include "packet.h"
#include "express.h"
#include "http_client.h"
#include "mailbox.h"

/*
 * One configured Express node. Every node is an independent store with its
 * own keypair, database and clock: a message lives only on the node its
 * sender posted it to, and the timestamps one node hands out say nothing
 * about another node's. So the pull watermark and the DELETE-until owed
 * after a pull are per node, never shared across nodes.
 *
 * Nodes stay in the CONFIGURED order for the whole life of the connector:
 * posting tries them first-to-last and stops at the first that accepts, so
 * new senders keep storing on the first node (the one phones on old builds,
 * which pull from a single node, still read) unless it is down. Pulling and
 * deleting visit every node each cycle.
 */
/*
 * What this client has handled from one node: the node's timestamp of the
 * item and the SHA-256 of the sender's sealed payload. The payload is what
 * the sender posted, so it is the same on every pull (the node re-encrypts
 * only the frame around it). Kept 30 days or 5,000 entries, oldest out
 * first, in <data_location>/express_seen_<host>_<port>.dat beside
 * express_state.dat.
 *
 * Before it, the watermark was the only memory: an item at or below it was
 * dropped without a look and, when nothing newer came, no DELETE was sent,
 * so such an item was fetched on every pull and never delivered (one below
 * a watermark set too far forward was lost for good). Now an item is
 * skipped only when it is in this list, and everything handled, old or new,
 * is counted for the DELETE.
 */
typedef struct ExpSeenEntry {
    uint64_t ts;          // the node's timestamp of the item
    uint64_t seen_at;     // seconds since the epoch, local clock
    uint8_t hash[32];     // SHA-256 of the sealed payload
} ExpSeenEntry;

typedef struct ExpSeen {
    ExpSeenEntry *e;      // oldest first
    int count;
    int cap;
    int dirty;            // changed since the last save
    int save_errno;       // last failed save (0: the last save worked)
    int loaded_bad;       // damaged records skipped at load
} ExpSeen;

typedef struct ExpNode {
    char *ipv4;
    uint16_t port;
    uint8_t shared_key[DHT_PUBLIC_KEY_SIZE];

    uint64_t last_timestamp;     // newest offline-message ts delivered from THIS node
    uint64_t pending_del;        // DELETE ?until= still owed to THIS node (0: none)
    unsigned consecutive_fails;  // GET failures in a row, for the log only
    uint64_t last_pull_at;       // seconds since the epoch of the last good GET (0: none), status only
    long latency_us;             // HEAD /version round trip at start, log only (-1: failed)
    ExpSeen seen;                // what was handled from THIS node (laundry thread only)
} ExpNode;

typedef struct ExpStore {
    const char *dirname;     // under the data location
    const char *label;       // for the log
    char tag;                // first character of an item token
    int capped;              // the hold's per-sender and total caps apply
    uint32_t item_max;       // largest payload kept
    uint64_t ttl;            // seconds
    int requests;            // items are friend requests ('R'), not messages
    linked_list_t *items;    // ExpHeldItem, timestamp order
    int count;
    size_t bytes;
    int dirty;               // written since the last barrier (store_barrier)
    unsigned quarantined;    // corrupt files set aside (*.bad) since start
    unsigned poisoned;       // ... of them: handed out EXP_POISON_HANDOUTS times, never answered
    int write_errno;         // last failed write (0: the last write worked)
    uint64_t write_error_at; // seconds since the epoch of that failure
} ExpStore;

struct ExpConnector {
    Carrier *carrier;
    ExpressOnMsgCallback on_msg_cb;
    ExpressOnRecvCallback on_req_cb;
    ExpressOnStatCallback on_stat_cb;

    pthread_mutex_t lock;
    pthread_cond_t cond;

    linked_list_t *task_list;
    int stop_flag;

    // Pull tasklets waiting in task_list (0 or 1, see
    // express_enqueue_pull_messages) and pulls started so far. Under `lock`.
    int pulls_queued;
    unsigned pulls_started;

    uint32_t magic_num;

    // The on-disk stores (see "On-disk stores" below), under store_lock.
    pthread_mutex_t store_lock;
    ExpStore hold;               // senders who are not friends (yet)
    ExpStore inbox;              // friends' messages until the app has them
    ExpStore requests;           // offline friend requests until handed over
    unsigned delivered;          // handed to the app since start
    unsigned taken;              // ... and taken
    unsigned refused;            // ... and refused (kept for later)

    int express_nodes_size;
    ExpNode express_nodes[0];
};

/* One entry of the hold index; the payload itself lives in the file. */
typedef struct ExpHeldItem {
    linked_list_entry_t le;
    char from[CARRIER_MAX_ID_LEN + 1];
    uint64_t timestamp;      // the Express timestamp the item arrived with
    uint64_t stored_at;      // seconds since the epoch, for the TTL
    uint32_t size;           // payload bytes on disk
    uint64_t hash;           // content hash (0: a version 1 file, none)
    uint32_t version;        // of its file
    char name[128];          // file name inside the store's directory
    int queued;              // handed to the app, its answer not in yet
    unsigned refused;        // times it was not kept: refusals, and hand-outs never
                             // answered (found at load); 0 again never
    unsigned answered;       // `refused` as of the latest answer: what the file
                             // keeps as refused (a hand-out alone never changes it)
    unsigned handed;         // times handed to the application (on disk, written
                             // before each hand-out)
    uint64_t first_refused_at; // seconds, the first time it was not kept (0: never)
    uint64_t last_handed_at; // seconds, the latest hand-out (0: never)
    uint64_t next_try;       // a refused item is not handed out before this (s)
} ExpHeldItem;

/* On-disk header of a held item, followed by `size` payload bytes. */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t timestamp;
    uint64_t stored_at;
    uint32_t size;
    uint32_t reserved;
    char from[CARRIER_MAX_ID_LEN + 1];
} ExpHeldHeader;

/* Version 3 files carry this right after the header, before the payload:
 * the content hash that, with sender and timestamp, names the message (two
 * different messages can share a microsecond timestamp); how often it was
 * not kept and since when (the TTL), and how often it was handed out and
 * when last (written before each hand-out: a hand-out never answered is an
 * application that died on it). Version 2 (never released) has the first
 * 16 bytes only, with handed 0. Updated in place (pwrite). */
typedef struct {
    uint64_t hash;
    uint32_t refused;
    uint32_t handed;
    uint64_t first_refused_at;
    uint64_t last_handed_at;
} ExpHeldExt;

#define EXP_HELD_EXT_V2_BYTES      16

static size_t held_ext_size(uint32_t version)
{
    return version >= 3 ? sizeof(ExpHeldExt) : version == 2 ? EXP_HELD_EXT_V2_BYTES : 0;
}

static size_t held_payload_offset(uint32_t version)
{
    return sizeof(ExpHeldHeader) + held_ext_size(version);
}

/* Outcome of one offline item. */
enum {
    EXP_ITEM_OK   = 0,   // delivered, held, or a known duplicate: advance past it
    EXP_ITEM_SKIP = 1,   // can never be valid: advance past it
                         // < 0: local transient failure: stop, do not advance
};

typedef struct ExpTasklet {
    linked_list_entry_t entry;
    ExpressConnector *connector;

    int (*runner)(struct ExpTasklet *);
} ExpTasklet;

typedef struct {
    ExpTasklet base;
    struct {
        uint8_t *data;
        ssize_t size;
        size_t pos;
    } crypted_data_cache;

    char to[CARRIER_MAX_ADDRESS_LEN + 1];
    ExpressMessageType type;
    uint32_t msgid;

    /* Mailbox permits: the node being posted to (its box key with us) and
     * the SHA-256 of the exact body sent, to authenticate a 403 NF1. */
    const uint8_t *node_shared_key;
    uint8_t body_hash[32];

    size_t data_size;
    uint8_t data[0];
} ExpSendTasklet;

typedef struct {
    ExpTasklet base;
    uint8_t *shared_key_cache;

    uint64_t last_timestamp;
    size_t len;
    uint8_t *data;

    ExpSeen *seen;               // the node's seen list (NULL: watermark only)
    uint64_t handled_upto;       // newest timestamp handled in this GET, seen ones too (0: none)
    unsigned old_handled;        // items at or below the watermark not in the seen list, handled now
} ExpPullTasklet;

static const int  EXP_CURLCODE_MASK    = 0x00001000;
static const int  EXP_HTTP_MAGICNUM    = 0xCA6EE595;
static const int  EXP_HTTP_MAGICSIZE   = 4;
/*
 * HTTP limits. A fixed 15 s total for every request failed any body that
 * takes longer than 15 s on the link: a 15 MB offline message needed about
 * 8.5 Mbit/s to post, and a big waiting message aborted every pull until the
 * device was on a fast link. The limits now follow the transfer:
 *  - connect (DNS, TCP, TLS): 15 s, as before, so a dead node is skipped as
 *    fast as before (was 60 s once: one dead node stalled every send);
 *  - low speed: a transfer averaging under 1 KB/s for 30 s is cut, whatever
 *    its size, so a stalled node cannot hold the laundry thread;
 *  - total: a POST gets 15 s plus its body at 32 KiB/s (a small post keeps
 *    the old 15 s bound, 16 MiB gets about 9 min); a GET, whose size is not
 *    known in advance, 10 min (15 MiB needs about 0.2 Mbit/s; a pull that is
 *    cut keeps the frames it finished); HEAD 5 s and DELETE 15 s, as before.
 */
static const long EXP_HTTP_CONNECT_TIMEOUT  = 15 * 1000;       // ms
static const long EXP_HTTP_REQ_TIMEOUT      = 15 * 1000;       // ms, small requests (and the POST base)
static const long EXP_HTTP_POST_MIN_RATE    = 32 * 1024;       // bytes/s the POST ceiling allows for its body
static const long EXP_HTTP_GET_TIMEOUT      = 10 * 60 * 1000;  // ms
static const long EXP_HTTP_HEAD_TIMEOUT     = 5 * 1000;        // ms
static const long EXP_HTTP_LOW_SPEED_BYTES  = 1024;            // bytes/s ...
static const long EXP_HTTP_LOW_SPEED_SECS   = 30;              // ... for this long: abort
#define  EXP_HTTP_URL_MAXSIZE 1024
static const char *EXP_STATE_FILENAME = "express_state.dat";
static const char *EXP_HOLD_DIRNAME   = "express_hold";
static const char *EXP_INBOX_DIRNAME  = "express_inbox";
static const char *EXP_REQUESTS_DIRNAME = "express_requests";
#define EXP_SEEN_FILEFMT           "express_seen_%s_%u.dat"
#define EXP_SEEN_MAGIC             0x31535845u            // "EXS1"
#define EXP_SEEN_VERSION           1u
#define EXP_SEEN_TTL_SEC           (30 * 24 * 3600)
#define EXP_SEEN_MAX               5000                   // per node
#define EXP_SEEN_SLACK             256                    // grows this far past the cap before a trim

/* Bounds. A hostile server or a flood of strangers must not grow memory or
 * disk without limit, and one sender must not push out the others. */
#define EXP_PULL_MAX_BUFFER        (16u * 1024 * 1024)  // unparsed response bytes
#define EXP_HOLD_MAGIC             0x31485845u            // "EXH1"
#define EXP_HOLD_VERSION           3u             // writes; versions 1 (shipped hold) and 2 are still read
#define EXP_HOLD_TTL_SEC           (14 * 24 * 3600)
#define EXP_HOLD_MAX_ITEMS         256
#define EXP_HOLD_MAX_BYTES         (8u * 1024 * 1024)
#define EXP_HOLD_SENDER_MAX_ITEMS  16
#define EXP_HOLD_SENDER_MAX_BYTES  (1u * 1024 * 1024)
#define EXP_HOLD_ITEM_MAX_BYTES    (1u * 1024 * 1024)
#define EXP_INBOX_TTL_SEC          (30 * 24 * 3600)       // only for items the app keeps refusing
#define EXP_REFUSED_BACKOFF_MAX    3600                   // s, longest wait before a refused item again
#define EXP_POISON_HANDOUTS        5                      // hand-outs in a row never answered: set aside
#define EXP_EXPIRE_MIN_REFUSALS    3                      // fewer refusals never expire, however old

#ifdef EXPRESS_TEST_HOOKS
/* Fault injection for the tests that #include this file. */
int express_test_fail_alloc = 0;   // >0: the next N buffer growths fail
int express_test_fail_hold  = 0;   // >0: the next N hold writes fail
int express_test_fail_requests = 0; // >0: the next N friend request writes fail
int64_t express_test_clock_offset = 0;     // seconds added to now_seconds()
uint64_t express_test_backoff_base = 0;    // >0: replaces EXP_REFUSED_BACKOFF_BASE
uint32_t express_test_release_max = 0;     // >0: replaces EXP_RELEASE_MAX_BYTES
unsigned express_test_barriers = 0;        // device flushes done before an acknowledgement
unsigned express_test_dir_syncs = 0;       // directory syncs after a rename
int express_test_fail_seen_save = 0;       // >0: the next N seen list saves fail
#endif
#define EXP_REFUSED_BACKOFF_BASE   60                     // s, first wait after a refusal

static void express_state_path(ExpressConnector *connector, char *buf, size_t len)
{
    const char *base = connector && connector->carrier ? connector->carrier->pref.data_location : NULL;
    if (!buf || len == 0)
        return;

    if (!base || !*base) {
        buf[0] = '\0';
        return;
    }

    snprintf(buf, len, "%s/%s", base, EXP_STATE_FILENAME);
}

/*
 * State file, one line per node:
 *
 *     <ipv4>:<port> <last_timestamp> <pending_del>
 *
 * Keyed by host:port so that a node keeps its watermark when the configured
 * list is reordered or extended. The file written before per-node state
 * (commit 290779b) held a single "<last> <pending>" line; that line is read
 * onto the first configured node, which is the only node those builds ever
 * pulled from in practice.
 */
static void save_express_state(ExpressConnector *connector)
{
    FILE *fp;
    char path[PATH_MAX];
    int idx;

    express_state_path(connector, path, sizeof(path));
    if (!path[0])
        return;

    fp = fopen(path, "w");
    if (!fp) {
        vlogW("Express: save state open failed: %s", path);
        return;
    }

    for (idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];
        fprintf(fp, "%s:%u %" PRIu64 " %" PRIu64 "\n",
                node->ipv4, (unsigned)node->port,
                node->last_timestamp, node->pending_del);
    }
    fclose(fp);
}

static ExpNode *find_node(ExpressConnector *connector, const char *key)
{
    int idx;
    char node_key[EXP_HTTP_URL_MAXSIZE];

    for (idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];
        snprintf(node_key, sizeof(node_key), "%s:%u", node->ipv4, (unsigned)node->port);
        if (strcmp(node_key, key) == 0)
            return node;
    }
    return NULL;
}

static void load_express_state(ExpressConnector *connector)
{
    FILE *fp;
    char path[PATH_MAX];
    char line[EXP_HTTP_URL_MAXSIZE + 64];
    int legacy = 0;

    express_state_path(connector, path, sizeof(path));
    if (!path[0])
        return;

    fp = fopen(path, "r");
    if (!fp)
        return;

    while (fgets(line, sizeof(line), fp)) {
        char key[EXP_HTTP_URL_MAXSIZE];
        uint64_t last_ts = 0;
        uint64_t pending_ts = 0;
        ExpNode *node;

        if (sscanf(line, "%1023s %" SCNu64 " %" SCNu64, key, &last_ts, &pending_ts) == 3) {
            node = find_node(connector, key);
            if (!node) {
                vlogD("Express: state for unconfigured node %s ignored", key);
                continue;
            }
        } else if (sscanf(line, "%" SCNu64 " %" SCNu64, &last_ts, &pending_ts) >= 1) {
            // pre per-node format: belongs to the first configured node.
            node = &connector->express_nodes[0];
            legacy = 1;
        } else {
            continue;
        }

        node->last_timestamp = last_ts;
        node->pending_del = pending_ts;
        vlogD("Express: loaded state node=%s:%u last=%" PRIu64 ", pending_del=%" PRIu64,
              node->ipv4, (unsigned)node->port, node->last_timestamp, node->pending_del);
    }
    fclose(fp);

    if (legacy) {
        vlogI("Express: migrated single-node state file to per-node format");
        save_express_state(connector);
    }
}

static int valid_userid(const char *userid);
static uint64_t refused_backoff(unsigned refused);

/* Under connector->lock: is the connector being killed? */
static int connector_stopping(ExpressConnector *connector)
{
    int stopping;

    pthread_mutex_lock(&connector->lock);
    stopping = connector->stop_flag;
    pthread_mutex_unlock(&connector->lock);
    return stopping;
}

/*
 * On-disk stores of offline messages, one file per item, the payload still
 * encrypted with the sender's friend key:
 *
 *  - hold  (<data_location>/express_hold/): messages whose sender is not a
 *    friend (yet). Express accepts a message from any keypair, and a real
 *    queue can hold a stranger's message followed by that stranger's friend
 *    request. Kept until the sender becomes a friend or they expire. Bounded
 *    per sender and in total, so a flood of strangers cannot fill the disk.
 *
 *  - inbox (<data_location>/express_inbox/): messages from friends, from the
 *    moment they are pulled until the application says it has them
 *    (express_offline_message_done). The pull acknowledges the node (moves
 *    its watermark, sends DELETE ?until=) only after the item is here, so a
 *    core that is killed, a process that dies or an application that cannot
 *    store the message no longer loses it: whatever was not taken is handed
 *    out again on the next release (after every pull, at start). No caps
 *    that drop anything; items the application keeps refusing go after
 *    EXP_INBOX_TTL_SEC.
 *
 * Both survive a restart. Every access is under connector->store_lock: the
 * laundry thread writes and hands out, the carrier thread answers.
 */
static void store_dir(ExpressConnector *connector, const ExpStore *st, char *buf, size_t len)
{
    const char *base = connector && connector->carrier ? connector->carrier->pref.data_location : NULL;
    if (!buf || len == 0)
        return;
    if (!base || !*base) {
        buf[0] = '\0';
        return;
    }
    snprintf(buf, len, "%s/%s", base, st->dirname);
}

static uint64_t now_seconds(void)
{
#ifdef EXPRESS_TEST_HOOKS
    return (uint64_t)((int64_t)time(NULL) + express_test_clock_offset);
#else
    return (uint64_t)time(NULL);
#endif
}

/* An item's file name: "<stored_at>-<timestamp>-<from>-<hash>.held"; a
 * version 1 file (no hash) has no "-<hash>". */
static ExpHeldItem *hold_item_new(const char *from, uint64_t timestamp,
                                  uint64_t stored_at, uint32_t size, uint64_t hash)
{
    ExpHeldItem *it = rc_zalloc(sizeof(*it), NULL);
    if (!it)
        return NULL;
    strncpy(it->from, from, sizeof(it->from) - 1);
    it->timestamp = timestamp;
    it->stored_at = stored_at;
    it->size = size;
    it->hash = hash;
    it->version = hash ? EXP_HOLD_VERSION : 1;   // a scan sets the file's own
    if (hash)
        snprintf(it->name, sizeof(it->name), "%" PRIu64 "-%" PRIu64 "-%s-%016" PRIx64 ".held",
                 stored_at, timestamp, it->from, hash);
    else
        snprintf(it->name, sizeof(it->name), "%" PRIu64 "-%" PRIu64 "-%s.held",
                 stored_at, timestamp, it->from);
    it->le.data = it;
    return it;
}

/* What identifies a message besides sender and timestamp: the first 8 bytes
 * of the SHA-256 of its content (the plaintext when the core can read it, so
 * the same message posted to two nodes, encrypted twice, is one). Never 0. */
static uint64_t content_hash(const uint8_t *data, size_t len)
{
    uint8_t digest[crypto_hash_sha256_BYTES];
    uint64_t h = 0;
    int i;

    crypto_hash_sha256(digest, data, len);
    for (i = 0; i < 8; i++)
        h = (h << 8) | digest[i];
    return h ? h : 1;
}

/*
 * Durability. A file is fsync'ed and renamed into place, and its directory
 * fsync'ed, before the message counts as kept. On Apple platforms fsync
 * leaves the data in the drive's cache; F_FULLFSYNC flushes that cache, for
 * every file written before it. One such flush (store_barrier) runs before
 * the node is acknowledged (watermark saved, DELETE ?until= sent), so a
 * power loss can not leave a DELETE without the files.
 */
static int sync_fd(int fd, int full)
{
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    if (full && fcntl(fd, F_FULLFSYNC) == 0)
        return 0;
#else
    (void)full;
#endif
    return fsync(fd);
}

/* fsync (or F_FULLFSYNC) a directory. A file system that cannot sync a
 * directory (EINVAL, ENOTSUP) is not an error: nothing more can be done. */
static int sync_dir(const char *dir, int full)
{
    int fd, rc, err = 0;

    fd = open(dir, O_RDONLY);
    if (fd < 0)
        return -1;
    rc = sync_fd(fd, full);
    if (rc != 0)
        err = errno;
    close(fd);
    if (rc != 0 && err != EINVAL && err != ENOTSUP && err != EBADF) {
        errno = err;
        return -1;
    }
#ifdef EXPRESS_TEST_HOOKS
    if (full)
        express_test_barriers++;
    else
        express_test_dir_syncs++;
#endif
    return 0;
}

/* ---- the seen list (see ExpSeen) ---------------------------------- */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
} ExpSeenHeader;

typedef struct {
    uint64_t ts;
    uint64_t seen_at;
    uint8_t hash[32];
    uint64_t check;       // seen_check(): a damaged record is skipped, not trusted
} ExpSeenRecord;

static uint64_t seen_check(uint64_t ts, uint64_t seen_at, const uint8_t *hash)
{
    uint64_t h = 0;
    int i;

    for (i = 0; i < 8; i++)
        h = (h << 8) | hash[i];
    return ts ^ (seen_at * 0x9E3779B97F4A7C15ull) ^ h ^ 0x5EE45EE45EE45EE4ull;
}

static void seen_path(ExpressConnector *connector, const ExpNode *node,
                      char *buf, size_t len, const char *suffix)
{
    const char *base = connector && connector->carrier ? connector->carrier->pref.data_location : NULL;
    char name[EXP_HTTP_URL_MAXSIZE];

    if (!buf || len == 0)
        return;
    if (!base || !*base) {
        buf[0] = '\0';
        return;
    }
    snprintf(name, sizeof(name), EXP_SEEN_FILEFMT, node->ipv4, (unsigned)node->port);
    snprintf(buf, len, "%s/%s%s", base, name, suffix ? suffix : "");
}

static int seen_find(const ExpSeen *seen, uint64_t ts, const uint8_t *hash)
{
    int i;

    for (i = seen->count - 1; i >= 0; i--)   // newest first: a repeat is usually recent
        if (seen->e[i].ts == ts && memcmp(seen->e[i].hash, hash, sizeof(seen->e[i].hash)) == 0)
            return 1;
    return 0;
}

/* Drop entries past the TTL (an entry from the future stays: the clock may
 * have moved back), then the oldest down to `max`. */
static void seen_trim(ExpSeen *seen, uint64_t now, int max)
{
    int i, n = 0;

    for (i = 0; i < seen->count; i++) {
        ExpSeenEntry *e = &seen->e[i];
        if (e->seen_at <= now && now - e->seen_at > EXP_SEEN_TTL_SEC)
            continue;
        if (n != i)
            seen->e[n] = *e;
        n++;
    }
    if (n > max) {
        memmove(seen->e, seen->e + (n - max), sizeof(*seen->e) * (size_t)max);
        n = max;
    }
    if (n != seen->count)
        seen->dirty = 1;
    seen->count = n;
}

/* 0: recorded (or already there); < 0: out of memory, not recorded (the
 * item may then be handed out once more later, never lost). */
static int seen_add(ExpSeen *seen, uint64_t ts, const uint8_t *hash, uint64_t now)
{
    ExpSeenEntry *e;

    if (seen_find(seen, ts, hash))
        return 0;
    if (seen->count >= EXP_SEEN_MAX + EXP_SEEN_SLACK)
        seen_trim(seen, now, EXP_SEEN_MAX);
    if (seen->count >= seen->cap) {
        int cap = seen->cap ? seen->cap * 2 : 64;
        if (cap > EXP_SEEN_MAX + EXP_SEEN_SLACK)
            cap = EXP_SEEN_MAX + EXP_SEEN_SLACK;
        e = realloc(seen->e, sizeof(*e) * (size_t)cap);
        if (!e) {
            vlogE("Express: out of memory growing the seen list to %d entries", cap);
            return -1;
        }
        seen->e = e;
        seen->cap = cap;
    }
    e = &seen->e[seen->count++];
    e->ts = ts;
    e->seen_at = now;
    memcpy(e->hash, hash, sizeof(e->hash));
    seen->dirty = 1;
    return 0;
}

static void seen_free(ExpSeen *seen)
{
    free(seen->e);
    memset(seen, 0, sizeof(*seen));
}

/*
 * Load a node's seen list. Never fails the start: a missing, unreadable or
 * damaged file gives an empty (or shorter) list, which can only mean an old
 * item is handed out once more, never that one is lost.
 */
static void seen_load(ExpressConnector *connector, ExpNode *node)
{
    char path[PATH_MAX], tmp[PATH_MAX];
    ExpSeenHeader hdr;
    ExpSeenRecord rec;
    FILE *fp;
    uint32_t i;
    uint64_t now = now_seconds();
    int bad = 0;

    seen_path(connector, node, path, sizeof(path), NULL);
    seen_path(connector, node, tmp, sizeof(tmp), ".tmp");
    if (!path[0])
        return;
    if (tmp[0])
        unlink(tmp);   // a save cut off by a kill; the old file is intact

    fp = fopen(path, "rb");
    if (!fp) {
        if (errno != ENOENT)
            vlogW("Express: seen list %s can not be read (%s); starting with an empty one", path, strerror(errno));
        return;
    }
    if (fread(&hdr, 1, sizeof(hdr), fp) != sizeof(hdr) ||
        hdr.magic != EXP_SEEN_MAGIC || hdr.version != EXP_SEEN_VERSION ||
        hdr.count > EXP_SEEN_MAX + EXP_SEEN_SLACK) {
        vlogW("Express: seen list %s is damaged (header); starting with an empty one", path);
        fclose(fp);
        return;
    }
    for (i = 0; i < hdr.count; i++) {
        if (fread(&rec, 1, sizeof(rec), fp) != sizeof(rec)) {
            bad += (int)(hdr.count - i);   // cut short
            break;
        }
        if (rec.check != seen_check(rec.ts, rec.seen_at, rec.hash) || rec.ts == 0) {
            bad++;
            continue;
        }
        if (seen_add(&node->seen, rec.ts, rec.hash, rec.seen_at) < 0)
            break;
    }
    fclose(fp);
    node->seen.loaded_bad = bad;
    seen_trim(&node->seen, now, EXP_SEEN_MAX);
    node->seen.dirty = bad > 0;   // rewrite a damaged file clean
    if (bad)
        vlogW("Express: seen list %s: %d damaged record(s) skipped, %d kept", path, bad, node->seen.count);
    else
        vlogD("Express: seen list %s: %d entries", path, node->seen.count);
}

/*
 * Write a node's seen list if it changed: a temporary file, fsync, rename,
 * so a kill or a full disk leaves the previous file whole. < 0: not saved
 * (the list stays in memory, marked changed, and the next save tries
 * again). Laundry thread.
 */
static int seen_save(ExpressConnector *connector, ExpNode *node)
{
    ExpSeen *seen = &node->seen;
    char path[PATH_MAX], tmp[PATH_MAX];
    const char *base;
    ExpSeenHeader hdr;
    FILE *fp;
    int i, err = 0;

    if (!seen->dirty)
        return 0;
    seen_path(connector, node, path, sizeof(path), NULL);
    seen_path(connector, node, tmp, sizeof(tmp), ".tmp");
    if (!path[0])
        return 0;

    seen_trim(seen, now_seconds(), EXP_SEEN_MAX);

#ifdef EXPRESS_TEST_HOOKS
    if (express_test_fail_seen_save > 0) {
        express_test_fail_seen_save--;
        vlogW("Express: TEST hook: seen list save failure injected");
        seen->save_errno = ENOSPC;
        return -1;
    }
#endif
    fp = fopen(tmp, "wb");
    if (!fp) {
        err = errno;
        goto fail;
    }
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = EXP_SEEN_MAGIC;
    hdr.version = EXP_SEEN_VERSION;
    hdr.count = (uint32_t)seen->count;
    if (fwrite(&hdr, 1, sizeof(hdr), fp) != sizeof(hdr))
        err = errno ? errno : EIO;
    for (i = 0; !err && i < seen->count; i++) {
        ExpSeenRecord rec;
        memset(&rec, 0, sizeof(rec));
        rec.ts = seen->e[i].ts;
        rec.seen_at = seen->e[i].seen_at;
        memcpy(rec.hash, seen->e[i].hash, sizeof(rec.hash));
        rec.check = seen_check(rec.ts, rec.seen_at, rec.hash);
        if (fwrite(&rec, 1, sizeof(rec), fp) != sizeof(rec))
            err = errno ? errno : EIO;
    }
    if (!err && (fflush(fp) != 0 || sync_fd(fileno(fp), 0) != 0))
        err = errno ? errno : EIO;
    if (fclose(fp) != 0 && !err)
        err = errno ? errno : EIO;
    if (err)
        goto fail;
    if (rename(tmp, path) != 0) {
        err = errno;
        goto fail;
    }
    base = connector->carrier->pref.data_location;
    sync_dir(base, 0);
    seen->dirty = 0;
    if (seen->save_errno)
        vlogI("Express: seen list %s written again (%d entries)", path, seen->count);
    seen->save_errno = 0;
    return 0;

fail:
    unlink(tmp);
    if (!seen->save_errno)
        vlogW("Express: seen list %s can not be written (%s); kept in memory, tried again after the next pull",
              path, strerror(err));
    seen->save_errno = err ? err : EIO;
    return -1;
}

static void store_item_path(ExpressConnector *connector, const ExpStore *st,
                            const ExpHeldItem *it, char *path, size_t len)
{
    char dir[PATH_MAX];
    store_dir(connector, st, dir, sizeof(dir));
    if (!dir[0]) {
        path[0] = '\0';
        return;
    }
    snprintf(path, len, "%s/%s", dir, it->name);
}

/* Remove an item from the index only. `it` must be in the index. */
static void store_forget(ExpStore *st, ExpHeldItem *it)
{
    st->count--;
    st->bytes -= it->size;
    deref(linked_list_remove_entry(st->items, &it->le));   // the index's ref
}

/* Drop one item: file and index entry. `it` must be in the index. */
static void store_drop(ExpressConnector *connector, ExpStore *st, ExpHeldItem *it, const char *why)
{
    char path[PATH_MAX];

    store_item_path(connector, st, it, path, sizeof(path));
    if (path[0])
        unlink(path);
    vlogI("Express: %s message from %s ts=%" PRIu64 " (%u bytes) dropped: %s",
          st->label, it->from, it->timestamp, it->size, why);
    store_forget(st, it);
}

/* A file that can not be what the core wrote: set aside as "<name>.bad"
 * (never read again, never deleted by the core) so nothing is lost silently.
 * `path` is the file. */
static void store_quarantine_file(ExpStore *st, const char *path, const char *why)
{
    char bad[PATH_MAX];

    snprintf(bad, sizeof(bad), "%s.bad", path);
    if (rename(path, bad) != 0)
        vlogE("Express: %s file %s is %s and could not be set aside: %s",
              st->label, path, why, strerror(errno));
    else
        vlogE("Express: %s file %s is %s, set aside as %s", st->label, path, why, bad);
    st->quarantined++;
}

static void store_quarantine(ExpressConnector *connector, ExpStore *st, ExpHeldItem *it, const char *why)
{
    char path[PATH_MAX];

    store_item_path(connector, st, it, path, sizeof(path));
    if (path[0])
        store_quarantine_file(st, path, why);
    store_forget(st, it);
}

/* Insert in timestamp order so release and eviction walk oldest first. */
static void store_index_insert(ExpStore *st, ExpHeldItem *it)
{
    linked_list_iterator_t iter;
    ExpHeldItem *cur;
    int pos = 0;

    linked_list_iterate(st->items, &iter);
    while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
        int after = cur->timestamp > it->timestamp;
        deref(cur);   // iterator_next took a reference
        if (after)
            break;
        pos++;
    }
    linked_list_insert(st->items, pos, &it->le);   // the list takes a ref
    st->count++;
    st->bytes += it->size;
    deref(it);                                     // the creator's ref
}

/* The indexed item with this file name, or one for the same message
 * (sender, Express timestamp and content hash). No reference is taken. */
static ExpHeldItem *store_find(ExpStore *st, const char *name, const char *from,
                               uint64_t timestamp, uint64_t hash)
{
    linked_list_iterator_t iter;
    ExpHeldItem *cur;

    linked_list_iterate(st->items, &iter);
    while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
        int hit = (name && strcmp(cur->name, name) == 0) ||
                  (from && cur->timestamp == timestamp && cur->hash == hash &&
                   strcmp(cur->from, from) == 0);
        deref(cur);
        if (hit)
            return cur;   // still referenced by the list
    }
    return NULL;
}

static void store_purge_expired(ExpressConnector *connector, ExpStore *st)
{
    uint64_t now = now_seconds();
    linked_list_iterator_t iter;
    ExpHeldItem *cur;
    int again = 1;

    while (again) {
        again = 0;
        linked_list_iterate(st->items, &iter);
        while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
            // The hold (strangers) expires by age. In the inbox and the
            // requests only what the application has been given and did not
            // keep, EXP_EXPIRE_MIN_REFUSALS times or more, expires, counted
            // from the first time: an app not opened for a month, or a clock
            // corrected after a single refusal, loses nothing. A time in the
            // future (the clock was corrected backwards) counts as now.
            int expired;
            if (st == &connector->hold) {
                uint64_t stored = cur->stored_at > now ? now : cur->stored_at;
                expired = !cur->queued && stored + st->ttl < now;
            } else {
                uint64_t first = cur->first_refused_at > now ? now : cur->first_refused_at;
                expired = !cur->queued && cur->refused >= EXP_EXPIRE_MIN_REFUSALS &&
                          first && first + st->ttl < now;
            }
            deref(cur);
            if (expired) {
                store_drop(connector, st, cur, "expired");
                again = 1;   // the list changed under the iterator; restart
                break;
            }
        }
    }
}

/* Make room for `size` bytes from `from` in the (capped) hold: oldest of
 * that sender first, then oldest overall. Returns the number dropped. */
static int hold_make_room(ExpressConnector *connector, ExpStore *st, const char *from, uint32_t size)
{
    int dropped = 0;

    for (;;) {
        linked_list_iterator_t iter;
        ExpHeldItem *cur;
        ExpHeldItem *sender_oldest = NULL;
        ExpHeldItem *oldest = NULL;
        int sender_count = 0;
        size_t sender_bytes = 0;

        linked_list_iterate(st->items, &iter);
        while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
            if (!oldest)
                oldest = cur;
            if (strcmp(cur->from, from) == 0) {
                if (!sender_oldest)
                    sender_oldest = cur;
                sender_count++;
                sender_bytes += cur->size;
            }
            deref(cur);
        }

        if (sender_oldest &&
            (sender_count >= EXP_HOLD_SENDER_MAX_ITEMS ||
             sender_bytes + size > EXP_HOLD_SENDER_MAX_BYTES)) {
            store_drop(connector, st, sender_oldest, "sender cap");
            dropped++;
            continue;
        }
        if (oldest &&
            (st->count >= EXP_HOLD_MAX_ITEMS ||
             st->bytes + size > EXP_HOLD_MAX_BYTES)) {
            store_drop(connector, st, oldest, "total cap");
            dropped++;
            continue;
        }
        return dropped;
    }
}

/* Remember a failed write for the status, and say it loudly: nothing that
 * needs this store is delivered or acknowledged until it works again. */
static void store_write_failed(ExpStore *st, const char *what, const char *path, int err)
{
    if (st->write_errno != err)
        vlogE("Express: cannot %s %s: %s. Offline %s are not acknowledged until this works",
              what, path, strerror(err), st->requests ? "friend requests" : "messages");
    else
        vlogW("Express: cannot %s %s: %s", what, path, strerror(err));
    st->write_errno = err ? err : EIO;
    st->write_error_at = now_seconds();
}

/* The extension as the item has it now. */
static void item_ext(const ExpHeldItem *it, ExpHeldExt *ext)
{
    memset(ext, 0, sizeof(*ext));
    ext->hash = it->hash;
    ext->refused = it->answered;
    ext->handed = it->handed;
    ext->first_refused_at = it->first_refused_at;
    ext->last_handed_at = it->last_handed_at;
}

/*
 * Write an item's file (current version): to "<name>.tmp", fsync, rename,
 * fsync the directory. `replacing`: the name may be an existing file of the
 * same item (an upgrade), which is then never removed on a failure. 0, or
 * -1 (logged, and kept for the status). Under store_lock.
 */
static int store_write_file(ExpressConnector *connector, ExpStore *st, const ExpHeldItem *it,
                            const uint8_t *payload, size_t size, int replacing)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char tmp[PATH_MAX];
    ExpHeldHeader hdr;
    ExpHeldExt ext;
    FILE *fp;
    int rc = 0, err = 0;

    store_dir(connector, st, dir, sizeof(dir));
    if (!dir[0])
        return -1;

    if (mkdir(dir, 0700) == 0) {
        // a new directory: its entry in the data location must be durable too
        char parent[PATH_MAX];
        char *slash;
        snprintf(parent, sizeof(parent), "%s", dir);
        slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            sync_dir(parent, 0);
        }
    } else if (errno != EEXIST) {
        store_write_failed(st, "create", dir, errno);
        return -1;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = EXP_HOLD_MAGIC;
    hdr.version = EXP_HOLD_VERSION;
    hdr.timestamp = it->timestamp;
    hdr.stored_at = it->stored_at;
    hdr.size = it->size;
    strncpy(hdr.from, it->from, sizeof(hdr.from) - 1);
    item_ext(it, &ext);

    snprintf(path, sizeof(path), "%s/%s", dir, it->name);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fp = fopen(tmp, "wb");
    if (!fp) {
        store_write_failed(st, "write", tmp, errno);
        return -1;
    }
    if (fwrite(&hdr, sizeof(hdr), 1, fp) != 1 || fwrite(&ext, sizeof(ext), 1, fp) != 1 ||
        fwrite(payload, 1, size, fp) != size)
        rc = -1;
    if (rc == 0 && (fflush(fp) != 0 || sync_fd(fileno(fp), 0) != 0))
        rc = -1;
    if (rc != 0)
        err = errno;
    if (fclose(fp) != 0 && rc == 0) {
        rc = -1;
        err = errno;
    }
    if (rc == 0 && rename(tmp, path) != 0) {
        rc = -1;
        err = errno;
    }
    if (rc == 0 && sync_dir(dir, 0) != 0) {
        // renamed, but the rename may not survive a power loss: not kept yet
        rc = -1;
        err = errno;
        if (!replacing)
            unlink(path);
    }
    if (rc != 0) {
        store_write_failed(st, "store", path, err);
        unlink(tmp);
        return -1;
    }

    st->write_errno = 0;
    st->dirty = 1;
    return 0;
}

/*
 * Keep an offline message on disk. EXP_ITEM_OK: kept (or it already was:
 * *stored is then that item); EXP_ITEM_SKIP: deliberately not kept, which is
 * final (a stranger's message over the hold's size limits); < 0: a local
 * failure (cannot write), the caller must stop and not acknowledge the item.
 * `hash` is content_hash() of the message. Under store_lock.
 */
static int store_put(ExpressConnector *connector, ExpStore *st, const char *from,
                     uint64_t timestamp, uint64_t hash, const uint8_t *payload, size_t size,
                     ExpHeldItem **stored)
{
    char dir[PATH_MAX];
    ExpHeldItem *it;

    if (stored)
        *stored = NULL;

    if (size == 0 || size > st->item_max ||
        (st->capped && size > EXP_HOLD_SENDER_MAX_BYTES)) {
        vlogW("Express: message from %s (%zu bytes) not kept in the %s: size",
              from, size, st->label);
        return EXP_ITEM_SKIP;
    }

    store_dir(connector, st, dir, sizeof(dir));
    if (!dir[0])
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);

#ifdef EXPRESS_TEST_HOOKS
    if (st == &connector->hold && express_test_fail_hold > 0) {
        express_test_fail_hold--;
        vlogW("Express: TEST hook: %s write failure injected", st->label);
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }
    if (st == &connector->requests && express_test_fail_requests > 0) {
        express_test_fail_requests--;
        vlogW("Express: TEST hook: %s write failure injected", st->label);
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }
#endif

    // The same message again (a pull that was not acknowledged): one copy.
    it = store_find(st, NULL, from, timestamp, hash);
    if (it) {
        vlogD("Express: message from %s ts=%" PRIu64 " already in the %s", from, timestamp, st->label);
        if (stored)
            *stored = it;
        return EXP_ITEM_OK;
    }

    store_purge_expired(connector, st);
    if (st->capped)
        hold_make_room(connector, st, from, (uint32_t)size);

    it = hold_item_new(from, timestamp, now_seconds(), (uint32_t)size, hash);
    if (!it)
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);

    if (store_write_file(connector, st, it, payload, size, 0) < 0) {
        deref(it);
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }
    if (stored)
        *stored = it;   // the index keeps it alive
    store_index_insert(st, it);
    vlogI("Express: message from %s ts=%" PRIu64 " kept in the %s (%zu bytes; %d items, %zu bytes)",
          from, timestamp, st->label, size, st->count, st->bytes);
    return EXP_ITEM_OK;
}

/* Before the node is acknowledged: flush the drive's cache once for every
 * store written since the last barrier (see sync_fd). < 0: not durable, do
 * not acknowledge. Under store_lock. */
static int store_barrier(ExpressConnector *connector)
{
    ExpStore *stores[3] = { &connector->inbox, &connector->hold, &connector->requests };
    char dir[PATH_MAX];
    int i, rc = 0;

    for (i = 0; i < 3; i++) {
        ExpStore *st = stores[i];
        if (!st->dirty)
            continue;
        store_dir(connector, st, dir, sizeof(dir));
        if (dir[0] && sync_dir(dir, 1) != 0) {
            store_write_failed(st, "flush", dir, errno);
            rc = -1;
            continue;
        }
        st->dirty = 0;
    }
    return rc;
}

/* Read an item's header (and the version 2 extension). 1: it is one of
 * ours, hdr and ext filled; 0: not one of ours (corrupt or foreign); -1: could
 * not read (transient). */
static int read_item_header(FILE *fp, const ExpStore *st, ExpHeldHeader *hdr, ExpHeldExt *ext)
{
    size_t n;

    memset(ext, 0, sizeof(*ext));
    n = fread(hdr, 1, sizeof(*hdr), fp);
    if (n != sizeof(*hdr))
        return ferror(fp) ? -1 : 0;
    hdr->from[sizeof(hdr->from) - 1] = '\0';
    if (hdr->magic != EXP_HOLD_MAGIC || hdr->version < 1 || hdr->version > EXP_HOLD_VERSION ||
        hdr->size == 0 || hdr->size > st->item_max || !hdr->from[0] ||
        strlen(hdr->from) > CARRIER_MAX_ID_LEN || !valid_userid(hdr->from))
        return 0;
    if (hdr->version >= 2) {
        size_t want = held_ext_size(hdr->version);
        n = fread(ext, 1, want, fp);
        if (n != want)
            return ferror(fp) ? -1 : 0;
        if (!ext->hash)
            return 0;
    }
    return 1;
}

/* Write the item's counters into its file (version 3), in place. 0, or -1
 * (logged). Under store_lock. */
static int store_write_ext(ExpressConnector *connector, ExpStore *st, ExpHeldItem *it)
{
    char path[PATH_MAX];
    ExpHeldExt ext;
    ssize_t n;
    int fd;

    if (it->version < 3)
        return -1;
    store_item_path(connector, st, it, path, sizeof(path));
    if (!path[0] || (fd = open(path, O_WRONLY)) < 0) {
        vlogW("Express: could not update %s: %s", it->name, strerror(errno));
        return -1;
    }
    item_ext(it, &ext);
    n = pwrite(fd, &ext, sizeof(ext), (off_t)sizeof(ExpHeldHeader));
    if (n != (ssize_t)sizeof(ext))
        vlogW("Express: could not update %s: %s", path, strerror(errno));
    close(fd);
    return n == (ssize_t)sizeof(ext) ? 0 : -1;
}

/* When a refused item may go out again. A wait longer than the longest
 * backoff can only come from a clock moved backwards since: cut it to that
 * (and keep it cut). */
static uint64_t item_next_try(ExpHeldItem *it, uint64_t now)
{
    if (it->next_try > now + EXP_REFUSED_BACKOFF_MAX)
        it->next_try = now + EXP_REFUSED_BACKOFF_MAX;
    return it->next_try;
}


/*
 * Index the files of the store's directory that are not indexed yet: all of
 * them at start; later, the ones another core on the same data location
 * wrote (a restart creates the new core before the old one is killed, and
 * the old one may still be finishing a pull). Under store_lock.
 */
static void store_scan(ExpressConnector *connector, ExpStore *st)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    DIR *d;
    struct dirent *de;
    int added = 0;

    store_dir(connector, st, dir, sizeof(dir));
    if (!dir[0])
        return;
    d = opendir(dir);
    if (!d)
        return;

    while ((de = readdir(d)) != NULL) {
        ExpHeldHeader hdr;
        ExpHeldExt ext;
        ExpHeldItem *it;
        FILE *fp;
        int ok;
        size_t namelen = strlen(de->d_name);

        if (namelen < 6 || strcmp(de->d_name + namelen - 5, ".held") != 0)
            continue;   // a .tmp of a write in progress (maybe another core's), a .bad, or junk
        if (store_find(st, de->d_name, NULL, 0, 0))
            continue;
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        fp = fopen(path, "rb");
        if (!fp) {
            if (errno != ENOENT)
                vlogW("Express: %s file %s can not be opened now (%s), next time",
                      st->label, de->d_name, strerror(errno));
            continue;
        }
        ok = read_item_header(fp, st, &hdr, &ext);
        fclose(fp);
        if (ok < 0) {
            vlogW("Express: %s file %s can not be read now, next time", st->label, de->d_name);
            continue;
        }
        if (ok == 0) {
            store_quarantine_file(st, path, "not readable as an offline item");
            continue;
        }
        it = hold_item_new(hdr.from, hdr.timestamp, hdr.stored_at, hdr.size,
                           hdr.version >= 2 ? ext.hash : 0);
        if (!it)
            break;
        it->version = hdr.version;
        it->refused = ext.refused;
        it->answered = ext.refused;
        it->handed = ext.handed;
        it->first_refused_at = ext.first_refused_at;
        it->last_handed_at = ext.last_handed_at;
        if (strcmp(it->name, de->d_name) != 0) {
            // header and file name disagree: not something we wrote
            store_quarantine_file(st, path, "not matching its header");
            deref(it);
            continue;
        }
        if (store_find(st, NULL, it->from, it->timestamp, it->hash)) {
            // the same message under another name (stored twice): keep one
            vlogD("Express: %s file %s is a second copy, removed", st->label, de->d_name);
            unlink(path);
            deref(it);
            continue;
        }
        if (it->handed > it->refused) {
            /*
             * Handed out and never answered: the process ended while the
             * application had it. Once is an ordinary kill (it goes out
             * again at once, behind new messages); every further time in a
             * row it counts as a refusal (backoff from the last hand-out,
             * and the TTL); after EXP_POISON_HANDOUTS the application most
             * likely crashes on it, so it is set aside, never deleted.
             */
            unsigned unanswered = it->handed - it->refused;
            uint64_t now = now_seconds();
            uint64_t last = it->last_handed_at > now ? now : it->last_handed_at;

            if (unanswered >= EXP_POISON_HANDOUTS) {
                vlogE("Express: %s message from %s ts=%" PRIu64 " was handed out %u times in a row "
                      "and never answered: the application may crash on it",
                      st->label, it->from, it->timestamp, unanswered);
                store_quarantine_file(st, path, "set aside after hand-outs never answered");
                st->poisoned++;
                deref(it);
                continue;
            }
            vlogW("Express: %s message from %s ts=%" PRIu64 " was handed out %u time(s) in a row "
                  "without an answer", st->label, it->from, it->timestamp, unanswered);
            it->refused = it->handed;          // an answer (taken or refused) ends the run
            if (!it->first_refused_at)
                it->first_refused_at = last ? last : now;
            it->next_try = last + refused_backoff(it->refused - 1);
        } else if (it->refused) {
            uint64_t now = now_seconds();
            uint64_t last = it->last_handed_at > now ? now : it->last_handed_at;
            it->next_try = last + refused_backoff(it->refused);
        }
        if (st->capped &&
            (st->count >= EXP_HOLD_MAX_ITEMS || st->bytes + it->size > EXP_HOLD_MAX_BYTES)) {
            vlogW("Express: %s file %s over the cap at load, removed", st->label, de->d_name);
            unlink(path);
            deref(it);
            continue;
        }
        store_index_insert(st, it);
        added++;
    }
    closedir(d);

    store_purge_expired(connector, st);
    if (added)
        vlogI("Express: %d %s message(s) indexed from %s (%d items, %zu bytes)",
              added, st->label, dir, st->count, st->bytes);
}

/* At start: index the directory, and remove the .tmp files an interrupted
 * write left (no other core writes yet... except a restart's old core, whose
 * .tmp then fails its rename and is retried by that pull: harmless). */
static void store_load(ExpressConnector *connector, ExpStore *st)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    DIR *d;
    struct dirent *de;

    store_dir(connector, st, dir, sizeof(dir));
    if (dir[0] && (d = opendir(dir)) != NULL) {
        while ((de = readdir(d)) != NULL) {
            size_t namelen = strlen(de->d_name);
            if (namelen > 4 && strcmp(de->d_name + namelen - 4, ".tmp") == 0) {
                snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
                unlink(path);
            }
        }
        closedir(d);
    }
    store_scan(connector, st);
}

static inline int conv_curlcode(int curlcode) {
    return (curlcode | EXP_CURLCODE_MASK);
}

static inline char *my_userid(ExpressConnector *connector)
{
    return connector->carrier->me.userid;
}

static int compute_sharedkey(Carrier *carrier, uint8_t *pk, uint8_t *shared_key)
{
    uint8_t sk[SECRET_KEY_BYTES];

    dht_self_get_secret_key(&carrier->dht, sk);
    crypto_compute_symmetric_key(pk, sk, shared_key);

    return 0;
}

static int compute_friend_sharedkey(Carrier *carrier, const char *friendid, uint8_t *shared_key)
{
    uint8_t friend_pk[PUBLIC_KEY_BYTES];
    ssize_t size;
    int rc;

    size = base58_decode(friendid, strlen(friendid), friend_pk, sizeof(friend_pk));
    if (size != sizeof(friend_pk))  {
        vlogE("Express: Decode base58 friendid %s error", friendid);
        return CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS);
    }

    rc = compute_sharedkey(carrier, friend_pk, shared_key);
    if (rc < 0) {
        vlogE("Express: compute shared key error(%x)", rc);
        return rc;
    }

    return 0;
}

static ssize_t encrypt_data(uint8_t *key,
                                uint8_t *plain_data, size_t plain_len,
                                uint8_t *crypted_data)
{
    ssize_t rc;
    uint8_t *nonce_ptr = crypted_data;
    uint8_t *data_ptr = crypted_data + NONCE_BYTES;

    crypto_random_nonce(nonce_ptr);
    rc = crypto_encrypt(key, nonce_ptr, plain_data, plain_len, data_ptr);
    if (rc < 0)
        return (ssize_t)(int)CARRIER_EXPRESS_ERROR(ERROR_ENCRYPT);   // see decrypt_data

    return rc + NONCE_BYTES;
}

/* Nonce + MAC are the minimum a ciphertext can carry. Shorter input is
 * rejected here: the old `int data_sz = len - NONCE_BYTES` went negative. */
static ssize_t decrypt_data(uint8_t *key,
                                uint8_t *crypted_data, size_t crypted_len,
                                uint8_t *plain_data)
{
    ssize_t rc;
    uint8_t *nonce_ptr = crypted_data;
    uint8_t *data_ptr = crypted_data + NONCE_BYTES;
    size_t data_sz;

    // CARRIER_EXPRESS_ERROR() is an unsigned constant: widened to ssize_t it
    // is a large positive number, not a negative one. Cast through int.
    if (!crypted_data || crypted_len < NONCE_BYTES + MAC_BYTES)
        return (ssize_t)(int)CARRIER_EXPRESS_ERROR(ERROR_ENCRYPT);
    data_sz = crypted_len - NONCE_BYTES;

    rc = crypto_decrypt(key, nonce_ptr, data_ptr, data_sz, plain_data);
    if (rc < 0)
        return (ssize_t)(int)CARRIER_EXPRESS_ERROR(ERROR_ENCRYPT);

    return rc;
}

/* A base58 user id of the right shape: non-empty, bounded, decodes to a key. */
static int valid_userid(const char *userid)
{
    uint8_t pk[PUBLIC_KEY_BYTES];
    size_t len;

    if (!userid)
        return 0;
    len = strlen(userid);
    if (len == 0 || len > CARRIER_MAX_ID_LEN)
        return 0;
    return base58_decode(userid, len, pk, sizeof(pk)) == (ssize_t)sizeof(pk);
}

/*
 * Give one stored item to the carrier, which queues it for the application's
 * callback and answers with express_offline_message_done(item token). Under
 * store_lock. The token is "<store tag>/<file name>".
 */
/* May this stored item go to the application now? Not while it is there
 * already, nor while a refusal's backoff runs (a node serving it again
 * does not cut that short). */
static int item_due(ExpHeldItem *it)
{
    uint64_t now = now_seconds();
    return !it->queued && (!it->refused || item_next_try(it, now) <= now);
}

static void store_hand_out(ExpressConnector *connector, ExpStore *st, ExpHeldItem *it,
                           const uint8_t *plain, size_t len)
{
    char token[sizeof(it->name) + 3];

    snprintf(token, sizeof(token), "%c/%s", st->tag, it->name);
    // On disk before the application sees it: if the application dies on
    // it, the next run finds a hand-out never answered (see store_scan).
    it->handed++;
    it->last_handed_at = now_seconds();
    store_write_ext(connector, st, it);
    it->queued = 1;
    connector->delivered++;
    if (st->requests)
        connector->on_req_cb(connector->carrier, it->from, plain, len, it->timestamp, token);
    else
        connector->on_msg_cb(connector->carrier, it->from, plain, len, it->timestamp, token);
}

/*
 * One decrypted offline item.
 *
 * Returns EXP_ITEM_OK when it was delivered, held or is a known duplicate,
 * EXP_ITEM_SKIP when it can never be valid (malformed, undecryptable,
 * unknown type, another address), and < 0 only for a local transient
 * failure. In the first two cases *timestamp advances past the item; one
 * unacceptable item must never leave everything behind it waiting.
 */
static int deliver_item(ExpressConnector *connector, PacketPullMsg *pmsgp,
                        uint64_t last_ts, uint64_t *timestamp);

static int process_message(ExpressConnector *connector, ExpPullTasklet *task,
                           uint8_t *data, size_t size,
                           uint64_t last_ts, uint64_t *timestamp)
{
    int rc;
    PacketPullMsg pmsg;
    uint8_t key[crypto_hash_sha256_BYTES];
    ExpSeen *seen = task ? task->seen : NULL;
    int old;

    *timestamp = last_ts;

    rc = packet_decode_pullmsg(data, size, &pmsg);
    if (rc < 0) {
        vlogW("Express: offline item is not a valid pullmsg flatbuffer (%zu bytes), skipped", size);
        return EXP_ITEM_SKIP;
    }

    if (pmsg.timestamp == 0 || pmsg.timestamp == UINT64_MAX) {
        vlogW("Express: offline item with timestamp %" PRIu64 ", skipped", pmsg.timestamp);
        return EXP_ITEM_SKIP;
    }

    old = last_ts >= pmsg.timestamp;
    if (!seen) {
        // No seen list (a caller without a node): the watermark decides alone.
        if (old) {
            vlogW("Express: duplicate/old offline message dropped. ts=%" PRIu64 ", last=%" PRIu64,
                  pmsg.timestamp, last_ts);
            return EXP_ITEM_OK;
        }
        return deliver_item(connector, &pmsg, last_ts, timestamp);
    }

    /*
     * The seen list decides (see ExpSeen). Handled before: count it for the
     * DELETE and move on. Not handled, even at or below the watermark: hand
     * it over like a new item, remember it, and count it for the DELETE.
     */
    crypto_hash_sha256(key, pmsg.payload ? pmsg.payload : (const uint8_t *)"",
                       pmsg.payload ? (unsigned long long)pmsg.payload_sz : 0);
    if (seen_find(seen, pmsg.timestamp, key)) {
        vlogD("Express: offline item ts=%" PRIu64 " handled before, counted for the delete", pmsg.timestamp);
        if (pmsg.timestamp > task->handled_upto)
            task->handled_upto = pmsg.timestamp;
        if (!old)
            *timestamp = pmsg.timestamp;
        return EXP_ITEM_OK;
    }
    if (old)
        vlogI("Express: offline item ts=%" PRIu64 " at or below the watermark %" PRIu64
              " was never handled here: handling it now", pmsg.timestamp, last_ts);

    rc = deliver_item(connector, &pmsg, last_ts, timestamp);
    if (rc < 0)
        return rc;   // a local failure: not handled, not remembered, not acknowledged

    seen_add(seen, pmsg.timestamp, key, now_seconds());
    if (pmsg.timestamp > task->handled_upto)
        task->handled_upto = pmsg.timestamp;
    if (old) {
        task->old_handled++;
        *timestamp = last_ts;   // an old item never moves the watermark back
    }
    return rc;
}

/*
 * Hand one offline item over (or hold it, or skip it): the part of
 * process_message after the dedup decision. Same return contract;
 * *timestamp is the item's timestamp unless a local failure says stop.
 */
static int deliver_item(ExpressConnector *connector, PacketPullMsg *pmsgp,
                        uint64_t last_ts, uint64_t *timestamp)
{
    int rc;
    PacketPullMsg pmsg = *pmsgp;

    // From here on the item is "ours": whatever happens to it, the watermark
    // moves past it unless a local failure says stop.
    *timestamp = pmsg.timestamp;

    if (!valid_userid(pmsg.from)) {
        vlogW("Express: offline item ts=%" PRIu64 " without a valid sender id, skipped", pmsg.timestamp);
        return EXP_ITEM_SKIP;
    }

    if (pmsg.type == 'M') {
        uint8_t shared_key[SYMMETRIC_KEY_BYTES];
        uint8_t *plain_data;
        int plain_size;

        vlogV("Express: received offline message at time %" PRIu64, pmsg.timestamp);

        if (!pmsg.payload || pmsg.payload_sz < NONCE_BYTES + MAC_BYTES + 1) {
            vlogW("Express: offline message from %s ts=%" PRIu64 " too short (%zu bytes), skipped",
                  pmsg.from, pmsg.timestamp, pmsg.payload_sz);
            return EXP_ITEM_SKIP;
        }

        if (!carrier_is_friend(connector->carrier, pmsg.from)) {
            // Not a friend yet (a friend request may follow): keep it. Its
            // hash is over the plaintext when it decrypts (it does for any
            // real sender), else over what came.
            uint64_t hash = content_hash(pmsg.payload, pmsg.payload_sz);
            if (compute_friend_sharedkey(connector->carrier, pmsg.from, shared_key) == 0 &&
                (plain_data = (uint8_t *)calloc(1, pmsg.payload_sz)) != NULL) {
                rc = decrypt_data(shared_key, (uint8_t *)pmsg.payload, pmsg.payload_sz, plain_data);
                if (rc > 0)
                    hash = content_hash(plain_data, (size_t)rc);
                free(plain_data);
            }
            pthread_mutex_lock(&connector->store_lock);
            rc = store_put(connector, &connector->hold, pmsg.from, pmsg.timestamp, hash,
                           pmsg.payload, pmsg.payload_sz, NULL);
            pthread_mutex_unlock(&connector->store_lock);
            if (rc < 0) {
                *timestamp = last_ts;   // not handled: do not acknowledge it
                return rc;
            }
            return rc;   // EXP_ITEM_OK (held) or EXP_ITEM_SKIP (not keepable)
        }

        rc = compute_friend_sharedkey(connector->carrier, pmsg.from, shared_key);
        if (rc < 0) {
            vlogW("Express: shared key for %s failed (%x), skipped", pmsg.from, rc);
            return EXP_ITEM_SKIP;
        }

        plain_data = (uint8_t *)calloc(1, pmsg.payload_sz);
        if (!plain_data) {
            *timestamp = last_ts;
            return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);
        }

        rc = decrypt_data(shared_key, (uint8_t *)pmsg.payload, pmsg.payload_sz,
                          plain_data);
        if (rc <= 0) {
            vlogW("Express: offline message from %s ts=%" PRIu64 " does not decrypt (%x), skipped",
                  pmsg.from, pmsg.timestamp, rc < 0 ? rc : 0);
            free(plain_data);
            return EXP_ITEM_SKIP;
        }
        plain_size = rc;

        // On disk before anything else: the node is acknowledged (watermark,
        // DELETE ?until=) only after this, and the copy goes only when the
        // application says it has the message. A write that fails stops the
        // pull here, unacknowledged.
        {
            ExpHeldItem *it = NULL;

            pthread_mutex_lock(&connector->store_lock);
            rc = store_put(connector, &connector->inbox, pmsg.from, pmsg.timestamp,
                           content_hash(plain_data, (size_t)plain_size),
                           pmsg.payload, pmsg.payload_sz, &it);
            if (rc == EXP_ITEM_OK && it && item_due(it))
                store_hand_out(connector, &connector->inbox, it, plain_data, (size_t)plain_size);
            pthread_mutex_unlock(&connector->store_lock);
        }
        free(plain_data);
        if (rc < 0) {
            *timestamp = last_ts;
            return rc;
        }
        if (rc != EXP_ITEM_OK)
            return rc;
    } else if (pmsg.type == 'R') {
        char addr[CARRIER_MAX_ADDRESS_LEN + 1];

        vlogV("Express: received offline request at time %" PRIu64, pmsg.timestamp);

        if (!pmsg.payload || pmsg.payload_sz == 0) {
            vlogW("Express: offline request from %s ts=%" PRIu64 " is empty, skipped",
                  pmsg.from, pmsg.timestamp);
            return EXP_ITEM_SKIP;
        }
        carrier_get_address(connector->carrier, addr, sizeof(addr));
        if (!pmsg.address || strcmp(pmsg.address, addr) != 0) {
            vlogW("Express: offline request from %s ts=%" PRIu64 " for another address, skipped",
                  pmsg.from, pmsg.timestamp);
            return EXP_ITEM_SKIP;
        }

        // On disk before the node is acknowledged, like a message; the copy
        // goes when the carrier has handed it to the application.
        {
            ExpHeldItem *it = NULL;

            pthread_mutex_lock(&connector->store_lock);
            rc = store_put(connector, &connector->requests, pmsg.from, pmsg.timestamp,
                           content_hash(pmsg.payload, pmsg.payload_sz),
                           pmsg.payload, pmsg.payload_sz, &it);
            if (rc == EXP_ITEM_OK && it && item_due(it))
                store_hand_out(connector, &connector->requests, it, pmsg.payload, pmsg.payload_sz);
            pthread_mutex_unlock(&connector->store_lock);
        }
        if (rc < 0) {
            *timestamp = last_ts;
            return rc;
        }
        if (rc != EXP_ITEM_OK)
            return rc;
    } else {
        vlogW("Express: offline item from %s ts=%" PRIu64 " of unknown type %u, skipped",
              pmsg.from, pmsg.timestamp, (unsigned)pmsg.type);
        return EXP_ITEM_SKIP;
    }

    return EXP_ITEM_OK;
}

/* Decrypt one frame with the node key and process it. Same return contract
 * as process_message; a frame that does not decrypt is skipped. */
static int parse_msg(ExpressConnector *connector, ExpPullTasklet *task, uint8_t *shared_key,
                     uint8_t *crypted_data, size_t crypted_size,
                     uint64_t last_ts, uint64_t *timestamp)
{
    int rc;
    uint8_t *plain_data;
    ssize_t plain_size;

    *timestamp = last_ts;

    if (crypted_size < NONCE_BYTES + MAC_BYTES + 1) {
        vlogW("Express: frame of %zu bytes cannot hold a message, skipped", crypted_size);
        return EXP_ITEM_SKIP;
    }

    plain_data = (uint8_t *)calloc(1, crypted_size);
    if (!plain_data)
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);

    plain_size = decrypt_data(shared_key, crypted_data, crypted_size, plain_data);
    if (plain_size <= 0) {
        vlogW("Express: frame of %zu bytes does not decrypt with the node key, skipped", crypted_size);
        free(plain_data);
        return EXP_ITEM_SKIP;
    }

    rc = process_message(connector, task, plain_data, (size_t)plain_size, last_ts, timestamp);
    free(plain_data);
    return rc;
}

typedef struct {
    uint32_t magic;
    uint32_t len;
    uint8_t  msg[0];
} exp_resp_t;

/*
 * One frame of the GET body: magic, big-endian length, ciphertext. The
 * terminator is a frame of length 0.
 *
 * Returns the bytes consumed (> 0), 0 when the frame is not complete yet,
 * < 0 on a local transient failure or a body that is not an Express body.
 * *timestamp is always set: to the item's timestamp when the item was
 * handled or skipped, otherwise to last_ts (the terminator too; the old code
 * left it untouched there and the caller then read an uninitialised value).
 */
static ssize_t parse_exp_resp(ExpressConnector *connector, ExpPullTasklet *task, uint8_t *shared_key,
                              const uint8_t *data, size_t size,
                              uint64_t last_ts, uint64_t *timestamp)
{
    exp_resp_t hdr;
    uint32_t len;
    int rc;

    *timestamp = last_ts;

    if (size < sizeof(exp_resp_t))
        return 0;

    memcpy(&hdr, data, sizeof(hdr));   // the buffer is not necessarily aligned
    if (hdr.magic != connector->magic_num) {
        vlogW("Express: response is not an Express body (bad magic)");
        return (ssize_t)(int)CARRIER_EXPRESS_ERROR(ERROR_UNKNOWN);   // see decrypt_data
    }

    len = ntohl(hdr.len);
    if (!len)
        return (ssize_t)sizeof(exp_resp_t);

    // `len > size - header`, never `header + len > size`: on a 32-bit size_t
    // the sum can wrap and pass. A frame that can never fit the buffer cap
    // is hostile, not incomplete.
    if (len > EXP_PULL_MAX_BUFFER - sizeof(exp_resp_t)) {
        vlogW("Express: frame length %u exceeds the %u byte cap", len, EXP_PULL_MAX_BUFFER);
        return (ssize_t)(int)CARRIER_EXPRESS_ERROR(ERROR_UNKNOWN);   // see decrypt_data
    }
    if (len > size - sizeof(exp_resp_t))
        return 0;

    rc = parse_msg(connector, task, shared_key, (uint8_t *)data + sizeof(exp_resp_t), len,
                   last_ts, timestamp);
    if (rc < 0) {
        vlogW("Express: stopping at frame ts>%" PRIu64 " after a local failure (%x); nothing past it is acknowledged",
              last_ts, rc);
        return rc;
    }

    return (ssize_t)(sizeof(exp_resp_t) + len);
}

/*
 * libcurl write callback. Frames handled here move task->last_timestamp,
 * which the pull runner commits as the node's watermark even when the
 * transfer later fails: the prefix was fully handled, so acknowledging it is
 * right, and a retry drops it as duplicates instead of delivering it twice.
 * Returning a short count aborts the transfer (CURLE_WRITE_ERROR).
 */
size_t http_read_data(char *buffer, size_t size, size_t nitems, void *userdata)
{
    ssize_t rc;
    ExpPullTasklet *task = (ExpPullTasklet *)userdata;
    ExpressConnector *connector = task->base.connector;
    size_t buf_sz = size * nitems;
    uint64_t ts;
    size_t parsed;
    uint8_t *grown;

    if (buf_sz == 0)
        return 0;

    if (connector_stopping(connector)) {
        vlogI("Express: shutdown, pull transfer aborted");
        goto fail;
    }

    if (buf_sz > EXP_PULL_MAX_BUFFER - task->len) {
        vlogW("Express: response exceeds the %u byte buffer cap, transfer aborted", EXP_PULL_MAX_BUFFER);
        goto fail;
    }

#ifdef EXPRESS_TEST_HOOKS
    if (express_test_fail_alloc > 0) {
        express_test_fail_alloc--;
        vlogW("Express: TEST hook: buffer growth failure injected");
        goto fail;
    }
#endif
    if (!task->data)
        grown = rc_alloc(buf_sz, NULL);
    else
        grown = rc_realloc(task->data, task->len + buf_sz);
    if (!grown) {
        vlogE("Express: out of memory growing the response buffer to %zu bytes", task->len + buf_sz);
        goto fail;   // task->data is still the old, valid buffer
    }
    task->data = grown;
    memcpy(task->data + task->len, buffer, buf_sz);
    task->len += buf_sz;

    for (parsed = 0;
         (rc = parse_exp_resp(connector, task, task->shared_key_cache,
                              task->data + parsed, task->len - parsed,
                              task->last_timestamp, &ts)) > 0;
         parsed += (size_t)rc, task->last_timestamp = ts) ;
    if (rc < 0) {
        carrier_set_error((int)rc);
        goto fail;
    }

    if (task->len -= parsed)
        memmove(task->data, task->data + parsed, task->len);
    else {
        deref(task->data);
        task->data = NULL;
    }

    return buf_sz;

fail:
    if (task->data) {
        deref(task->data);
        task->data = NULL;
    }
    task->len = 0;
    return 0;
}

size_t http_write_data(char *buffer, size_t size, size_t nitems, void *userdata)
{
    ExpSendTasklet *task = (ExpSendTasklet *)userdata;
    int buf_sz = size * nitems;
    int data_sz = task->crypted_data_cache.size - task->crypted_data_cache.pos;

    if(data_sz <= 0) {
        return 0;
    }

    data_sz = (data_sz < buf_sz ? data_sz : buf_sz);
    memcpy(buffer, task->crypted_data_cache.data + task->crypted_data_cache.pos, data_sz);

    task->crypted_data_cache.pos += data_sz;
    if(task->crypted_data_cache.pos >= task->crypted_data_cache.size) {
        task->crypted_data_cache.pos = 0;
        task->crypted_data_cache.size = 0;
    }

    return data_sz;
}

static int http_do(ExpressConnector *connector,
                   const char* ip, uint16_t port,
                   const char* path, http_method_t method,
                   void *userdata)
{
    int rc;
    http_client_t *http_client;
    char url[EXP_HTTP_URL_MAXSIZE];
    long http_client_rescode = 0;

    const char* dowhat = (method == HTTP_METHOD_HEAD ? "heading"
                       : (method == HTTP_METHOD_POST ? "pushing"
                       : (method == HTTP_METHOD_GET ? "pulling"
                       : (method == HTTP_METHOD_DELETE ? "deleting"
                       : "unknown"))));

    snprintf(url, sizeof(url), "https://%s:%d/%s", ip, port, path);
    // vlogD("Express: %s message, node: %s", dowhat, ip);

    http_client = http_client_new();
    if (!http_client) {
        vlogE("Express: Failed to new client.");
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);
    }

    rc = http_client_set_url(http_client, url);
    if(rc != 0) {
        http_client_close(http_client);
        vlogE("Express: Failed to set url.(CURLE: %d)", rc);
        return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
    }

    rc = http_client_set_method(http_client, method);
    if(rc != 0) {
        http_client_close(http_client);
        vlogE("Express: Failed to set method.(CURLE: %d)", rc);
        return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
    }

    if (method == HTTP_METHOD_POST) {
        ExpSendTasklet *task = (ExpSendTasklet *)userdata;
        char permit[MAILBOX_PERMIT_B58_MAX];

        http_client_set_header(http_client, "Content-Type", "application/binary");
        // http_client_set_header(http_client, "messageId", "10");

        /* Offline messages carry the recipient's permit for us, when we hold
         * one (spec mailbox-permits v1.1 section 4). Friend requests do not. */
        if (task->type == EXPRESS_FRIEND_MESSAGE &&
            mailbox_get_held_b58(connector->carrier->mailbox, task->to, permit, sizeof(permit)))
            http_client_set_header(http_client, "X-Mailbox-Permit", permit);

        /* A 403 carries an NF1 body; keep whatever the node answers. */
        http_client_enable_response_body(http_client);

        rc = http_client_set_request_body(http_client, http_write_data, userdata);
        if (rc != 0) {
            http_client_close(http_client);
            vlogE("Express: Failed to set request body.(CURLE: %d)", rc);
            return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
        }
    } else if (method == HTTP_METHOD_GET) {
        rc = http_client_set_response_body(http_client, http_read_data, userdata);
        if (rc != 0) {
            http_client_close(http_client);
            vlogE("Express: Failed to set response body.(CURLE: %d)", rc);
            return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
        }
    }

    if (method == HTTP_METHOD_HEAD) {
        http_client_set_timeouts(http_client, EXP_HTTP_HEAD_TIMEOUT, EXP_HTTP_HEAD_TIMEOUT, 0, 0);
    } else {
        long total = EXP_HTTP_REQ_TIMEOUT;

        if (method == HTTP_METHOD_GET) {
            total = EXP_HTTP_GET_TIMEOUT;
        } else if (method == HTTP_METHOD_POST) {
            ExpSendTasklet *task = (ExpSendTasklet *)userdata;
            int64_t body = task->crypted_data_cache.size > 0 ? (int64_t)task->crypted_data_cache.size : 0;
            total += (long)(body * 1000 / EXP_HTTP_POST_MIN_RATE);
        }
        http_client_set_timeouts(http_client, EXP_HTTP_CONNECT_TIMEOUT, total,
                                 EXP_HTTP_LOW_SPEED_BYTES, EXP_HTTP_LOW_SPEED_SECS);
    }
    rc = http_client_request(http_client);
    if(rc != 0) {
        http_client_close(http_client);
        vlogW("Express: Failed to perform request. node:%s, path:%s. (CURLE: %d)", ip, path, rc);
        return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
    }

    rc = http_client_get_response_code(http_client, &http_client_rescode);
    if(rc != 0) {
        http_client_close(http_client);
        vlogW("Express: Failed to get response code.(CURLE: %d)", rc);
        return CARRIER_EXPRESS_ERROR(conv_curlcode(rc));
    }
    if (method == HTTP_METHOD_POST && http_client_rescode == 403) {
        ExpSendTasklet *task = (ExpSendTasklet *)userdata;
        uint8_t to_key[32];
        const uint8_t *body = (const uint8_t *)http_client_get_response_body(http_client);
        size_t body_len = http_client_get_response_body_length(http_client);
        bool refused = task->type == EXPRESS_FRIEND_MESSAGE && task->node_shared_key &&
                       base58_decode(task->to, strlen(task->to), to_key, sizeof(to_key)) == sizeof(to_key) &&
                       mailbox_nf1_check(task->node_shared_key, body, body_len, to_key, task->body_hash);

        http_client_close(http_client);
        if (refused) {
            vlogW("Express: %s refused our message to %s: not a friend (authenticated 403)",
                  ip, task->to);
            return CARRIER_GENERAL_ERROR(ERROR_NOT_FRIEND);
        }
        vlogW("Express: %s answered 403 without a valid NF1 body (%zu bytes), treated as a failure",
              ip, body_len);
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }

    if((method == HTTP_METHOD_POST && http_client_rescode != 201)
    || (method == HTTP_METHOD_GET && http_client_rescode != 200)
    || (method == HTTP_METHOD_DELETE && http_client_rescode != 205)) {
        http_client_close(http_client);
        vlogW("Express: Failed to %s message from node. rescode=%d.(CURLE: %d)", dowhat, http_client_rescode, rc);
        return CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }

    http_client_close(http_client);
    // vlogD("Express: Success to %s message, node: %s", dowhat, ip);

    return 0;
}

/*
 * Base58 for a value the Express node decodes with a standard decoder, where
 * every leading zero byte is a leading '1'. The shared base58_encode drops
 * leading zero bytes, so an encrypted value whose random nonce began with
 * 0x00 (1 in 256) reached the node one byte short and the request was
 * refused (HTTP 400, reported here as 8700000f) until a later attempt drew
 * another nonce.
 */
static char *base58_encode_std(const uint8_t *data, size_t len,
                               char *buf, size_t buf_size)
{
    size_t zeros = 0;
    size_t rest;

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

/*
 * DELETE /<me>?until=<ts> on ONE node. The timestamp was handed out by that
 * node, so it must never be sent to any other node: another node's clock
 * could be ahead and the request would wipe messages there that were never
 * delivered.
 */
static int del_msgs_on(ExpressConnector *connector, ExpNode *node, uint64_t msg_lasttime)
{
    int rc;
    char lasttime[256];
    int lasttime_len;
    uint8_t *crypted_data;
    int crypted_sz;
    char *encoded_data;
    size_t encoded_sz;
    char path[EXP_HTTP_URL_MAXSIZE];

    if(msg_lasttime == 0)
        return 0;

    snprintf(lasttime, sizeof(lasttime), "%" PRIu64, msg_lasttime);
    lasttime_len = strlen(lasttime);

    crypted_data = alloca(NONCE_BYTES + lasttime_len + ZERO_BYTES);
    rc = encrypt_data(node->shared_key, (uint8_t*)lasttime, lasttime_len, crypted_data);
    if(rc < 0) {
        vlogE("Express: encrypt last time failed.(%x)", rc);
        return rc;
    }
    crypted_sz = rc;

    encoded_sz = crypted_sz * 1.4f + 2;
    encoded_data = alloca(encoded_sz);
    encoded_data = base58_encode_std(crypted_data, crypted_sz,
                                     encoded_data, encoded_sz);
    if(encoded_data == NULL) {
        vlogE("Express: encode last time failed.");
        return CARRIER_EXPRESS_ERROR(ERROR_INVALID_CREDENTIAL);
    }

    snprintf(path, sizeof(path), "%s?until=%s", my_userid(connector), encoded_data);
    rc = http_do(connector, node->ipv4, node->port,
                 path, HTTP_METHOD_DELETE,
                 NULL);
    if (rc < 0) {
        vlogW("Express: delete until=%" PRIu64 " failed on node=%s:%u (%x), will retry next cycle",
              msg_lasttime, node->ipv4, (unsigned)node->port, rc);
        return rc;
    }

    vlogI("Express: delete succeeded until=%" PRIu64 " node=%s:%u",
          msg_lasttime, node->ipv4, (unsigned)node->port);
    return 0;
}

static int postmsg_runner(ExpTasklet *base)
{
    int rc;
    ExpSendTasklet *task = (ExpSendTasklet *)base;
    ExpressConnector *connector = task->base.connector;
    char path[EXP_HTTP_URL_MAXSIZE];
    int idx;

#if 0
    vlogV("Express: send message data: (%d) 0x%02x 0x%02x ~ 0x%02x 0x%02x",
          length, data[0], data[1], data[length - 2], data[length - 1]);
#endif

    /*
     * First success, in the CONFIGURED order. Not the fastest node: while
     * phones on old builds (which pull from a single node) are in the field,
     * a new sender must keep storing on the first node unless it is down,
     * or those phones never see the message.
     */
    snprintf(path, sizeof(path), "%s/%s", task->to, my_userid(connector));
    for(idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];

        task->crypted_data_cache.pos = 0;
        task->crypted_data_cache.size = task->data_size + NONCE_BYTES + ZERO_BYTES;
        task->crypted_data_cache.data = calloc(1, task->crypted_data_cache.size);
        if (!task->crypted_data_cache.data) {
            vlogE("Express: alloc encrypt data error");
            deref(task);
            carrier_set_error(rc);
            return rc;
        }

        rc = encrypt_data(node->shared_key, (uint8_t *)task->data, task->data_size,
                          task->crypted_data_cache.data);
        if (rc < 0) {
            vlogE("Express: Encrypt data error");
            deref(task);
            carrier_set_error(rc);
            return rc;
        }
        task->crypted_data_cache.size = rc;
        task->node_shared_key = node->shared_key;
        crypto_hash_sha256(task->body_hash, task->crypted_data_cache.data,
                           (unsigned long long)task->crypted_data_cache.size);

        rc = http_do(connector, node->ipv4, node->port,
                     path, HTTP_METHOD_POST,
                     task);
        free((void*)task->crypted_data_cache.data);
        task->crypted_data_cache.pos = -1;
        task->crypted_data_cache.size = -1;
        task->crypted_data_cache.data = NULL;
        if (rc >= 0) {
            if (idx > 0)
                vlogW("Express: posted to node #%d %s:%u after %d node(s) failed",
                      idx, node->ipv4, (unsigned)node->port, idx);
            break;
        }
        if (rc == (int)CARRIER_GENERAL_ERROR(ERROR_NOT_FRIEND))
            break;  // the owner's registry says no: every node would say the same
        vlogW("Express: post to node #%d %s:%u failed (%x), trying next",
              idx, node->ipv4, (unsigned)node->port, rc);
    }

    connector->on_stat_cb(connector->carrier, task->to, task->type, task->msgid, rc);
    if(rc < 0) {
        vlogE("Express: Failed to post message on all %d node(s).(%x)",
              connector->express_nodes_size, rc);
        return rc;
    }

    vlogD("Express: Success to post message to %s.", task->to);
    return 0;
}

/* Hand out up to this many payload bytes per release; the rest follows when
 * the application has answered (see express_offline_message_done). */
#define EXP_RELEASE_MAX_BYTES      (32u * 1024 * 1024)

/* Rewrite an older (version 1 or 2) item as the current version, same
 * content and counters; the old file goes once the new one is durable. 0,
 * or -1 (the old file and entry are untouched). Under store_lock. */
static int store_upgrade(ExpressConnector *connector, ExpStore *st, ExpHeldItem *old,
                         const uint8_t *payload, uint64_t hash)
{
    char oldpath[PATH_MAX];
    ExpHeldItem *it;

    it = hold_item_new(old->from, old->timestamp, old->stored_at, old->size, hash);
    if (!it)
        return -1;
    it->refused = old->refused;
    it->answered = old->answered;
    it->handed = old->handed;
    it->first_refused_at = old->first_refused_at;
    it->last_handed_at = old->last_handed_at;
    it->next_try = old->next_try;
    if (store_write_file(connector, st, it, payload, old->size, 1) < 0) {
        deref(it);
        return -1;
    }
    store_item_path(connector, st, old, oldpath, sizeof(oldpath));
    if (strcmp(old->name, it->name) != 0 && oldpath[0])
        unlink(oldpath);
    vlogI("Express: %s file %s rewritten as version %u (%s)", st->label, old->name,
          EXP_HOLD_VERSION, it->name);
    store_forget(st, old);
    store_index_insert(st, it);
    return 0;
}

static uint32_t release_max_bytes(void)
{
#ifdef EXPRESS_TEST_HOOKS
    if (express_test_release_max)
        return express_test_release_max;
#endif
    return EXP_RELEASE_MAX_BYTES;
}

/* How long a refused item waits before it is handed out again: 1, 2, 4...
 * minutes, at most an hour. Messages arriving meanwhile go first. */
static uint64_t refused_backoff(unsigned refused)
{
    uint64_t base = EXP_REFUSED_BACKOFF_BASE, wait;
#ifdef EXPRESS_TEST_HOOKS
    if (express_test_backoff_base)
        base = express_test_backoff_base;
#endif
    if (refused == 0)
        return 0;
    wait = base << (refused - 1 > 16 ? 16 : refused - 1);
    return wait > EXP_REFUSED_BACKOFF_MAX ? EXP_REFUSED_BACKOFF_MAX : wait;
}

/*
 * Hand out the stored items the application has not taken: the inbox (left
 * by a run that ended before the application answered, refused earlier, or
 * written by another core on the same data location), offline friend
 * requests, and held items whose sender is a friend by now. Items never
 * refused go first, oldest first, up to EXP_RELEASE_MAX_BYTES; refused ones
 * only once their backoff has passed, so an application that refuses
 * everything (disk full) neither spins the core nor hides newer messages.
 * A file that can not be opened or read right now stays for the next
 * release; only a file that is gone is forgotten, and one that is not what
 * the core wrote is set aside (*.bad). Drops expired items. Runs on the
 * laundry thread: after every pull, at start, when carrier_accept_friend
 * asks, and when the application has answered for everything handed out.
 */
static void store_release(ExpressConnector *connector, ExpStore *st)
{
    size_t handed = 0;
    uint32_t max_bytes = release_max_bytes();
    uint64_t now = now_seconds();
    int pass;

    store_scan(connector, st);
    if (!st->count)
        return;

    for (pass = 0; pass < 2; pass++) {      // 0: never refused, 1: refused and due
        int again = 1;

        while (again) {
            linked_list_iterator_t iter;
            ExpHeldItem *cur;

            again = 0;
            linked_list_iterate(st->items, &iter);
            while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
                uint8_t shared_key[SYMMETRIC_KEY_BYTES];
                ExpHeldHeader hdr;
                ExpHeldExt ext;
                uint8_t *crypted = NULL;
                uint8_t *plain = NULL;
                char path[PATH_MAX];
                FILE *fp;
                ssize_t plain_size = 0;
                int changed = 0;
                const char *bad = NULL;   // set: the file is not what we wrote

                deref(cur);   // the list keeps it alive while we work on it

                if (cur->queued)
                    continue;
                if ((pass == 0) != (cur->refused == 0))
                    continue;
                if (pass == 1 && item_next_try(cur, now) > now)
                    continue;                   // still backing off
                if (!st->requests && !carrier_is_friend(connector->carrier, cur->from)) {
                    if (st == &connector->hold)
                        continue;               // still a stranger: keep holding
                    // the friend was removed: as the direct path always did
                    store_drop(connector, st, cur, "sender is no longer a friend");
                    again = 1;
                    break;
                }
                if (handed && handed + cur->size > max_bytes)
                    continue;                   // next release

                store_item_path(connector, st, cur, path, sizeof(path));
                fp = path[0] ? fopen(path, "rb") : NULL;
                if (!fp) {
                    if (path[0] && errno == ENOENT) {
                        // another core's application took it
                        store_drop(connector, st, cur, "file gone");
                        again = 1;
                        break;
                    }
                    vlogW("Express: %s file %s can not be opened now (%s), next release",
                          st->label, cur->name, path[0] ? strerror(errno) : "no data location");
                    continue;
                }

                crypted = malloc(cur->size);
                plain = crypted && !st->requests ? malloc(cur->size) : NULL;
                if (!crypted || (!st->requests && !plain)) {
                    vlogW("Express: out of memory reading %s, next release", path);
                } else {
                    int ok = read_item_header(fp, st, &hdr, &ext);
                    if (ok == 0 || (ok > 0 && (hdr.size != cur->size || hdr.timestamp != cur->timestamp)))
                        bad = "not readable as the indexed item";
                    else if (ok > 0) {
                        size_t n = fread(crypted, 1, cur->size, fp);
                        if (n != cur->size)
                            bad = ferror(fp) ? NULL : "shorter than its header says";
                        else if (st->requests)
                            plain_size = (ssize_t)cur->size;
                        else if (compute_friend_sharedkey(connector->carrier, cur->from, shared_key) == 0) {
                            plain_size = decrypt_data(shared_key, crypted, cur->size, plain);
                            if (plain_size <= 0) {
                                plain_size = 0;
                                bad = "not decryptable";
                            }
                        }
                    }
                    if (!bad && plain_size <= 0)
                        vlogW("Express: %s file %s can not be read now, next release", st->label, cur->name);
                }
                fclose(fp);

                if (plain_size > 0 && cur->version < EXP_HOLD_VERSION) {
                    // An older file has no hand-out counter: rewrite it as
                    // the current version first (same content), then go on
                    // with the new entry. If that fails, hand it out anyway.
                    uint64_t hash = cur->hash ? cur->hash :
                        content_hash(st->requests ? crypted : plain, (size_t)plain_size);
                    if (store_upgrade(connector, st, cur, crypted, hash) == 0) {
                        free(crypted);
                        free(plain);
                        again = 1;
                        break;   // the list changed under the iterator; restart
                    }
                }
                if (plain_size > 0) {
                    if (st == &connector->hold)
                        vlogI("Express: held message from %s ts=%" PRIu64 " handed out, sender is a friend now",
                              cur->from, cur->timestamp);
                    else
                        vlogI("Express: %s item from %s ts=%" PRIu64 " handed out again (refused %u time(s) before)",
                              st->label, cur->from, cur->timestamp, cur->refused);
                    handed += cur->size;
                    store_hand_out(connector, st, cur,
                                   st->requests ? crypted : plain, (size_t)plain_size);
                } else if (bad) {
                    store_quarantine(connector, st, cur, bad);
                    changed = 1;
                }
                free(crypted);
                free(plain);
                if (changed) {
                    again = 1;
                    break;   // the list changed under the iterator; restart
                }
            }
        }
    }
}

static void hold_release(ExpressConnector *connector)
{
    if (connector_stopping(connector))
        return;   // nobody will answer: the next run hands them out
    pthread_mutex_lock(&connector->store_lock);
    store_release(connector, &connector->requests);
    store_release(connector, &connector->inbox);
    store_release(connector, &connector->hold);
    pthread_mutex_unlock(&connector->store_lock);
}

static int hold_release_runner(ExpTasklet *base)
{
    hold_release(base->connector);
    return 0;
}

static int enqueue_hold_release_tasklet(ExpressConnector *connector)
{
    ExpTasklet *task;

    task = (ExpTasklet *)rc_zalloc(sizeof(ExpTasklet), NULL);
    if (!task)
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);

    task->entry.data = task;
    task->connector = connector;
    task->runner = hold_release_runner;

    pthread_mutex_lock(&connector->lock);
    linked_list_push_head(connector->task_list, &task->entry);
    pthread_mutex_unlock(&connector->lock);

    deref(task);
    pthread_cond_signal(&connector->cond);
    return 0;
}

static int pullmsgs_runner(ExpTasklet *base)
{
    int rc;
    ExpPullTasklet *task = (ExpPullTasklet *)base;
    ExpressConnector *connector = task->base.connector;
    const char *path;
    int idx;

    int pulled = 0;
    int last_rc = 0;

    // From here on a new request queues another pull: this one may already
    // be past the node a message has just been stored on.
    pthread_mutex_lock(&connector->lock);
    if (connector->pulls_queued > 0)
        connector->pulls_queued--;
    connector->pulls_started++;
    vlogD("Express: pull #%u started", connector->pulls_started);
    pthread_mutex_unlock(&connector->lock);

    /*
     * Visit EVERY configured node; a message lives only on the node its
     * sender posted it to. A node that fails is logged and skipped, never
     * aborts the loop. Each node has its own watermark: the GET parses
     * against THAT node's last timestamp, and the DELETE-until that follows
     * goes to THAT node only. This matches the JS client
     * (peer/packages/peer/src/compat/express.ts, pullOnce).
     */
    path = my_userid(connector);
    for(idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];

        task->shared_key_cache = node->shared_key;
        task->last_timestamp = node->last_timestamp;
        task->seen = &node->seen;
        task->handled_upto = 0;
        task->old_handled = 0;
        if (task->data) {               // leftover bytes from the previous node
            deref(task->data);
            task->data = NULL;
        }
        task->len = 0;

        if (connector_stopping(connector))
            break;

        rc = http_do(connector, node->ipv4, node->port,
                     path, HTTP_METHOD_GET,
                     task);
        /*
         * The core is being killed (carrier_kill): commit nothing and send no
         * DELETE. Whatever this pull stored is in the inbox and is handed out
         * by the next run; the node keeps it too until then.
         */
        if (connector_stopping(connector)) {
            vlogI("Express: pull from node #%d %s:%u ended during shutdown, nothing acknowledged",
                  idx, node->ipv4, (unsigned)node->port);
            break;
        }
        /*
         * What this GET stored must be durable before the node is told it
         * can forget it (watermark, DELETE ?until=): one device flush for
         * every file written. If that fails, acknowledge nothing; the items
         * are pulled again (and found already stored) next time.
         */
        if (task->last_timestamp > node->last_timestamp || task->handled_upto) {
            int brc;
            pthread_mutex_lock(&connector->store_lock);
            brc = store_barrier(connector);
            pthread_mutex_unlock(&connector->store_lock);
            if (brc < 0) {
                vlogE("Express: pull from node #%d %s:%u not acknowledged: the stored items could not be flushed",
                      idx, node->ipv4, (unsigned)node->port);
                task->last_timestamp = node->last_timestamp;
                task->handled_upto = 0;
                if (rc >= 0)
                    rc = CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
            }
        }
        /*
         * Remember what was handled before the node is told anything
         * (watermark, DELETE): a kill after this finds it handled; a kill
         * before it finds it in the inbox, or hands it over once more. A
         * list that can not be written is kept in memory and tried again;
         * it never holds back the DELETE, which only removes what was handled.
         */
        if (task->handled_upto && node->seen.dirty)
            seen_save(connector, node);
        if (task->old_handled)
            vlogI("Express: node #%d %s:%u: %u item(s) at or below the watermark handled now",
                  idx, node->ipv4, (unsigned)node->port, task->old_handled);
        if (rc < 0) {
            pthread_mutex_lock(&connector->lock);
            node->consecutive_fails++;
            pthread_mutex_unlock(&connector->lock);
            last_rc = rc;
            if (node->consecutive_fails == 1 || node->consecutive_fails % 10 == 0)
                vlogW("Express: pull from node #%d %s:%u failed (%x), %u in a row; skipping it this cycle",
                      idx, node->ipv4, (unsigned)node->port, rc, node->consecutive_fails);
            else
                vlogD("Express: pull from node #%d %s:%u failed (%x), %u in a row",
                      idx, node->ipv4, (unsigned)node->port, rc, node->consecutive_fails);
            // A cut-off or aborted transfer: whatever was fully handled before
            // the cut is acknowledged (and deleted on the next good cycle), so
            // a retry does not deliver it twice. Nothing past it is.
            if (task->last_timestamp > node->last_timestamp ||
                task->handled_upto > node->pending_del) {
                pthread_mutex_lock(&connector->lock);
                if (task->last_timestamp > node->last_timestamp) {
                    node->last_timestamp = task->last_timestamp;
                    node->pending_del = task->last_timestamp;
                }
                if (task->handled_upto > node->pending_del)
                    node->pending_del = task->handled_upto;
                pthread_mutex_unlock(&connector->lock);
                save_express_state(connector);
                vlogI("Express: node #%d %s:%u partial pull, watermark=%" PRIu64 " (prefix handled)",
                      idx, node->ipv4, (unsigned)node->port, node->last_timestamp);
            }
            continue;
        }
        if (node->consecutive_fails) {
            vlogI("Express: node #%d %s:%u recovered after %u failure(s)",
                  idx, node->ipv4, (unsigned)node->port, node->consecutive_fails);
            pthread_mutex_lock(&connector->lock);
            node->consecutive_fails = 0;
            pthread_mutex_unlock(&connector->lock);
        }
        pulled++;
        pthread_mutex_lock(&connector->lock);
        node->last_pull_at = now_seconds();
        pthread_mutex_unlock(&connector->lock);

        /*
         * The whole body was read and every item in it handled (a local
         * failure aborts the transfer), so a DELETE up to the newest item
         * handled removes nothing unhandled, in whatever order the node
         * sent them. That covers items at or below the watermark too, which
         * otherwise stayed on the node and were fetched on every pull.
         */
        if (task->handled_upto > node->pending_del && task->last_timestamp <= node->last_timestamp) {
            pthread_mutex_lock(&connector->lock);
            node->pending_del = task->handled_upto;
            pthread_mutex_unlock(&connector->lock);
            save_express_state(connector);
            vlogD("Express: pulled from node #%d %s:%u, nothing new; delete owed up to %" PRIu64,
                  idx, node->ipv4, (unsigned)node->port, node->pending_del);
        } else if (task->last_timestamp > node->last_timestamp) {
            pthread_mutex_lock(&connector->lock);
            node->last_timestamp = task->last_timestamp;
            node->pending_del = task->last_timestamp;
            if (task->handled_upto > node->pending_del)
                node->pending_del = task->handled_upto;
            pthread_mutex_unlock(&connector->lock);
            save_express_state(connector);
            vlogI("Express: pulled from node #%d %s:%u, watermark=%" PRIu64,
                  idx, node->ipv4, (unsigned)node->port, node->last_timestamp);
        } else {
            vlogD("Express: pulled from node #%d %s:%u, nothing new (watermark=%" PRIu64 ")",
                  idx, node->ipv4, (unsigned)node->port, node->last_timestamp);
        }

        if (node->pending_del > 0 && !connector_stopping(connector)) {
            rc = del_msgs_on(connector, node, node->pending_del);
            if (rc >= 0) {
                pthread_mutex_lock(&connector->lock);
                node->pending_del = 0;
                pthread_mutex_unlock(&connector->lock);
                save_express_state(connector);
            }
        }
    }

    if (task->data) {
        deref(task->data);
        task->data = NULL;
        task->len = 0;
    }

    // Senders may have become friends since their messages were held.
    hold_release(connector);

    if (!pulled) {
        vlogE("Express: Failed to pull message from all %d node(s).(%x)",
              connector->express_nodes_size, last_rc);
        return last_rc < 0 ? last_rc : CARRIER_EXPRESS_ERROR(ERROR_WRONG_STATE);
    }
    if (pulled < connector->express_nodes_size)
        vlogW("Express: pulled from %d of %d node(s)", pulled, connector->express_nodes_size);
    else
        vlogD("Express: pulled from all %d node(s)", pulled);
    return 0;
}

static int speedmeter_runner(ExpTasklet *base)
{
    int rc;
    ExpTasklet *task = (ExpTasklet *)base;
    ExpressConnector *connector = task->connector;
    int idx;
    struct timeval starttime, endtime, diff;

    /*
     * Metering only. The nodes are NOT reordered by latency any more: the
     * configured order is the posting order (see postmsg_runner), and pulls
     * visit every node anyway.
     */
    for(idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];

        gettimeofday(&starttime, NULL);
        rc = http_do(connector, node->ipv4, node->port,
                     "version", HTTP_METHOD_HEAD, NULL);
        if(rc >= 0) {
            gettimeofday(&endtime, NULL);
            timersub(&endtime, &starttime, &diff);
            node->latency_us = (long)diff.tv_sec * 1000000L + diff.tv_usec;
            vlogI("Express: node #%d %s:%u HEAD /version %ld.%03ld ms",
                  idx, node->ipv4, (unsigned)node->port,
                  node->latency_us / 1000, node->latency_us % 1000);
        } else {
            node->latency_us = -1;
            vlogW("Express: node #%d %s:%u HEAD /version failed (%x)",
                  idx, node->ipv4, (unsigned)node->port, rc);
        }
    }

    return 0;
}

static int enqueue_speedmeter_tasklet(ExpressConnector *connector)
{
    int rc;
    ExpTasklet *task;

    assert(connector);

    task = (ExpTasklet *)rc_zalloc(sizeof(ExpTasklet), NULL);
    if (!task) {
        rc = CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);
        carrier_set_error(rc);
        return rc;
    }

    task->entry.data = task;
    task->connector = connector;
    task->runner = speedmeter_runner;

    pthread_mutex_lock(&connector->lock);
    linked_list_push_head(connector->task_list, &task->entry);
    pthread_mutex_unlock(&connector->lock);

    deref(task);
    pthread_cond_signal(&connector->cond);

    return 0;
}

static int enqueue_post_tasklet(ExpressConnector *connector, const char *to,
                                ExpressMessageType type,
                                const void *data, size_t size, uint32_t msgid)
{
    int rc;
    ExpSendTasklet *task;
    uint8_t *crypted_data;
    ssize_t crypted_sz;

    assert(connector && to);

    task = (ExpSendTasklet *)rc_zalloc(sizeof(ExpSendTasklet) + size, NULL);
    if (!task) {
        rc = CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);
        carrier_set_error(rc);
        return rc;
    }

    task->base.entry.data = task;
    task->base.connector = connector;
    task->base.runner = postmsg_runner;

    strcpy(task->to, to);

    task->type = type;
    task->msgid = msgid;
    memcpy(task->data, data, size);
    task->data_size = size;

    pthread_mutex_lock(&connector->lock);
    linked_list_push_head(connector->task_list, &task->base.entry);
    pthread_mutex_unlock(&connector->lock);

    deref(task);
    pthread_cond_signal(&connector->cond);

    return 0;
}

static void connector_releaser(void *arg)
{
    ExpressConnector *connector = (ExpressConnector *)arg;
    int idx;
    assert(connector);

    if (connector->task_list) {
        deref(connector->task_list);
        connector->task_list = NULL;
    }

    if (connector->hold.items) {
        deref(connector->hold.items);
        connector->hold.items = NULL;
    }
    if (connector->inbox.items) {
        deref(connector->inbox.items);
        connector->inbox.items = NULL;
    }
    if (connector->requests.items) {
        deref(connector->requests.items);
        connector->requests.items = NULL;
    }

    for (idx = 0; idx < connector->express_nodes_size; idx++)
        seen_free(&connector->express_nodes[idx].seen);

    connector->carrier = NULL;

    pthread_mutex_destroy(&connector->store_lock);
    pthread_mutex_destroy(&connector->lock);
    pthread_cond_destroy (&connector->cond);
}

static void *connector_laundry(void *arg)
{
    int rc;
    ExpressConnector *connector = (ExpressConnector *)arg;
    ExpTasklet *task;

    vlogI("Express: Express connector start to running.");

    pthread_mutex_lock(&connector->lock);
    while(!connector->stop_flag) {
        if (linked_list_is_empty(connector->task_list)) {
            pthread_cond_wait(&connector->cond, &connector->lock);
            continue;
        }

        task = linked_list_pop_tail(connector->task_list);
        assert(task);

        pthread_mutex_unlock(&connector->lock);

        rc = task->runner(task);
        deref(task);
        // if(rc < 0) {
        //     vlogW("Express: exec tasklet failed.(%x)", rc);
        //     carrier_set_error(rc);
        // }

        pthread_mutex_lock(&connector->lock);
    }
    pthread_mutex_unlock(&connector->lock);

    deref(connector->carrier);
    deref(connector);

    vlogI("Express: Express connector exited gracefully.");

    return NULL;
}

ExpressConnector *express_connector_create(Carrier *carrier,
                                           ExpressOnMsgCallback on_msg_cb,
                                           ExpressOnRecvCallback on_req_cb,
                                           ExpressOnStatCallback on_stat_cb)
{
    int rc;
    ExpressConnector *connector;
    char url_base[EXP_HTTP_URL_MAXSIZE];
    ExpressNodeBuf *node_0;
    pthread_t tid;
    int idx;

    assert(carrier);
    assert(carrier->pref.express_size > 0);

    connector = rc_zalloc(sizeof(ExpressConnector) + sizeof(ExpNode) * carrier->pref.express_size,
                          connector_releaser); // deref by outside
    if (!connector) {
        carrier_set_error(CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    connector->carrier = carrier;
    connector->on_msg_cb = on_msg_cb;
    connector->on_req_cb = on_req_cb;
    connector->on_stat_cb = on_stat_cb;

    pthread_mutex_init(&connector->lock, NULL);
    pthread_cond_init (&connector->cond, NULL);
    {
        // recursive: an answer can come back from inside a hand-out (the
        // carrier could not queue the event and answers "not taken" at once)
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&connector->store_lock, &attr);
        pthread_mutexattr_destroy(&attr);
    }

    connector->task_list = linked_list_create(0, NULL);
    if (!connector->task_list) {
        deref(connector);
        carrier_set_error(CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }
    connector->stop_flag = 0;

    connector->magic_num = htonl(EXP_HTTP_MAGICNUM);

    connector->express_nodes_size = carrier->pref.express_size;
    for(idx = 0; idx < connector->express_nodes_size; idx++) {
        connector->express_nodes[idx].ipv4 = carrier->pref.express_nodes[idx].ipv4;
        connector->express_nodes[idx].port = carrier->pref.express_nodes[idx].port;
        connector->express_nodes[idx].last_timestamp = 0;
        connector->express_nodes[idx].pending_del = 0;
        connector->express_nodes[idx].consecutive_fails = 0;
        connector->express_nodes[idx].latency_us = -1;
        rc = compute_sharedkey(carrier,
                               carrier->pref.express_nodes[idx].public_key,
                               connector->express_nodes[idx].shared_key);
        if (rc < 0) {
            deref(connector);
            carrier_set_error(rc);
            return NULL;
        }
    }
    // after the node table: the state file is keyed by node.
    load_express_state(connector);
    for (idx = 0; idx < connector->express_nodes_size; idx++)
        seen_load(connector, &connector->express_nodes[idx]);

    connector->hold.dirname = EXP_HOLD_DIRNAME;
    connector->hold.label = "held";
    connector->hold.tag = 'h';
    connector->hold.capped = 1;
    connector->hold.item_max = EXP_HOLD_ITEM_MAX_BYTES;
    connector->hold.ttl = EXP_HOLD_TTL_SEC;
    connector->inbox.dirname = EXP_INBOX_DIRNAME;
    connector->inbox.label = "inbox";
    connector->inbox.tag = 'i';
    connector->inbox.capped = 0;
    connector->inbox.item_max = EXP_PULL_MAX_BUFFER;
    connector->inbox.ttl = EXP_INBOX_TTL_SEC;
    // Offline friend requests come from strangers: capped like the hold.
    connector->requests.dirname = EXP_REQUESTS_DIRNAME;
    connector->requests.label = "friend request";
    connector->requests.tag = 'r';
    connector->requests.capped = 1;
    connector->requests.requests = 1;
    connector->requests.item_max = EXP_HOLD_ITEM_MAX_BYTES;
    connector->requests.ttl = EXP_HOLD_TTL_SEC;
    connector->hold.items = linked_list_create(0, NULL);
    connector->inbox.items = linked_list_create(0, NULL);
    connector->requests.items = linked_list_create(0, NULL);
    if (!connector->hold.items || !connector->inbox.items || !connector->requests.items) {
        deref(connector);
        carrier_set_error(CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }
    store_load(connector, &connector->hold);
    store_load(connector, &connector->inbox);
    store_load(connector, &connector->requests);

    rc = enqueue_speedmeter_tasklet(connector);
    if (rc < 0) {
        deref(connector);
        carrier_set_error(rc);
        return NULL;
    }
    // Friends accepted while the previous run was down, and friends'
    // messages the previous run's application never answered for.
    if (connector->hold.count || connector->inbox.count || connector->requests.count)
        enqueue_hold_release_tasklet(connector);

    ref(connector);
    ref(connector->carrier);
    rc = pthread_create(&tid, NULL, connector_laundry, connector);
    if (rc != 0) {
        deref(connector->carrier);
        deref(connector);
        deref(connector);
        carrier_set_error(CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }
    pthread_detach(tid);

    return connector;
}

// peer with express_connector_create,
// connector must be deref manually after this function called.
void express_connector_kill(ExpressConnector *connector)
{
    assert(connector);

    pthread_mutex_lock(&connector->lock);
    connector->stop_flag = 1;
    pthread_cond_signal(&connector->cond);
    pthread_mutex_unlock(&connector->lock);
}

int express_enqueue_post_request(ExpressConnector *connector,
                                 const char *address,
                                 const void *hello, size_t size)
{
    return enqueue_post_tasklet(connector, address, EXPRESS_FRIEND_REQUEST, hello, size, 0);
}

int express_enqueue_post_message_with_receipt(ExpressConnector *connector,
                                              const char *friendid,
                                              const void *data, size_t size,
                                              uint32_t msgid)
{
    uint8_t shared_key[SYMMETRIC_KEY_BYTES];
    uint8_t *crypted_data;
    ssize_t crypted_sz;
    int rc;

    rc = compute_friend_sharedkey(connector->carrier, friendid, shared_key);
    if (rc < 0) {
        vlogE("Express: compute shared key error(%x)", rc);
        return rc;
    }

    crypted_data = (uint8_t *)calloc(1, size + NONCE_BYTES + ZERO_BYTES);
    if (!crypted_data) {
        vlogW("Express: post receipt message failed.");
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);
    }
    rc = encrypt_data(shared_key, (uint8_t *)data, size, crypted_data);
    if(rc < 0) {
        free(crypted_data);
        vlogE("Express: encrypt last tiime failed.(%x)", rc);
        return rc;
    }
    crypted_sz = rc;

    rc = enqueue_post_tasklet(connector, friendid, EXPRESS_FRIEND_MESSAGE, crypted_data, crypted_sz, msgid);
    free(crypted_data);
    if (rc < 0) {
        vlogE("Express: enqueue post tasklet error(%x)", rc);
        return rc;
    }

    return 0;
}

/*
 * Ask for a pull of every node. Any thread. Requests are coalesced: while a
 * pull is waiting in the queue another request adds nothing (that pull has
 * not started, so it will see whatever the caller wants picked up); while a
 * pull is running, one more is queued behind it. So there is never more than
 * the pull in progress plus one queued, however often this is called.
 */
int express_enqueue_pull_messages(ExpressConnector *connector)
{
    ExpPullTasklet *task;

    assert(connector);

    pthread_mutex_lock(&connector->lock);
    if (connector->pulls_queued > 0) {
        pthread_mutex_unlock(&connector->lock);
        return 0;
    }
    pthread_mutex_unlock(&connector->lock);

    task = (ExpPullTasklet *)rc_zalloc(sizeof(ExpPullTasklet), NULL);
    if (!task)
        return CARRIER_EXPRESS_ERROR(ERROR_OUT_OF_MEMORY);

    task->base.entry.data = task;
    task->base.connector = connector;
    task->base.runner = pullmsgs_runner;

    pthread_mutex_lock(&connector->lock);
    if (connector->pulls_queued > 0) {      // another thread got in first
        pthread_mutex_unlock(&connector->lock);
        deref(task);
        return 0;
    }
    connector->pulls_queued++;
    linked_list_push_head(connector->task_list, &task->base.entry);
    pthread_mutex_unlock(&connector->lock);

    deref(task);
    pthread_cond_signal(&connector->cond);

    return 0;
}

/* Called when a sender becomes a friend (carrier_accept_friend): deliver the
 * offline messages held for them, on the laundry thread. */
int express_enqueue_hold_release(ExpressConnector *connector)
{
    assert(connector);
    return enqueue_hold_release_tasklet(connector);
}

/*
 * The application's answer for an offline message handed out with `item`
 * (store_hand_out). Taken: it is stored (or final), the copy on disk goes.
 * Not taken: it stays and is handed out again by a later release. When the
 * application has answered for everything handed out and some never handed
 * out are waiting (a release stops at EXP_RELEASE_MAX_BYTES), the next
 * release is queued. Any thread.
 */
void express_offline_message_done(ExpressConnector *connector, const char *item, bool taken)
{
    ExpStore *st;
    ExpHeldItem *it;
    linked_list_iterator_t iter;
    ExpHeldItem *cur;
    int queued = 0, waiting = 0;

    if (!connector || !item || strlen(item) < 3 || item[1] != '/')
        return;

    pthread_mutex_lock(&connector->store_lock);
    st = item[0] == connector->inbox.tag ? &connector->inbox :
         item[0] == connector->hold.tag ? &connector->hold :
         item[0] == connector->requests.tag ? &connector->requests : NULL;
    it = st ? store_find(st, item + 2, NULL, 0, 0) : NULL;
    if (!it) {
        // another core on the same data location answered first, or a
        // second copy of it: nothing to keep
        vlogD("Express: answer for %s, which is not indexed here", item);
        pthread_mutex_unlock(&connector->store_lock);
        return;
    }

    it->queued = 0;
    if (taken) {
        connector->taken++;
        store_drop(connector, st, it, "taken by the application");
    } else {
        uint64_t wait;
        uint64_t now = now_seconds();
        connector->refused++;
        it->refused++;
        if (!it->first_refused_at)
            it->first_refused_at = now;
        // an answer: the hand-outs before it were answered, the run of
        // unanswered ones (see store_scan) starts again
        if (it->refused < it->handed)
            it->refused = it->handed;
        it->answered = it->refused;
        wait = refused_backoff(it->refused);
        it->next_try = now + wait;
        store_write_ext(connector, st, it);
        vlogW("Express: the application did not keep the message from %s ts=%" PRIu64
              " (%u time(s)); kept, handed out again in %" PRIu64 " s or later",
              it->from, it->timestamp, it->refused, wait);
    }

    // Waiting: items not with the application that a release would hand
    // out now: never refused, or refused and past their backoff. Each one a
    // release hands out is either taken or refused again, and a refusal
    // puts it into the future, so this never spins.
    {
        ExpStore *both[2] = { &connector->inbox, &connector->requests };
        uint64_t now = now_seconds();
        int i;
        for (i = 0; i < 2; i++) {
            linked_list_iterate(both[i]->items, &iter);
            while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
                if (cur->queued)
                    queued++;
                else if (!cur->refused || item_next_try(cur, now) <= now)
                    waiting++;
                deref(cur);
            }
        }
    }
    pthread_mutex_unlock(&connector->store_lock);

    if (!queued && waiting && !connector_stopping(connector))
        enqueue_hold_release_tasklet(connector);
}

static void format_ts(char *buf, size_t len, uint64_t seconds)
{
    time_t t = (time_t)seconds;
    struct tm tm;

    if (!seconds || !gmtime_r(&t, &tm)) {
        snprintf(buf, len, "never");
        return;
    }
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static void append_store_problems(char *buf, size_t len, size_t *off, const ExpStore *st);

/* A few lines for diagnostics: per node, the watermark (newest Express
 * timestamp acknowledged, in microseconds) and the last good pull; then the
 * inbox, the friend requests and the hold, with any write failure (nothing
 * of that kind is acknowledged while it lasts). Any thread. Returns the
 * length written (the text is cut at len - 1), or < 0. */
#define EXP_STATUS_APPEND(buf, len, off, ...) do { \
        if (*(off) + 1 < (len)) { \
            int n_ = snprintf((buf) + *(off), (len) - *(off), __VA_ARGS__); \
            if (n_ > 0) \
                *(off) += ((size_t)n_ < (len) - *(off) ? (size_t)n_ : (len) - *(off) - 1); \
        } \
    } while (0)

static void append_store_problems(char *buf, size_t len, size_t *off, const ExpStore *st)
{
    if (st->write_errno) {
        char when[32];
        format_ts(when, sizeof(when), st->write_error_at);
        EXP_STATUS_APPEND(buf, len, off, "ERROR: the %s can not be written (%s, since %s): nothing new is acknowledged\n",
                          st->label, strerror(st->write_errno), when);
    }
    if (st->quarantined)
        EXP_STATUS_APPEND(buf, len, off, "%u %s file(s) set aside as *.bad\n", st->quarantined, st->label);
    if (st->poisoned)
        EXP_STATUS_APPEND(buf, len, off, "ERROR: %u %s message(s) set aside after %d hand-outs never answered "
                          "(the app may crash on them): kept as *.bad\n",
                          st->poisoned, st->label, EXP_POISON_HANDOUTS);
}

int express_get_status(ExpressConnector *connector, char *buf, size_t len)
{
    size_t off = 0;
    int idx, inbox_queued = 0, inbox_refused = 0;
    linked_list_iterator_t iter;
    ExpHeldItem *cur;

    if (!connector || !buf || len == 0)
        return -1;
    buf[0] = '\0';

    for (idx = 0; idx < connector->express_nodes_size; idx++) {
        ExpNode *node = &connector->express_nodes[idx];
        char wm[32], pulled[32];
        uint64_t last_ts, last_pull, pending;
        unsigned fails;

        pthread_mutex_lock(&connector->lock);   // the laundry thread writes these under it
        last_ts = node->last_timestamp;
        last_pull = node->last_pull_at;
        pending = node->pending_del;
        fails = node->consecutive_fails;
        pthread_mutex_unlock(&connector->lock);

        format_ts(wm, sizeof(wm), last_ts / 1000000);
        format_ts(pulled, sizeof(pulled), last_pull);
        EXP_STATUS_APPEND(buf, len, &off,
               "node %s:%u watermark %" PRIu64 " (%s), last pull %s, delete owed %s, failures in a row %u\n",
               node->ipv4, (unsigned)node->port, last_ts, wm, pulled,
               pending ? "yes" : "no", fails);
    }

    pthread_mutex_lock(&connector->store_lock);
    linked_list_iterate(connector->inbox.items, &iter);
    while (linked_list_iterator_next(&iter, (void **)&cur) == 1) {
        if (cur->queued)
            inbox_queued++;
        if (cur->refused)
            inbox_refused++;
        deref(cur);
    }
    EXP_STATUS_APPEND(buf, len, &off, "inbox %d message(s), %zu bytes (%d with the app now, %d refused before); "
           "since start %u handed out, %u taken, %u refused\n",
           connector->inbox.count, connector->inbox.bytes, inbox_queued, inbox_refused,
           connector->delivered, connector->taken, connector->refused);
    append_store_problems(buf, len, &off, &connector->inbox);
    EXP_STATUS_APPEND(buf, len, &off, "friend requests waiting %d\n", connector->requests.count);
    append_store_problems(buf, len, &off, &connector->requests);
    EXP_STATUS_APPEND(buf, len, &off, "held for non-friends %d message(s), %zu bytes\n",
           connector->hold.count, connector->hold.bytes);
    append_store_problems(buf, len, &off, &connector->hold);
    pthread_mutex_unlock(&connector->store_lock);

    return (int)off;
}
