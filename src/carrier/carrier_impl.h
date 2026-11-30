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

#ifndef __CARRIER_IMPL_H__
#define __CARRIER_IMPL_H__

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include <stdlib.h>
#include <crystal.h>

#include "carrier.h"

#ifdef __cplusplus
extern "C" {
#endif

#include "dht.h"
#include "dht_callbacks.h"

#include "express.h"
#include "carrier_extension.h"
#include "carrier_impl.h"

#define BOOTSTRAP_DEFAULT_PORT 33445

typedef struct DHT {
    uint8_t padding[32];  // reserved for DHT.
} DHT;

typedef struct BootstrapNodeBuf {
    char *ipv4;
    char *ipv6;
    uint16_t port;
    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
} BootstrapNodeBuf;

typedef struct ExpressNodeBuf {
    char *ipv4;
    uint16_t port;
    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
} ExpressNodeBuf;

typedef struct Preferences {
    char *data_location;
    bool udp_enabled;

    size_t bootstrap_size;
    BootstrapNodeBuf *bootstrap_nodes;

    size_t express_size;
    ExpressNodeBuf *express_nodes;
} Preferences;

/* The requester's avatar from the last friend requests seen (friendreq
 * gender + avatar_url, 2026-11-01), so an app can show it on the pending
 * request before anyone accepts. A small ring; see
 * carrier_get_friend_request_profile_ext(). */
typedef struct FriendRequestExt {
    char userid[CARRIER_MAX_ID_LEN + 1];
    char gender[CARRIER_MAX_GENDER_LEN + 1];
    char avatar_url[CARRIER_MAX_AVATAR_URL_LEN + 1];
} FriendRequestExt;

typedef struct EventBase EventBase;
struct EventBase {
    void (*handle)(EventBase *, Carrier *);
    linked_list_entry_t le;
};

typedef struct FriendEvent {
    EventBase base;
    CarrierFriendInfo fi;
} FriendEvent;

typedef struct OfflineEvent {
    EventBase base;
    char from [CARRIER_MAX_ADDRESS_LEN + 1];
    int64_t timestamp;
    size_t length;
    uint8_t data[0];
} OfflineEvent;

typedef struct MsgidEvent {
    EventBase base;
    char friendid[CARRIER_MAX_ADDRESS_LEN + 1];
    uint32_t msgid;
    int errcode;
} MsgidEvent;

/*
typedef enum MsgCh {
    MSGCH_DHT = 1,
    MSGCH_EXPRESS = 2,
} MsgCh;
*/

/* Message requests: per-sender count of offline messages from non-friends
 * handed to the application (see carrier_set_nonfriend_message_callback).
 * Touched by the Express laundry thread only. */
#define CARRIER_NONFRIEND_QUOTA_SLOTS           256
#define CARRIER_NONFRIEND_QUOTA_WINDOW          (24 * 60 * 60)

typedef struct NonFriendQuota {
    char userid[CARRIER_MAX_ID_LEN + 1];
    int64_t window_start;   /* time() of the first message counted */
    uint32_t count;
} NonFriendQuota;

struct Carrier {
    DHT dht;

    Preferences pref;

    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
    uint8_t address[DHT_ADDRESS_SIZE];
    char base58_addr[CARRIER_MAX_ADDRESS_LEN + 1];

    CarrierUserInfo me;
    CarrierClientInfo me_client;
    CarrierProfileExt me_ext;
    CarrierPresenceStatus presence_status;
    CarrierConnectionStatus connection_status;
    bool is_ready;

    CarrierCallbacks callbacks;
    CarrierGroupCallbacks group_callbacks;
    void *context;

    DHTCallbacks dht_callbacks;

    linked_list_t *friend_events; // for friend_added/removed.

    CarrierNonFriendMessageCallback *nonfriend_message;
    NonFriendQuota nonfriend_quota[CARRIER_NONFRIEND_QUOTA_SLOTS];
    linked_hashtable_t *friends;

    ExpressConnector *connector;
    uint32_t offmsgid;
    struct timeval express_expiretime;
    struct timeval unconfirmed_expiretime;

    /* A friend's userinfo changed since carrier.data was last written; it is
     * written again at persist_expiretime (see schedule_persistence). */
    volatile int persist_dirty;
    struct timeval persist_expiretime;

    linked_hashtable_t *tcallbacks;
    linked_hashtable_t *thistory;

    linked_hashtable_t *tassembly_ireqs;
    linked_hashtable_t *tassembly_irsps;

    linked_hashtable_t *bulkmsgs;
    linked_hashtable_t *unconfirmed;

    linked_hashtable_t *exts;
    pthread_t main_thread;

    pthread_mutex_t freq_ext_lock;
    FriendRequestExt freq_ext[CARRIER_FRIEND_REQUEST_EXT_SLOTS];
    int freq_ext_next;

    /* Network recovery, see do_network_recovery() in carrier.c. Times are
     * CLOCK_MONOTONIC milliseconds. */
    bool net_connected;
    uint64_t net_down_since;
    uint64_t net_last_recovery;
    uint64_t net_recovery_wait;
    int net_changed;    /* set by carrier_network_changed(), any thread */

    pthread_mutex_t network_suspend_lock;
    pthread_cond_t network_resume;
    bool network_suspended;

    int running;
    int quit;
};

typedef struct ExtensionHolder {
    char name[CARRIER_MAX_EXTENSION_NAME_LEN+1];
    CarrierCallbacks callbacks;
    ExtensionAPIs apis;
    CarrierExtension *ext;
    linked_hash_entry_t he;
} ExtensionHolder;

CARRIER_API
int carrier_leave_all_groups(Carrier *w);

/* Internal (not exported): the friend-request entry point shared by the DHT
 * hook and the Express offline path. tests/unit/friendreq_test drives it. */
void carrier_notify_friend_request(const uint8_t *public_key, const uint8_t *greeting,
                                   size_t length, void *context);

/* Internal: message requests, called by the Express pull (laundry thread).
 * _take: true if the application set a nonfriend_message callback and this
 * sender is within CARRIER_NONFRIEND_MESSAGES_PER_DAY (counts it). _notify:
 * queue the decrypted packet for the callback on the carrier thread. */
bool carrier_nonfriend_message_take(Carrier *w, const char *from);
void carrier_notify_offmsg_nonfriend(Carrier *w, const char *from,
                                     const uint8_t *msg, size_t len,
                                     uint64_t timestamp);


static inline
CarrierConnectionStatus connection_status(bool connected)
{
    return connected ? CarrierConnectionStatus_Connected :
                       CarrierConnectionStatus_Disconnected;
}

static inline
void gettimeofday_elapsed(struct timeval *tm, int elapsed)
{
    struct timeval interval;

    interval.tv_sec  = elapsed;
    interval.tv_usec = 0;

    gettimeofday(tm, NULL);
    timeradd(tm, &interval, tm);
}

#ifdef __cplusplus
}
#endif

#endif /* __CARRIER_IMPL_H__ */
