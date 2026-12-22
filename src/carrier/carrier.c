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

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <stdarg.h>
#include <limits.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/syslimits.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_ALLOCA_H
#include <alloca.h>
#endif
#ifdef HAVE_MALLOC_H
#include <malloc.h>
#endif
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif
#ifdef HAVE_IO_H
#include <io.h>
#endif
#ifdef HAVE_WINSOCK2_H
#include <winsock2.h>
#endif
#include <inttypes.h>
#include <sodium.h>

#include <crystal.h>

#if !(defined(_WIN32) || defined(_WIN64))
#define O_BINARY 0
#endif

#include "version.h"
#include "carrier.h"
#include "carrier_error.h"
#include "carrier_impl.h"
#include "carrier_extension.h"

#include "hashtable_friends.h"
#include "hashtable_transacted_callbacks.h"
#include "hashtable_transacted_history.h"
#include "hashtable_transacted_assembly.h"
#include "hashtable_unconfirmed_msgs.h"
#include "hashtable_bulkmsgs.h"
#include "hashtable_extensions.h"

#include "packet.h"
#include "dht.h"
#include "express.h"
#include "mailbox.h"
#include "xeddsa.h"
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#define TASSEMBLY_TIMEOUT               (60) //60s.

/* it would conduct to pull offline messages at the regular interval
 * of 5 minutes except that connection status of at least one friend
 * changes, which would conduct at interval of 2 minutes only for
 * that moment.
 */
#define PULLMSG_REGULAR_INTERVAL (5 * 60) //5m
#define PULLMSG_INSTANT_INTERVAL (2 * 60) //2m

// Carrier invite request/response data transmission unit length.
#define INVITE_DATA_UNIT                (1280)

#define DHT_MSG_EXPIRE_TIME               (60) //60s.

const char* carrier_get_version(void)
{
    return carrier_version;
}

static bool is_valid_key(const char *key)
{
    char result[DHT_PUBLIC_KEY_SIZE];
    ssize_t len;

    /* An id is copied into char[CARRIER_MAX_ID_LEN + 1] all over. */
    if (strnlen(key, CARRIER_MAX_ID_LEN + 1) > CARRIER_MAX_ID_LEN)
        return false;

    len = base58_decode(key, strlen(key), result, sizeof(result));
    return len == DHT_PUBLIC_KEY_SIZE;
}

bool carrier_id_is_valid(const char *id)
{
    if (!id || !*id) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return false;
    }

    return is_valid_key(id);
}

static uint16_t address_checksum(const uint8_t *address, uint32_t len)
{
    uint8_t checksum[2] = {0};
    uint16_t check;
    uint32_t i;

    for (i = 0; i < len; ++i)
        checksum[i % 2] ^= address[i];

    memcpy(&check, checksum, sizeof(check));
    return check;
}

static bool is_valid_address(const char *address)
{
    uint8_t addr[DHT_ADDRESS_SIZE];
    uint16_t check, checksum;
    ssize_t len;

    if (strnlen(address, CARRIER_MAX_ADDRESS_LEN + 1) > CARRIER_MAX_ADDRESS_LEN)
        return false;

    len = base58_decode(address, strlen(address), addr, sizeof(addr));
    if (len != DHT_ADDRESS_SIZE)
        return false;

    memcpy(&check, addr + DHT_PUBLIC_KEY_SIZE + sizeof(uint32_t), sizeof(check));
    checksum = address_checksum(addr, DHT_ADDRESS_SIZE - sizeof(checksum));

    return checksum == check;
}

bool carrier_address_is_valid(const char *address)
{
    if (!address || !*address) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return false;
    }

    return is_valid_address(address);
}

char *carrier_get_id_by_address(const char *address, char *userid, size_t len)
{
    uint8_t addr[DHT_ADDRESS_SIZE];
    ssize_t addr_len;
    char *ret_userid;
    size_t userid_len = CARRIER_MAX_ID_LEN + 1;

    if (!address || !userid || len <= CARRIER_MAX_ID_LEN ||
        strnlen(address, CARRIER_MAX_ADDRESS_LEN + 1) > CARRIER_MAX_ADDRESS_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    addr_len = base58_decode(address, strlen(address), addr, sizeof(addr));
    if (addr_len != DHT_ADDRESS_SIZE) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    memset(userid, 0, len);
    ret_userid = base58_encode(addr, DHT_PUBLIC_KEY_SIZE, userid, &userid_len);
    if (ret_userid == NULL) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    return ret_userid;
}

void carrier_log_init(CarrierLogLevel level, const char *log_file,
                  void (*log_printer)(const char *format, va_list args))
{
#if !defined(__ANDROID__)
    vlog_init(level, log_file, log_printer);
#endif
}

static
int get_friend_number(Carrier *w, const char *friendid, uint32_t *friend_number)
{
    uint8_t pk[DHT_PUBLIC_KEY_SIZE];
    ssize_t len;
    int rc;

    assert(w);
    assert(friendid);
    assert(friend_number);

    len = base58_decode(friendid, strlen(friendid), pk, sizeof(pk));
    if (len != DHT_PUBLIC_KEY_SIZE) {
        vlogE("Carrier: friendid %s is not base58-encoded string", friendid);
        return CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS);
    }

    rc = dht_get_friend_number(&w->dht, pk, friend_number);
    if (rc < 0) {
        //vlogE("Carrier: friendid %s is not friend yet.", friendid);
        return CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST);
    }

    return rc;
}

static const char *default_platform(void)
{
#if defined(__ANDROID__)
    return "android";
#elif defined(__APPLE__)
#if TARGET_OS_IPHONE
    return "ios";
#else
    return "darwin";
#endif
#elif defined(_WIN32)
    return "win32";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

/* AgentNet: client metadata + profile extension on an outgoing userinfo. */
/* What goes on the wire: the app's version, at least the SDK's; and 3
 * (mailbox permits, held by the SDK) when the app answers text ACKs (2). */
static int advertised_proto_version(Carrier *w)
{
    int v = w->me_client.proto_version;

    if (v < CARRIER_AGENTNET_PROTO_VERSION)
        v = CARRIER_AGENTNET_PROTO_VERSION;
    if (v >= CARRIER_AGENTNET_PROTO_VERSION_APP_ACK && v < CARRIER_AGENTNET_PROTO_VERSION_MAILBOX)
        v = CARRIER_AGENTNET_PROTO_VERSION_MAILBOX;
    return v;
}

static void apply_self_ext_to_packet(Carrier *w, Packet *cp)
{
    packet_set_proto_version(cp, advertised_proto_version(w));
    packet_set_platform(cp, *w->me_client.platform ? w->me_client.platform
                                                   : default_platform());
    packet_set_os_version(cp, w->me_client.os_version);
    packet_set_app_version(cp, w->me_client.app_version);
    packet_set_avatar_url(cp, w->me_ext.avatar_url);
    packet_set_url(cp, w->me_ext.url);
    packet_set_ens(cp, w->me_ext.ens);
    packet_set_extra(cp, w->me_ext.extra);
}

/* Encode w->me (+ client metadata + profile extension) and hand it to the
 * DHT as our status message. Returns 0 or a carrier error code. */
static int publish_self_desc(Carrier *w)
{
    Packet *cp;
    uint8_t *data;
    size_t data_len;

    assert(w);

    cp = packet_create(PACKET_TYPE_USERINFO, NULL);
    if (!cp)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    packet_set_has_avatar(cp, !!w->me.has_avatar);
    packet_set_name(cp, w->me.name);
    packet_set_descr(cp, w->me.description);
    packet_set_gender(cp, w->me.gender);
    packet_set_phone(cp, w->me.phone);
    packet_set_email(cp, w->me.email);
    packet_set_region(cp, w->me.region);
    apply_self_ext_to_packet(w, cp);

    data = packet_encode(cp, &data_len);
    packet_free(cp);
    if (!data)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    if (data_len > CARRIER_MAX_USERINFO_PACKET_LEN) {
        vlogE("Carrier: userinfo is %zu bytes, over the %d-byte status message limit",
              data_len, CARRIER_MAX_USERINFO_PACKET_LEN);
        free(data);
        return CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS);
    }

    dht_self_set_desc(&w->dht, data, data_len);
    free(data);
    return 0;
}

/* Copy a peer-supplied string into a fixed array, truncated to fit (at a
 * UTF-8 character boundary). A peer's profile or friend request is not
 * trusted to respect the length limits: one over-long field used to abort
 * the whole process in strcpy (fortify), and because the friend's userinfo
 * is persisted, it then aborted again on every start (2026-11-24). */
static void copy_peer_str(char *dst, size_t dst_size, const char *src)
{
    size_t n;

    if (!dst_size)
        return;
    if (!src)
        src = "";
    n = strlen(src);
    if (n >= dst_size) {
        n = dst_size - 1;
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80)
            n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Copy one fixed-size string field of a struct the application handed in.
 * A language binding may have copied a longer string into the field, so it
 * can arrive without a terminator: read it with a bound, and truncate like
 * copy_peer_str. Returns true when the value did not fit. */
static bool copy_fixed_field(char *dst, size_t dst_size,
                             const char *src, size_t src_size)
{
    size_t n = strnlen(src, src_size);
    bool cut = (n >= dst_size);

    if (cut) {
        n = dst_size - 1;
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80)
            n--;
    }
    memcpy(dst, src, n);
    memset(dst + n, 0, dst_size - n);
    return cut;
}

/* True when a fixed-size string field holds a terminated string. */
#define FIELD_TERMINATED(field) (memchr((field), 0, sizeof(field)) != NULL)

/* Compare against what copy_peer_str would store, so a truncated field does
 * not count as "changed" on every userinfo packet. */
static bool peer_str_differs(const char *cur, size_t dst_size, const char *src)
{
    char tmp[1024];

    if (dst_size > sizeof(tmp))
        return strcmp(cur, src) != 0;
    copy_peer_str(tmp, dst_size, src);
    return strcmp(cur, tmp) != 0;
}

#define COPY_PEER_FIELD(field, src)                                      \
    do {                                                                 \
        if (peer_str_differs(info->field, sizeof(info->field), (src))) { \
            copy_peer_str(info->field, sizeof(info->field), (src));      \
            did_changed = true;                                          \
        }                                                                \
    } while (0)

static void fill_empty_user_descr(Carrier *w)
{
    int rc = publish_self_desc(w);
    if (rc < 0)
        vlogE("Carrier: Encode user desc to packet error (%x)", rc);
}

static
int unpack_user_descr(const uint8_t *desc, size_t desc_len, CarrierUserInfo *info,
                     bool *changed, CarrierClientInfo *client, CarrierProfileExt *ext)
{
    Packet *cp;
    const char *name;
    const char *descr;
    const char *gender;
    const char *phone;
    const char *email;
    const char *region;
    bool has_avatar;
    bool did_changed = false;

    assert(desc);
    assert(desc_len > 0);
    assert(info);

    cp = packet_decode(desc, desc_len);
    if (!cp)
        return -1;

    if (packet_get_type(cp) != PACKET_TYPE_USERINFO) {
        packet_free(cp);
        vlogE("Carrier: Unkown userinfo type (%d).", packet_get_type(cp));
        return -1;
    }

    has_avatar = packet_get_has_avatar(cp);

    name   = packet_get_name(cp)   ? packet_get_name(cp)  : "";
    descr  = packet_get_descr(cp)  ? packet_get_descr(cp) : "";
    gender = packet_get_gender(cp) ? packet_get_gender(cp) : "";
    phone  = packet_get_phone(cp)  ? packet_get_phone(cp) : "";
    email  = packet_get_email(cp)  ? packet_get_email(cp) : "";
    region = packet_get_region(cp) ? packet_get_region(cp) : "";

    COPY_PEER_FIELD(name, name);

    COPY_PEER_FIELD(description, descr);

    COPY_PEER_FIELD(gender, gender);

    COPY_PEER_FIELD(phone, phone);

    COPY_PEER_FIELD(email, email);

    COPY_PEER_FIELD(region, region);

    if (info->has_avatar != has_avatar) {
        info->has_avatar = has_avatar;
        did_changed = true;
    }

    /* AgentNet fields. Absent on a legacy peer -> defaults (0 / empty). */
#define TAKE_STR(dst, getter)                                            \
    do {                                                                 \
        const char *v_ = getter(cp) ? getter(cp) : "";                   \
        if (strncmp(dst, v_, sizeof(dst) - 1)) {                         \
            strncpy(dst, v_, sizeof(dst) - 1);                           \
            dst[sizeof(dst) - 1] = '\0';                                 \
            did_changed = true;                                          \
        }                                                                \
    } while (0)
    if (client) {
        uint32_t v = packet_get_proto_version(cp);
        if (client->proto_version != v) {
            client->proto_version = v;
            did_changed = true;
        }
        TAKE_STR(client->platform, packet_get_platform);
        TAKE_STR(client->os_version, packet_get_os_version);
        TAKE_STR(client->app_version, packet_get_app_version);
    }
    if (ext) {
        TAKE_STR(ext->avatar_url, packet_get_avatar_url);
        TAKE_STR(ext->url, packet_get_url);
        TAKE_STR(ext->ens, packet_get_ens);
        TAKE_STR(ext->extra, packet_get_extra);
    }
#undef TAKE_STR
#undef COPY_PEER_FIELD

    packet_free(cp);

    if (changed)
        *changed = did_changed;

    return 0;
}

static CarrierPresenceStatus normalize_presence_status(int user_status)
{
    if (user_status <= CarrierPresenceStatus_None)
        return CarrierPresenceStatus_None;
    if (user_status >= CarrierPresenceStatus_Busy)
        return CarrierPresenceStatus_Busy;

    return (CarrierPresenceStatus)user_status;
}

static void get_self_info_cb(const uint8_t *address, const uint8_t *public_key,
                             int user_status,
                             const uint8_t *desc, size_t desc_len,
                             void *context)
{
    Carrier *w = (Carrier *)context;
    CarrierUserInfo *ui = &w->me;
    size_t text_len;
    char dht_name[CARRIER_MAX_USER_NAME_LEN + 1];
    int name_len;

    memcpy(w->address, address, DHT_ADDRESS_SIZE);
    memcpy(w->public_key, public_key, DHT_PUBLIC_KEY_SIZE);

    text_len = sizeof(w->base58_addr);
    base58_encode(address, DHT_ADDRESS_SIZE, w->base58_addr, &text_len);
    text_len = sizeof(ui->userid);
    base58_encode(public_key, DHT_PUBLIC_KEY_SIZE, ui->userid, &text_len);

    w->presence_status = normalize_presence_status(user_status);

    if (desc_len > 0)
        unpack_user_descr(desc, desc_len, ui, NULL, &w->me_client, &w->me_ext);

    /* Always advertise this build's protocol version and platform, whatever
     * an older build stored. */
    if (desc_len == 0 ||
        w->me_client.proto_version < CARRIER_AGENTNET_PROTO_VERSION ||
        !*w->me_client.platform) {
        if (w->me_client.proto_version < CARRIER_AGENTNET_PROTO_VERSION)
            w->me_client.proto_version = CARRIER_AGENTNET_PROTO_VERSION;
        if (!*w->me_client.platform)
            strncpy(w->me_client.platform, default_platform(),
                    sizeof(w->me_client.platform) - 1);
        fill_empty_user_descr(w);
    }

    name_len = dht_self_get_name(&w->dht, (uint8_t *)dht_name,
                                 sizeof(dht_name));
    if (name_len < 0)
        return;

    if ((name_len <= 1 && !*w->me.name) ||
        (name_len > 1 && !strcmp(dht_name, w->me.name)))
        return;

    dht_self_set_name(&w->dht, (uint8_t *)w->me.name, strlen(w->me.name) + 1);
}

static bool friends_iterate_cb(uint32_t friend_number,
                               const uint8_t *public_key,
                               int user_status,
                               const uint8_t *descr, size_t descr_len,
                               void *context)
{
    Carrier  *w = (Carrier *)context;
    FriendInfo  *fi;
    CarrierUserInfo *ui;
    size_t _len = sizeof(ui->userid);
    int rc;

    assert(friend_number != UINT32_MAX);

    fi = (FriendInfo *)rc_zalloc(sizeof(FriendInfo), NULL);
    if (!fi)
        return false;

    ui = &fi->info.user_info;
    base58_encode(public_key, DHT_PUBLIC_KEY_SIZE, ui->userid, &_len);

    if (descr_len > 0)
        rc = unpack_user_descr(descr, descr_len, ui, NULL, &fi->client, &fi->ext);
    else
        rc = 0;

    if (rc < 0) {
        deref(fi);
        return false;
    }

    fi->info.status = CarrierConnectionStatus_Disconnected;
    fi->info.presence = normalize_presence_status(user_status);
    fi->friend_number = friend_number;

    // Label will be synched later from data file.

    friends_put(w->friends, fi);
    deref(fi);

    return true;
}

static const uint32_t PERSISTENCE_MAGIC = 0x0E0C0D0A;
static const uint32_t PERSISTENCE_REVISION = 2;

static const char *data_filename = "carrier.data";
static const char *old_dhtdata_filename = "dhtdata";
static const char *old_eladata_filename = "eladata";

#define MAX_PERSISTENCE_SECTION_SIZE        (16 * 1024 *1024)

#define ROUND256(s)     (((((s) + 64) >> 8) + 1) << 8)

typedef struct persistence_data {
    size_t dht_savedata_len;
    const uint8_t *dht_savedata;
    size_t extra_savedata_len;
    const uint8_t *extra_savedata;
} persistence_data;

static int convert_old_dhtdata(const char *data_location)
{
    uint8_t *buf;
    uint8_t *pos;
    char *dhtdata_filename;
    char *eladata_filename;
    char *journal_filename;
    char *filename;
    struct stat st;
    uint32_t val;
    int fd;

    size_t dht_data_len;
    size_t extra_data_len;
    size_t total_len;

    assert(data_location);

    dhtdata_filename = (char *)alloca(strlen(data_location) + strlen(old_dhtdata_filename) + 4);
    sprintf(dhtdata_filename, "%s/%s", data_location, old_dhtdata_filename);
    eladata_filename = (char *)alloca(strlen(data_location) + strlen(old_eladata_filename) + 4);
    sprintf(eladata_filename, "%s/%s", data_location, old_eladata_filename);

    if (stat(dhtdata_filename, &st) < 0)
        return CARRIER_SYS_ERROR(errno);

    dht_data_len = st.st_size;

    if (stat(eladata_filename, &st) < 0 ||
            st.st_size < (PUBLIC_KEY_BYTES + sizeof(uint32_t)))
        extra_data_len = 0;
    else
        extra_data_len = (st.st_size - PUBLIC_KEY_BYTES - sizeof(uint32_t));

    total_len = 256 + ROUND256(dht_data_len) + ROUND256(extra_data_len);
    buf = (uint8_t *)calloc(total_len, 1);
    if (!buf)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    pos = buf + 256;

    fd = open(dhtdata_filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
        free(buf);
        return CARRIER_SYS_ERROR(errno);
    }

    if (read(fd, pos, dht_data_len) != dht_data_len) {
        free(buf);
        close(fd);
        return CARRIER_SYS_ERROR(errno);
    }

    close(fd);

    if (extra_data_len) {
        pos += ROUND256(dht_data_len);

        fd = open(eladata_filename, O_RDONLY | O_BINARY);
        if (fd < 0) {
            extra_data_len = 0;
            goto write_data;
        }

        // Skip public key
        lseek(fd, PUBLIC_KEY_BYTES, SEEK_SET);
        // read friends count
        if (read(fd, &val, sizeof(val)) != sizeof(val)) {
            close(fd);
            extra_data_len = 0;
            goto write_data;
        }

        if (val > 0) {
            if (read(fd, pos, extra_data_len) != extra_data_len) {
                close(fd);
                memset(pos, 0, extra_data_len);
                extra_data_len = 0;
                goto write_data;
            }

            uint8_t *rptr = pos;
            uint8_t *wptr = pos;
            uint32_t i;

            for (i = 0; i < val; i++) {
                uint32_t id = *(uint32_t *)rptr;
                rptr += sizeof(uint32_t);
                size_t label_len = strlen((const char *)rptr);
                if (label_len == 0) {
                    rptr++;
                    continue;
                }

                id = htonl(id);
                memcpy(wptr, &id, sizeof(id));
                wptr += sizeof(uint32_t);
                memmove(wptr, rptr, label_len + 1);
                wptr += (label_len + 1);
                rptr += (label_len + 1);
            }

            extra_data_len = wptr - pos;
            memset(wptr, 0, rptr - wptr);
        }

        close(fd);
    }

write_data:

    total_len = 256 + ROUND256(dht_data_len) + ROUND256(extra_data_len);

    pos = buf;
    val = htonl(PERSISTENCE_MAGIC);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl(PERSISTENCE_REVISION);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl((uint32_t)dht_data_len);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl((uint32_t)extra_data_len);
    memcpy(pos, &val, sizeof(uint32_t));

    pos = buf + 256;
    sha256(pos, total_len - 256, buf + (sizeof(uint32_t) * 4), SHA256_BYTES);

    filename = (char *)alloca(strlen(data_location) + strlen(data_filename) + 4);
    sprintf(filename, "%s/%s", data_location, data_filename);
    journal_filename = (char *)alloca(strlen(data_location) + strlen(data_filename) + 16);
    sprintf(journal_filename, "%s/%s.journal", data_location, data_filename);

    fd = open(journal_filename, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        free(buf);
        return CARRIER_SYS_ERROR(errno);
    }

    if (write(fd, buf, total_len) != total_len) {
        close(fd);
        remove(journal_filename);
        return CARRIER_SYS_ERROR(errno);
    }

    if (fsync(fd) < 0) {
        close(fd);
        remove(journal_filename);
        return CARRIER_SYS_ERROR(errno);
    }

    close(fd);
    free(buf);

    remove(dhtdata_filename);
    remove(eladata_filename);
    remove(filename);
    rename(journal_filename, filename);

    return 0;
}

#define DATA_LOADED (0)
#define NO_DATA_LOADED (-1)
#define DATA_LOAD_FAILED (-2)
static int _load_persistence_data_i(const char *filename, persistence_data *data)
{
    struct stat st;
    uint32_t val;
    size_t dht_data_len;
    size_t extra_data_len;
    unsigned char p_sum[SHA256_BYTES];
    unsigned char c_sum[SHA256_BYTES];
    int fd;
    uint8_t *buf;

    assert(!access(filename, R_OK | W_OK));

    fd = open(filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
        vlogE("Loading persistence data failed, cannot open file.");
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        return DATA_LOAD_FAILED;
    }

    if (fstat(fd, &st) < 0) {
        vlogW("Load persistence data failed, stat files error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }

    if (st.st_size < 256) {
        vlogW("Load persistence data failed, corrupt file.");
        close(fd);
        return NO_DATA_LOADED;
    }

    if (read(fd, (void *)&val, sizeof(val)) != sizeof(val)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }
    val = ntohl(val);
    if (val != PERSISTENCE_MAGIC) {
        vlogW("Load persistence data failed, corrupt file.");
        close(fd);
        return NO_DATA_LOADED;
    }

    if (read(fd, (void *)&val, sizeof(val)) != sizeof(val)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }
    val = ntohl(val);
    if (val != PERSISTENCE_REVISION) {
        vlogW("Load persistence data failed, unsupported date file version.");
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_BAD_PERSISTENT_DATA));
        close(fd);
        return DATA_LOAD_FAILED;
    }

    if (read(fd, (void *)&val, sizeof(val)) != sizeof(val)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }
    dht_data_len = ntohl(val);
    if (dht_data_len > MAX_PERSISTENCE_SECTION_SIZE) {
        vlogW("Load persistence data failed, corrupt file.");
        close(fd);
        return NO_DATA_LOADED;
    }

    if (read(fd, (void *)&val, sizeof(val)) != sizeof(val)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }
    extra_data_len = ntohl(val);
    if (extra_data_len > MAX_PERSISTENCE_SECTION_SIZE) {
        vlogW("Load persistence data failed, corrupt file.");
        close(fd);
        return NO_DATA_LOADED;
    }

    if (st.st_size != 256 + ROUND256(dht_data_len) + ROUND256(extra_data_len)) {
        vlogW("Load persistence data failed, corrupt file.");
        close(fd);
        return NO_DATA_LOADED;
    }

    if (read(fd, p_sum, sizeof(p_sum)) != sizeof(p_sum)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        return DATA_LOAD_FAILED;
    }

    buf = (uint8_t *)malloc(st.st_size - 256);
    if (!buf) {
        vlogW("Load persistence data failed, out of memory.");
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        close(fd);
        return DATA_LOAD_FAILED;
    }

    lseek(fd, 256, SEEK_SET);
    if (read(fd, buf, st.st_size - 256) != (st.st_size - 256)) {
        vlogW("Load persistence data failed, read error(%d).", errno);
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        close(fd);
        free(buf);
        return DATA_LOAD_FAILED;
    }

    close(fd);
    sha256(buf, st.st_size - 256, c_sum, sizeof(c_sum));
    if (memcmp(p_sum, c_sum, SHA256_BYTES) != 0) {
        vlogW("Load persistence data failed, corrupt file.");
        free(buf);
        return NO_DATA_LOADED;
    }

    data->dht_savedata_len = dht_data_len;
    data->dht_savedata = (const uint8_t *)buf;
    data->extra_savedata_len = extra_data_len;
    data->extra_savedata = (const uint8_t *)buf + ROUND256(dht_data_len);

    return DATA_LOADED;
}

static int load_persistence_data(const char *data_location, persistence_data *data)
{
    char *journal_fname;
    char *data_fname;
    char *dht_fname;
    bool journal_exists;
    bool data_exists;
    bool dht_exists;
    int rc;

    assert(data_location);
    assert(data);

    if (access(data_location, R_OK | W_OK | X_OK) && errno != ENOENT) {
        vlogE("Failed to access data location.");
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        return DATA_LOAD_FAILED;
    }

    journal_fname = (char *)alloca(strlen(data_location) + strlen(data_filename) + 16);
    sprintf(journal_fname, "%s/%s.journal", data_location, data_filename);
    rc = access(journal_fname, R_OK | W_OK);
    if (rc < 0 && errno != ENOENT) {
        vlogE("Failed to access data journal.");
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        return DATA_LOAD_FAILED;
    }
    journal_exists = !rc ? true : false;

    data_fname = (char *)alloca(strlen(data_location) + strlen(data_filename) + 16);
    sprintf(data_fname, "%s/%s", data_location, data_filename);
    rc = access(data_fname, R_OK | W_OK);
    if (rc < 0 && errno != ENOENT) {
        vlogE("Failed to access data file.");
        carrier_set_error(CARRIER_SYS_ERROR(errno));
        return DATA_LOAD_FAILED;
    }
    data_exists = !rc ? true : false;

    dht_fname = (char *)alloca(strlen(data_location) + strlen(data_filename) + 16);
    sprintf(dht_fname, "%s/%s", data_location, old_dhtdata_filename);
    dht_exists = !access(dht_fname, R_OK | W_OK) ? true : false;

    // Load from journal file first.
    if (!journal_exists)
        goto load_from_data_file;

    vlogD("Try to loading persistence data from: %s.", journal_fname);

    rc = _load_persistence_data_i(journal_fname, data);
    if (rc == NO_DATA_LOADED)
        goto load_from_data_file;
    else if (rc == DATA_LOAD_FAILED)
        return DATA_LOAD_FAILED;

    remove(data_fname);
    rename(journal_fname, data_fname);

    return DATA_LOADED;

load_from_data_file:
    if (!data_exists && dht_exists) {
        vlogT("Try convert old persistence data...");
        if (convert_old_dhtdata(data_location) < 0) {
            vlogE("Convert old persistence data failed.");
            return NO_DATA_LOADED;
        }

        vlogT("Convert old persistence data to current version.");
    } else if (!data_exists)
        return NO_DATA_LOADED;

    vlogD("Try to loading persistence data from: %s.", data_fname);
    return _load_persistence_data_i(data_fname, data);
}

static void apply_extra_data(Carrier *w, const uint8_t *extra_savedata, size_t extra_savedata_len)
{
    const uint8_t *pos = extra_savedata;

    while (extra_savedata_len > 0) {
        uint32_t friend_number;
        char *label;
        size_t label_len;
        FriendInfo *fi;

        friend_number = ntohl(*(uint32_t *)pos);
        pos += sizeof(uint32_t);
        label = (char *)pos;
        label_len = strlen(label);
        pos += label_len + 1;

        if (label_len == 0)
            break;

        fi = friends_get(w->friends, friend_number);
        if (fi) {
            copy_peer_str(fi->info.label, sizeof(fi->info.label), label);
            deref(fi);
        }

        extra_savedata_len -= (sizeof(uint32_t) + label_len + 1);
    }
}

static void free_persistence_data(persistence_data *data)
{
    if (data && data->dht_savedata)
        free((void *)data->dht_savedata);
}

static int mkdir_internal(const char *path, mode_t mode)
{
    struct stat st;
    int rc = 0;

    if (stat(path, &st) != 0) {
        /* Directory does not exist. EEXIST for race condition */
        if (mkdir(path, mode) != 0 && errno != EEXIST)
            rc = -1;
    } else if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        rc = -1;
    }

    return rc;
}

static int mkdirs(const char *path, mode_t mode)
{
    int rc = 0;
    char *pp;
    char *sp;
    char copypath[PATH_MAX];

    strncpy(copypath, path, sizeof(copypath));
    copypath[sizeof(copypath) - 1] = 0;

    pp = copypath;
    while (rc == 0 && (sp = strchr(pp, '/')) != 0) {
        if (sp != pp) {
            /* Neither root nor double slash in path */
            *sp = '\0';
            rc = mkdir_internal(copypath, mode);
            *sp = '/';
        }
        pp = sp + 1;
    }

    if (rc == 0)
        rc = mkdir_internal(path, mode);

    return rc;
}

static size_t get_extra_savedata_size(Carrier *w)
{
    linked_hashtable_iterator_t it;
    size_t total_len = 0;

    assert(w);
    assert(w->friends);

    friends_iterate(w->friends, &it);
    while(friends_iterator_has_next(&it)) {
        FriendInfo *fi;

        if (friends_iterator_next(&it, &fi) == 1) {
            size_t label_len = strlen(fi->info.label);
            if (label_len)
                total_len += sizeof(uint32_t) + label_len + 1;

            deref(fi);
        }
    }

    return total_len;
}

static void get_extra_savedata(Carrier *w, void *data, size_t len)
{
    linked_hashtable_iterator_t it;
    uint8_t *pos = (uint8_t *)data;

    assert(w);
    assert(w->friends);
    assert(data);

    friends_iterate(w->friends, &it);
    while(friends_iterator_has_next(&it) && len > 0) {
        FriendInfo *fi;

        if (friends_iterator_next(&it, &fi) == 1) {
            uint32_t nid;
            size_t label_len = strlen(fi->info.label);
            if (label_len) {
                if (len < (sizeof(uint32_t) + label_len + 1))
                    break;

                nid = htonl(fi->friend_number);
                memcpy(pos, &nid, sizeof(uint32_t));
                pos += sizeof(uint32_t);
                memcpy(pos, fi->info.label, label_len + 1);
                pos += (label_len + 1);

                len -= (sizeof(uint32_t) + label_len + 1);
            }

            deref(fi);
        }
    }

    return;
}

#ifdef _MSC_VER
// For Windows socket API not compatible with POSIX: size_t vs. int
#pragma warning(push)
#pragma warning(disable: 4267)
#endif

static int store_persistence_data(Carrier *w)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint8_t *buf;
    uint8_t *pos;
    char *journal_filename;
    char *filename;
    uint32_t val;
    int fd;
    int rc;

    size_t dht_data_len;
    size_t extra_data_len;
    size_t total_len;

    assert(w);

    /* Cleared before the snapshot is taken: a change that lands after this
     * line marks it again and gets its own write. A failed write is retried
     * by the caller (do_persistence_expire) or by the next save. */
    w->persist_dirty = 0;

    /* Held from the snapshot to the rename, so that two saves from different
     * threads reach the file in the order their snapshots were taken (an
     * older image must not land on top of a newer one). */
    pthread_mutex_lock(&lock);

    dht_data_len = dht_get_savedata_size(&w->dht);
    extra_data_len = get_extra_savedata_size(w);
    total_len = 256 + ROUND256(dht_data_len) + ROUND256(extra_data_len);

    buf = (uint8_t *)calloc(total_len, 1);
    if (!buf) {
        pthread_mutex_unlock(&lock);
        w->persist_dirty = 1;
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);
    }

    pos = buf;
    val = htonl(PERSISTENCE_MAGIC);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl(PERSISTENCE_REVISION);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl((uint32_t)dht_data_len);
    memcpy(pos, &val, sizeof(uint32_t));

    pos += sizeof(uint32_t);
    val = htonl((uint32_t)extra_data_len);
    memcpy(pos, &val, sizeof(uint32_t));

    pos = buf + 256;
    dht_get_savedata(&w->dht, pos);
    pos += ROUND256(dht_data_len);
    get_extra_savedata(w, pos, ROUND256(extra_data_len));

    pos = buf + 256;
    sha256(pos, total_len - 256, buf + (sizeof(uint32_t) * 4), SHA256_BYTES);

    rc = mkdirs(w->pref.data_location, S_IRWXU);
    if (rc < 0) {
        rc = CARRIER_SYS_ERROR(errno);
        free(buf);
        pthread_mutex_unlock(&lock);
        w->persist_dirty = 1;
        return rc;
    }

    filename = (char *)alloca(strlen(w->pref.data_location) + strlen(data_filename) + 4);
    sprintf(filename, "%s/%s", w->pref.data_location, data_filename);
    journal_filename = (char *)alloca(strlen(w->pref.data_location) + strlen(data_filename) + 16);
    sprintf(journal_filename, "%s/%s.journal", w->pref.data_location, data_filename);

    /* The whole image goes to the journal and is synced before the data file
     * is touched. A crash while the journal is being written leaves a short
     * journal, which the loader rejects (size and SHA-256) in favour of the
     * intact data file; a crash after the sync leaves a complete journal,
     * which the loader prefers. */
    fd = open(journal_filename, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        rc = CARRIER_SYS_ERROR(errno);
        free(buf);
        pthread_mutex_unlock(&lock);
        w->persist_dirty = 1;
        return rc;
    }

    if (write(fd, buf, total_len) != total_len || fsync(fd) < 0) {
        rc = CARRIER_SYS_ERROR(errno);
        close(fd);
        remove(journal_filename);
        free(buf);
        pthread_mutex_unlock(&lock);
        w->persist_dirty = 1;
        return rc;
    }

    close(fd);
    free(buf);

#if defined(_WIN32) || defined(_WIN64)
    remove(filename);   // rename() does not replace an existing file there
#endif
    if (rename(journal_filename, filename) < 0)
        vlogW("Carrier: could not move the data journal into place (%d); "
              "it is loaded from the journal next time.", errno);

    pthread_mutex_unlock(&lock);

    return 0;
}

/* Seconds between a friend's userinfo changing and carrier.data being
 * rewritten. The first change of a burst sets the time and later ones do not
 * move it, so any number of changes costs one write per interval. */
#define PERSIST_DEBOUNCE_SECONDS    5

/*
 * A friend's userinfo (name, description, ... client and profile extension)
 * lives in the DHT layer's save data, and that was written only when a friend
 * was added or removed and on a clean exit. A process that was killed came
 * back with every friend's previous, or empty, userinfo.
 */
static void schedule_persistence(Carrier *w)
{
    if (w->persist_dirty)
        return;

    gettimeofday_elapsed(&w->persist_expiretime, PERSIST_DEBOUNCE_SECONDS);
    w->persist_dirty = 1;
}

static void do_persistence_expire(Carrier *w)
{
    struct timeval now;
    int rc;

    if (!w->persist_dirty)
        return;

    gettimeofday(&now, NULL);
    if (timercmp(&now, &w->persist_expiretime, <))
        return;

    rc = store_persistence_data(w);
    if (rc < 0) {
        vlogW("Carrier: saving friend information failed (%x), will retry.", rc);
        gettimeofday_elapsed(&w->persist_expiretime, PERSIST_DEBOUNCE_SECONDS);
        w->persist_dirty = 1;
        return;
    }

    vlogD("Carrier: friend information saved.");
}

#ifdef _MSC_VER
#pragma warning(pop)
#endif

static void carrier_destroy(void *argv)
{
    Carrier *w = (Carrier *)argv;

    if (w->mailbox) {
        mailbox_destroy(w->mailbox);
        w->mailbox = NULL;
    }

    pthread_cond_destroy(&w->network_resume);
    pthread_mutex_destroy(&w->network_suspend_lock);
    pthread_mutex_destroy(&w->freq_ext_lock);

    if (w->pref.data_location)
        free(w->pref.data_location);

    if (w->pref.bootstrap_nodes) {
        int i;

        for (i = 0; i < w->pref.bootstrap_size; i++) {
            if(w->pref.bootstrap_nodes[i].ipv4)
                free(w->pref.bootstrap_nodes[i].ipv4);
            if(w->pref.bootstrap_nodes[i].ipv6)
                free(w->pref.bootstrap_nodes[i].ipv6);
        }
        free(w->pref.bootstrap_nodes);
    }

    if (w->pref.express_nodes) {
        int i;

        for(i = 0; i < w->pref.express_size; i++) {
            if(w->pref.express_nodes[i].ipv4)
                free(w->pref.express_nodes[i].ipv4);
        }
        free(w->pref.express_nodes);
    }

    if (w->tassembly_irsps)
        deref(w->tassembly_irsps);

    if (w->tassembly_ireqs)
        deref(w->tassembly_ireqs);

    if (w->tcallbacks)
        deref(w->tcallbacks);

    if (w->bulkmsgs)
        deref(w->bulkmsgs);

    if (w->unconfirmed)
        deref(w->unconfirmed);

    if (w->thistory)
        deref(w->thistory);

    if (w->friends)
        deref(w->friends);

    if (w->friend_events)
        deref(w->friend_events);

    if (w->connector)
        deref(w->connector);

    if (w->exts)
        deref(w->exts);

    dht_kill(&w->dht);
}

static void notify_offmsg_received(Carrier *w, const char *, const uint8_t *, size_t, uint64_t, const char *);
static void notify_offreq_received(Carrier *w, const char *, const uint8_t *, size_t, uint64_t, const char *);
static void notify_offreceipt_received(Carrier *w, const char *, ExpressMessageType, uint32_t, int);
Carrier *carrier_new(const CarrierOptions *opts, CarrierCallbacks *callbacks,
                 void *context)
{
    Carrier *w;
    persistence_data data;
    int rc;
    size_t i;

    if (!opts) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    if (!opts->persistent_location || !*opts->persistent_location) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    carrier_log_init(opts->log_level, opts->log_file, opts->log_printer);

    w = (Carrier *)rc_zalloc(sizeof(Carrier), carrier_destroy);
    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }
    pthread_mutex_init(&w->freq_ext_lock, NULL);
    pthread_mutex_init(&w->network_suspend_lock, NULL);
    pthread_cond_init(&w->network_resume, NULL);

    w->pref.udp_enabled = opts->udp_enabled;
    w->pref.data_location = strdup(opts->persistent_location);

    w->pref.bootstrap_size = opts->bootstraps_size;
    if (w->pref.bootstrap_size > 0) {
        w->pref.bootstrap_nodes = (BootstrapNodeBuf *)calloc(1,
                            sizeof(BootstrapNodeBuf) * w->pref.bootstrap_size);
        if (!w->pref.bootstrap_nodes) {
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return NULL;
        }
    }

    for (i = 0; i < w->pref.bootstrap_size; i++) {
        BootstrapNode *b = &opts->bootstraps[i];
        BootstrapNodeBuf *bi = &w->pref.bootstrap_nodes[i];
        char *endptr = "";
        ssize_t len;

        if (!b->ipv4 && !b->ipv6) {
            vlogE("Carrier: IPv4 and IPv6 address of bootstrap node are both empty");
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }

        if (b->ipv4) bi->ipv4 = strdup(b->ipv4);
        if (b->ipv6) bi->ipv6 = strdup(b->ipv6);

        if (!bi->ipv4 && !bi->ipv6) {
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return NULL;
        }

        bi->port = b->port ? (int)strtol(b->port, &endptr, 10) : BOOTSTRAP_DEFAULT_PORT;
        if (bi->port < 1 || bi->port > 65535 || *endptr) {
            vlogE("Carrier: Port value (%s) of bootstrap node is invalid", b->port);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }

        len = base58_decode(b->public_key, strlen(b->public_key), bi->public_key,
                            sizeof(bi->public_key));
        if (len != DHT_PUBLIC_KEY_SIZE) {
            vlogE("Carrier: Public key (%s) of bootstrap node is invalid", b->public_key);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }
    }

    w->pref.express_size = opts->express_nodes_size;
    if (w->pref.express_size > 0) {
        w->pref.express_nodes = (ExpressNodeBuf *)calloc(1,
                            sizeof(ExpressNodeBuf) * w->pref.express_size);

        if (!w->pref.express_nodes) {
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return NULL;
        }
    }

    for (i = 0; i < w->pref.express_size; i++) {
        ExpressNode *n = &opts->express_nodes[i];
        ExpressNodeBuf *ni= &w->pref.express_nodes[i];
        char *endptr = "";
        ssize_t len;

        if (!n->ipv4) {
            vlogE("Carrier: IPv4 address (%s) of express node is empty", n->ipv4);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }

        ni->ipv4 = strdup(n->ipv4);
        if (!ni->ipv4) {
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return NULL;
        }

        ni->port = n->port ? (int)strtol(n->port, &endptr, 10) : EXPRESS_DEFAULT_PORT;
        if (ni->port < 1 || ni->port > 65535 || *endptr) {
            vlogE("Carrier: Port value (%s) of express node is invalid", n->port);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }

        len = base58_decode(n->public_key, strlen(n->public_key), ni->public_key,
                            sizeof(ni->public_key));
        if (len != DHT_PUBLIC_KEY_SIZE) {
            vlogE("Carrier: Public key (%s) of express node is invalid", n->public_key);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return NULL;
        }
    }

    memset(&data, 0, sizeof(data));
    rc = load_persistence_data(opts->persistent_location, &data);
    if (rc == DATA_LOAD_FAILED) {
        deref(w);
        return NULL;
    }

    if (rc == NO_DATA_LOADED && opts->secret_key)
        rc = dht_new(opts->secret_key, 32, w->pref.udp_enabled, &w->dht);
    else
        rc = dht_new(data.dht_savedata, data.dht_savedata_len, w->pref.udp_enabled, &w->dht);

    if (rc < 0) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(rc);
        return NULL;
    }

    w->friends = friends_create(31);
    if (!w->friends) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->friend_events = linked_list_create(1, NULL);
    if (!w->friend_events) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->tcallbacks = transacted_callbacks_create(31);
    if (!w->tcallbacks) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->thistory = transaction_history_create(31);
    if (!w->thistory) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->tassembly_ireqs = tassemblies_create(17);
    if (!w->tassembly_ireqs) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->tassembly_irsps = tassemblies_create(17);
    if (!w->tassembly_irsps) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->bulkmsgs = bulkmsgs_create(8);
    if (!w->bulkmsgs) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->unconfirmed = unconfirmed_create();
    if (!w->unconfirmed) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    w->exts = extensions_create(8);
    if (!w->exts) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return NULL;
    }

    rc = dht_get_self_info(&w->dht, get_self_info_cb, w);
    if (rc < 0) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(rc);
        return NULL;
    }

    rc = dht_get_friends(&w->dht, friends_iterate_cb, w);
    if (rc < 0) {
        free_persistence_data(&data);
        deref(w);
        carrier_set_error(rc);
        return NULL;
    }

    if (w->pref.express_size) {
        w->connector = express_connector_create(w, notify_offmsg_received,
                                                notify_offreq_received,
                                                notify_offreceipt_received);
        if (!w->connector) {
            vlogE("Carrier: Creating express connector error (%x)", carrier_get_error());
            free_persistence_data(&data);
            deref(w);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return NULL;
        }
    }

    w->mailbox = mailbox_create(w, w->pref.data_location);
    if (!w->mailbox)
        vlogE("Carrier: mailbox permits unavailable (out of memory or bad userid)");

    apply_extra_data(w, data.extra_savedata, data.extra_savedata_len);
    free_persistence_data(&data);

    store_persistence_data(w);

    srand((unsigned int)time(NULL));

    if (callbacks) {
        w->callbacks = *callbacks;
        w->context = context;
    }

    vlogI("Carrier: Carrier instance created");

    return w;
}

void carrier_kill(Carrier *w)
{
    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return;
    }

    if (w->connector)
        express_connector_kill(w->connector);

    mailbox_stop(w->mailbox);

    if (w->running) {
        pthread_mutex_lock(&w->network_suspend_lock);
        w->quit = 1;
        pthread_cond_signal(&w->network_resume);
        pthread_mutex_unlock(&w->network_suspend_lock);

        if (!pthread_equal(pthread_self(), w->main_thread))
            while(!w->quit) usleep(5000);
    }

    deref(w);
    vlogI("Carrier: Carrier node killed.");
}

static void notify_idle(Carrier *w)
{
    if (w->callbacks.idle)
        w->callbacks.idle(w, w->context);
}

static void notify_friends(Carrier *w)
{
    linked_hashtable_iterator_t it;

    friends_iterate(w->friends, &it);
    while(friends_iterator_has_next(&it)) {
        FriendInfo *fi;

        if (friends_iterator_next(&it, &fi) != 1) // end of interation.
            break;

        if (w->callbacks.friend_list) {
            CarrierFriendInfo _fi;

            memcpy(&_fi, &fi->info, sizeof(CarrierFriendInfo));
            w->callbacks.friend_list(w, &_fi, w->context);
        }

        deref(fi);
    }

    if (w->callbacks.friend_list)
        w->callbacks.friend_list(w, NULL, w->context);
}

/*
 * Network recovery.
 *
 * toxcore makes its UDP socket once and never again, gives a dropped TCP
 * relay one reconnect before deleting it, and this node bootstrapped only
 * once, when carrier_run started. A phone that changes networks (Wi-Fi to
 * mobile data, cell handoffs, a dead zone, back to Wi-Fi), or whose socket
 * iOS takes away while the app is suspended, could lose every way back to
 * the network until the app was killed (decent-hq
 * TASK-2026-11-13-ios-core-stuck-after-background).
 *
 * So, from the run loop:
 *  - the UDP socket was taken away (iOS)           -> new socket + bootstrap now;
 *  - carrier_network_changed() was called           -> new socket + bootstrap now;
 *  - not connected for 20 s (also before the first
 *    connection: an app started in a dead zone)    -> bootstrap again, then after
 *    40, 80, 120 s, every 120 s; from 60 s down the
 *    UDP socket is made again too.
 * Bootstrapping again also adds the bootstrap nodes back as TCP relays.
 */
#define NET_RECOVERY_FIRST_MS       (20 * 1000)
#define NET_RECOVERY_MAX_WAIT_MS    (120 * 1000)
#define NET_REBIND_AFTER_MS         (60 * 1000)

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void note_network_status(Carrier *w, bool connected)
{
    w->net_connected = connected;
    if (connected) {
        w->net_down_since = 0;
        w->net_recovery_wait = NET_RECOVERY_FIRST_MS;
    } else if (!w->net_down_since) {
        w->net_down_since = monotonic_ms();
    }
}

static void connect_to_bootstraps(Carrier *w);

static void do_network_recovery(Carrier *w)
{
    uint64_t now = monotonic_ms();
#if defined(_MSC_VER)
    int changed = InterlockedExchange((volatile LONG *)&w->net_changed, 0);
#else
    int changed = __atomic_exchange_n(&w->net_changed, 0, __ATOMIC_SEQ_CST);
#endif
    bool defunct = dht_udp_defunct(&w->dht);
    bool rebind;
    const char *why;

    if (defunct) {
        why = "the system took the UDP socket away";
        rebind = true;
    } else if (changed) {
        why = "the network changed";
        rebind = true;
    } else if (!w->net_connected && w->net_down_since &&
               now - w->net_down_since >= NET_RECOVERY_FIRST_MS &&
               now - w->net_last_recovery >= w->net_recovery_wait) {
        why = "not connected";
        rebind = now - w->net_down_since >= NET_REBIND_AFTER_MS;
        w->net_recovery_wait *= 2;
        if (w->net_recovery_wait > NET_RECOVERY_MAX_WAIT_MS)
            w->net_recovery_wait = NET_RECOVERY_MAX_WAIT_MS;
    } else {
        return;
    }

    vlogI("Carrier: network recovery (%s, offline %" PRIu64 " s): %sbootstrapping again.",
          why, w->net_down_since ? (now - w->net_down_since) / 1000 : (uint64_t)0,
          rebind ? "new UDP socket, " : "");

    if (rebind && w->pref.udp_enabled && !dht_udp_rebind(&w->dht))
        vlogW("Carrier: network recovery: could not make a new UDP socket.");

    connect_to_bootstraps(w);
    w->net_last_recovery = now;
}

void carrier_network_changed(Carrier *w)
{
    if (!w)
        return;
#if defined(_MSC_VER)
    InterlockedExchange((volatile LONG *)&w->net_changed, 1);
#else
    __atomic_store_n(&w->net_changed, 1, __ATOMIC_SEQ_CST);
#endif
}

static void notify_connection_cb(bool connected, void *context)
{
    Carrier *w = (Carrier *)context;

    if (!w->is_ready && connected) {
        w->is_ready = true;
        if (w->callbacks.ready)
            w->callbacks.ready(w, w->context);
    }

    w->connection_status = connection_status(connected);
    note_network_status(w, connected);
    if (w->callbacks.connection_status)
        w->callbacks.connection_status(w, w->connection_status, w->context);

    if (w->connector && connected)
        express_enqueue_pull_messages(w->connector);
}

static void permit_on_friend_seen(Carrier *w, const char *userid);

/* Packet 37 goes over the session only to a friend whose userinfo in THIS
 * session said proto >= 3. Never the saved proto: a friend that went back to
 * an old client would read the packet as chat text. */
static unsigned permit_online_tries;   // packet-37 session sends tried (tests read it)

static bool friend_takes_permit_online(const FriendInfo *fi)
{
    return fi->info.status == CarrierConnectionStatus_Connected &&
           fi->session_proto >= CARRIER_AGENTNET_PROTO_VERSION_MAILBOX;
}

static
void notify_friend_description_cb(uint32_t friend_number, const uint8_t *descr,
                                  size_t length, void *context)
{
    Carrier *w = (Carrier *)context;
    FriendInfo *fi;
    bool changed = false;
    CarrierFriendInfo _fi;

    assert(friend_number != UINT32_MAX);
    assert(descr);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number %u, friend description message "
              "dropped.", friend_number);
        return;
    }

    if (length == 0) {
        vlogW("Carrier: Empty description message from friend "
              "number %u, dropped.", friend_number);
        deref(fi);
        return;
    }

    {
        int was = fi->session_proto;

        if (unpack_user_descr(descr, length, &fi->info.user_info, &changed,
                              &fi->client, &fi->ext) == 0)
            fi->session_proto = fi->client.proto_version;  // this session's, live
        if (was < CARRIER_AGENTNET_PROTO_VERSION_MAILBOX &&
            friend_takes_permit_online(fi)) {
            char userid[CARRIER_MAX_ID_LEN + 1];
            strcpy(userid, fi->info.user_info.userid);
            permit_on_friend_seen(w, userid);
        }
    }
    if (!changed) {
        deref(fi);
        return;
    }

    schedule_persistence(w);

    memcpy(&_fi, &fi->info, sizeof(_fi));
    if (w->callbacks.friend_info)
        w->callbacks.friend_info(w, _fi.user_info.userid, &_fi, w->context);

    deref(fi);
}

static void parse_address(const char *addr, char **uid, char **ext);
static int send_express_message(Carrier *w, const char *userid,
                                uint32_t msgid, const void *msg, size_t len,
                                const char *ext_name);
/* ------------------------------------------------------------------ *
 * Mailbox permits (spec mailbox-permits v1.1), carrier-thread side.     *
 * ------------------------------------------------------------------ */

static uint8_t *encode_permit_packet(const uint8_t permit[MAILBOX_PERMIT_LEN], size_t *len)
{
    Packet *cp;
    uint8_t *data;

    cp = packet_create(PACKET_TYPE_MAILBOX_PERMIT, NULL);
    if (!cp)
        return NULL;
    packet_set_raw_data(cp, permit, MAILBOX_PERMIT_LEN);
    data = packet_encode(cp, len);
    packet_free(cp);
    return data;
}

/* Online to a friend whose userinfo this session said proto >= 3; else,
 * once per issue, as an Express item (old clients drop the unknown type). */
static void deliver_permit(Carrier *w, const char *userid,
                           const uint8_t permit[MAILBOX_PERMIT_LEN])
{
    uint32_t friend_number;
    FriendInfo *fi = NULL;
    bool online = false;
    uint8_t *data;
    size_t len;
    int rc;

    if (get_friend_number(w, userid, &friend_number) == 0 && friend_number != UINT32_MAX)
        fi = friends_get(w->friends, friend_number);
    if (fi) {
        online = friend_takes_permit_online(fi);
        deref(fi);
    }

    data = encode_permit_packet(permit, &len);
    if (!data)
        return;

    if (online) {
        permit_online_tries++;
        rc = dht_friend_message(&w->dht, friend_number, data, len, 0);
        if (rc == 0) {
            vlogD("Carrier: permit sent to %s over the session", userid);
            free(data);
            return;
        }
    }

    if (w->connector && !mailbox_offline_sent(w->mailbox, userid)) {
        rc = express_enqueue_post_message_with_receipt(w->connector, userid, data, len, 0);
        if (rc == 0) {
            mailbox_mark_offline_sent(w->mailbox, userid);
            vlogD("Carrier: permit for %s queued as an Express item", userid);
        }
    }
    free(data);
}

static void issue_and_deliver_permit(Carrier *w, const char *userid)
{
    uint8_t permit[MAILBOX_PERMIT_LEN];

    if (w->mailbox && mailbox_issue(w->mailbox, userid, permit) == 0)
        deliver_permit(w, userid, permit);
}

/* A friend connected, or its client info changed: issue the permit if it has
 * none yet (add-and-connect), and give a capable friend the current one over
 * the session (cheap, idempotent at the holder). */
static void permit_on_friend_seen(Carrier *w, const char *userid)
{
    uint8_t permit[MAILBOX_PERMIT_LEN];

    if (!w->mailbox)
        return;
    if (!mailbox_get_issued(w->mailbox, userid, permit))
        issue_and_deliver_permit(w, userid);
    else
        deliver_permit(w, userid, permit);
}

static bool issue_all_iterate_cb(const CarrierFriendInfo *info, void *context)
{
    Carrier *w = (Carrier *)context;
    uint8_t permit[MAILBOX_PERMIT_LEN];

    if (info && !mailbox_get_issued(w->mailbox, info->user_info.userid, permit))
        issue_and_deliver_permit(w, info->user_info.userid);
    return true;
}

/* First run of a new client: permits to every current friend. */
static void do_mailbox(Carrier *w)
{
    if (w->mailbox && mailbox_take_issue_all(w->mailbox)) {
        vlogI("Carrier: first run with mailbox permits: issuing to every friend");
        carrier_get_friends(w, issue_all_iterate_cb, w);
    }
}

static void handle_permit_packet(Carrier *w, const char *from, Packet *cp)
{
    const void *data = packet_get_raw_data(cp);
    size_t len = packet_get_raw_data_length(cp);

    if (w->mailbox)
        mailbox_store_held(w->mailbox, from, data, len);
}

static void notify_friend_connection(Carrier *w, const char *friendid,
                                     CarrierConnectionStatus status)
{
    linked_hashtable_iterator_t it;

    assert(w);
    assert(friendid);

    if (w->callbacks.friend_connection)
        w->callbacks.friend_connection(w, friendid, status, w->context);

    if (status == CarrierConnectionStatus_Connected) {
        permit_on_friend_seen(w, friendid);
        return;
    }

redo_check:
    unconfirmed_iterate(w->unconfirmed, &it);
    while (unconfirmed_iterator_has_next(&it)) {
        UnconfirmedMsg *item;
        CarrierReceiptState state;
        char *userid;
        char *ext_name;
        char addr[CARRIER_MAX_ID_LEN + 1];
        int rc;

        rc = unconfirmed_iterator_next(&it, &item);
        if (rc == 0)
            break;
        else if (rc == -1)
            goto redo_check;

        /* `to` is a fixed-size field, so a plain local buffer holds it.
         * alloca() here leaked a frame's worth of stack per iteration -- it is
         * only released when the enclosing function returns, and `redo_check`
         * restarts the walk without returning, so a backlog of unconfirmed
         * messages (express delivery failing) overflowed the carrier thread's
         * stack inside do_friend_connections. */
        strncpy(addr, item->to, sizeof(addr) - 1);
        addr[sizeof(addr) - 1] = '\0';
        parse_address(addr, &userid, &ext_name);

        if (strcmp(friendid, userid) || item->offline_sending) {
            deref(item);
            continue;
        }

        vlogI("Carrier: Friend %s went offline, resend message as offline sending", userid);

        rc = w->connector ? send_express_message(w, userid, item->msgid,
                                                 item->data, item->size, ext_name) : -1;
        if (rc < 0) {
            unconfirmed_iterator_remove(&it);
            if (item->callback)
                item->callback(item->msgid, CarrierReceipt_Error, item->context);
            deref(item);
            continue;
        }

        item->offline_sending = true;
        deref(item);
    }
}

static void trigger_pull_offmsg_instantly(Carrier *w)
{
    struct timeval expireat;
    struct timeval interval;
    /*
     * - when the status of friend connection changes, it would trigger
     *   to pull offmsg in short interval (2m) for just once.
     * - In general, it would trigger to pull offmsg in genral interval(5m)
     */

    gettimeofday(&expireat, NULL);

    interval.tv_sec  = PULLMSG_INSTANT_INTERVAL;
    interval.tv_usec = 0;
    timeradd(&expireat, &interval, &expireat);

    if (timercmp(&expireat, &w->express_expiretime, <))
        w->express_expiretime = expireat;
}

static
void notify_friend_connection_cb(uint32_t friend_number, bool connected,
                                 void *context)
{
    Carrier *w = (Carrier *)context;
    CarrierConnectionStatus status;
    FriendInfo *fi;

    struct timeval expireat;
    struct timeval interval;

    assert(friend_number != UINT32_MAX);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number %u, connection status message "
              "dropped (%s).", friend_number, connected ? "true":"false");
        return;
    }

    status = connection_status(connected);
    if (status != fi->info.status) {
        char friendid[CARRIER_MAX_ID_LEN + 1];

        fi->info.status = status;
        if (status != CarrierConnectionStatus_Connected)
            fi->session_proto = 0;  // the next session's userinfo sets it again
        strcpy(friendid, fi->info.user_info.userid);

        notify_friend_connection(w, friendid, status);
    }

    deref(fi);
    trigger_pull_offmsg_instantly(w);
}

static void notify_friend_presence(Carrier *w, const char *friendid,
                                   CarrierPresenceStatus presence)
{
    assert(w);
    assert(friendid);

    if (w->callbacks.friend_presence)
        w->callbacks.friend_presence(w, friendid, presence, w->context);
}

static
void notify_friend_status_cb(uint32_t friend_number, int status,
                             void *context)
{
    Carrier *w = (Carrier *)context;
    FriendInfo *fi;

    assert(friend_number != UINT32_MAX);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number (%u), friend presence message "
              "dropped.", friend_number);
        return;
    }

    if (status < CarrierPresenceStatus_None ||
        status > CarrierPresenceStatus_Busy) {
        vlogW("Carrier: Invalid friend status %d received, dropped it.", status);
        return;
    }

    if (status != fi->info.presence) {
        char friendid[CARRIER_MAX_ID_LEN + 1];

        fi->info.presence = status;
        strcpy(friendid, fi->info.user_info.userid);

        notify_friend_presence(w, friendid, status);
    }

    deref(fi);
}

static void remember_friend_request_ext(Carrier *w, const char *userid,
                                        const char *gender, const char *avatar_url)
{
    FriendRequestExt *slot = NULL;
    int i;

    pthread_mutex_lock(&w->freq_ext_lock);
    for (i = 0; i < CARRIER_FRIEND_REQUEST_EXT_SLOTS; i++) {
        if (!strcmp(w->freq_ext[i].userid, userid)) {
            slot = &w->freq_ext[i];
            break;
        }
    }
    if (!slot) {
        slot = &w->freq_ext[w->freq_ext_next];
        w->freq_ext_next = (w->freq_ext_next + 1) % CARRIER_FRIEND_REQUEST_EXT_SLOTS;
    }
    memset(slot, 0, sizeof(*slot));
    copy_peer_str(slot->userid, sizeof(slot->userid), userid);
    if (gender)
        copy_peer_str(slot->gender, sizeof(slot->gender), gender);
    if (avatar_url)
        copy_peer_str(slot->avatar_url, sizeof(slot->avatar_url), avatar_url);
    pthread_mutex_unlock(&w->freq_ext_lock);
}

int carrier_get_friend_request_profile_ext(Carrier *w, const char *userid,
                                           CarrierProfileExt *ext)
{
    int i;

    if (!w || !userid || !*userid || !ext ||
        strlen(userid) > CARRIER_MAX_ID_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    memset(ext, 0, sizeof(*ext));
    pthread_mutex_lock(&w->freq_ext_lock);
    for (i = 0; i < CARRIER_FRIEND_REQUEST_EXT_SLOTS; i++) {
        if (!strcmp(w->freq_ext[i].userid, userid)) {
            copy_peer_str(ext->avatar_url, sizeof(ext->avatar_url),
                          w->freq_ext[i].avatar_url);
            pthread_mutex_unlock(&w->freq_ext_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&w->freq_ext_lock);
    carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
    return -1;
}

/* The friend-request entry point for both transports: the DHT hook
 * (installed in carrier_run) and the Express offline path
 * (handle_offline_friend_request_cb) call it with the request bytes as the
 * sender's carrier_add_friend encoded them. Internal; the unit tests drive it
 * directly. */
void carrier_notify_friend_request(const uint8_t *public_key, const uint8_t* greeting,
                                   size_t length, void *context)
{
    Carrier *w = (Carrier *)context;
    uint32_t friend_number;
    Packet* cp;
    CarrierUserInfo ui;
    size_t _len = sizeof(ui.userid);
    const char *name;
    const char *desc;
    const char *hello;
    int rc;

    assert(public_key);
    assert(greeting);
    assert(length > 0);

    rc = dht_get_friend_number(&w->dht, public_key, &friend_number);
    if (rc == 0 && friend_number != UINT32_MAX) {
        vlogW("Carrier: friend already exist, dropped friend request.");
        return;
    }

    cp = packet_decode(greeting, length);
    if (!cp) {
        vlogE("Carrier: Inavlid friend request, dropped this request.");
        return;
    }

    if (packet_get_type(cp) != PACKET_TYPE_FRIEND_REQUEST) {
        vlogE("Carrier: Invalid friend request, dropped this request.");
        packet_free(cp);
        return;
    }

    memset(&ui, 0, sizeof(ui));
    base58_encode(public_key, DHT_PUBLIC_KEY_SIZE, ui.userid, &_len);

    name  = packet_get_name(cp)  ? packet_get_name(cp)  : "";
    desc  = packet_get_descr(cp) ? packet_get_descr(cp) : "";
    hello = packet_get_hello(cp) ? packet_get_hello(cp) : "";

    copy_peer_str(ui.name, sizeof(ui.name), name);
    copy_peer_str(ui.description, sizeof(ui.description), desc);

    /* Requester's avatar (friendreq gender + avatar_url, 2026-11-01). The
     * punk id goes out on the callback as info->gender; the URL is kept for
     * carrier_get_friend_request_profile_ext(). Over-long values from a
     * foreign writer are dropped, not truncated. */
    {
        const char *gender = packet_get_gender(cp);
        const char *avatar_url = packet_get_avatar_url(cp);

        if (gender && strlen(gender) <= CARRIER_MAX_GENDER_LEN)
            copy_peer_str(ui.gender, sizeof(ui.gender), gender);
        else
            gender = NULL;
        if (avatar_url && strlen(avatar_url) > CARRIER_MAX_AVATAR_URL_LEN)
            avatar_url = NULL;
        remember_friend_request_ext(w, ui.userid, gender, avatar_url);
    }

    if (w->callbacks.friend_request)
        w->callbacks.friend_request(w, ui.userid, &ui, hello, w->context);

    packet_free(cp);
}

static void handle_add_friend_cb(EventBase *event, Carrier *w)
{
    FriendEvent *ev = (FriendEvent *)event;

    if (w->callbacks.friend_added)
        w->callbacks.friend_added(w, &ev->fi, w->context);
}

static void handle_remove_friend_cb(EventBase *event, Carrier *w)
{
    FriendEvent *ev = (FriendEvent *)event;
    linked_hashtable_iterator_t it;

    if (ev->fi.status == CarrierConnectionStatus_Connected &&
        w->callbacks.friend_connection)
        w->callbacks.friend_connection(w, ev->fi.user_info.userid,
                                       CarrierConnectionStatus_Disconnected,
                                       w->context);

    if (w->callbacks.friend_removed)
        w->callbacks.friend_removed(w, ev->fi.user_info.userid, w->context);

redo_check:
    unconfirmed_iterate(w->unconfirmed, &it);
    while (unconfirmed_iterator_has_next(&it)) {
        UnconfirmedMsg *item;
        CarrierReceiptState state;
        char *userid;
        char *ext_name;
        char addr[CARRIER_MAX_ID_LEN + 1];
        int rc;

        rc = unconfirmed_iterator_next(&it, &item);
        if (rc == 0)
            break;
        else if (rc == -1)
            goto redo_check;

        /* `to` is a fixed-size field, so a plain local buffer holds it.
         * alloca() here leaked a frame's worth of stack per iteration -- it is
         * only released when the enclosing function returns, and `redo_check`
         * restarts the walk without returning, so a backlog of unconfirmed
         * messages (express delivery failing) overflowed the carrier thread's
         * stack inside do_friend_connections. */
        strncpy(addr, item->to, sizeof(addr) - 1);
        addr[sizeof(addr) - 1] = '\0';
        parse_address(addr, &userid, &ext_name);

        if (strcmp(ev->fi.user_info.userid, userid)) {
            deref(item);
            continue;
        }

        unconfirmed_iterator_remove(&it);

        if (item->callback)
            item->callback(item->msgid, CarrierReceipt_Error, item->context);
        deref(item);
    }
}

static void notify_friend_changed(Carrier *w, CarrierFriendInfo *fi,
                                  void (*cb)(EventBase *, Carrier *))
{
    FriendEvent *event;

    assert(w);
    assert(fi);

    store_persistence_data(w);

    event = (FriendEvent *)rc_alloc(sizeof(FriendEvent), NULL);
    if (event) {
        memcpy(&event->fi, fi, sizeof(*fi));
        event->base.le.data = event;
        event->base.handle  = cb;
        linked_list_push_tail(w->friend_events, &event->base.le);
        deref(event);
    }
}

static void do_friend_events(Carrier *w)
{
    EventBase *event;

    // Pop one event at a time. The Express thread pushes to this list while
    // the loop drains it; the iterator used before lost that race now and
    // then (iterator_remove returned -1, unchecked), left the event in the
    // list after handling it, and the redo handled it a second time: a
    // duplicate friend request or offline message for the app.
    // linked_list_pop_head asserts on an empty list in debug builds.
    while (!linked_list_is_empty(w->friend_events)) {
        event = (EventBase *)linked_list_pop_head(w->friend_events);
        if (!event)
            break;
        event->handle(event, w);
        deref(event);
    }
}

static void do_tassemblies_expire(linked_hashtable_t *tassemblies)
{
    linked_hashtable_iterator_t it;
    struct timeval now;

    gettimeofday(&now, NULL);

redo_expire:
    tassemblies_iterate(tassemblies, &it);
    while(tassemblies_iterator_has_next(&it)) {
        TransactedAssembly *item;
        int rc;

        rc = tassemblies_iterator_next(&it, &item);
        if (rc == 0)
            break;

        if (rc == -1)
            goto redo_expire;

        if (timercmp(&now, &item->expire_time, >))
            tassemblies_iterator_remove(&it);

        deref(item);
    }
}

static
void transacted_callback_expire(Carrier *w, TransactedCallback *callback)
{
    char friendid[CARRIER_MAX_ID_LEN + 1];
    CarrierFriendInviteResponseCallback *callback_func;
    FriendInfo *fi;

    fi = friends_get(w->friends, callback->friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number (%u), friend presence message "
              "dropped.", callback->friend_number);
        return;
    }

    strcpy(friendid, fi->info.user_info.userid);
    deref(fi);

    callback_func = (CarrierFriendInviteResponseCallback *)callback->callback_func;
    assert(callback_func);

    callback_func(w, friendid, callback->bundle, CARRIER_STATUS_TIMEOUT, "timeout",
                  NULL, 0, callback->callback_context);
}

static void do_transacted_callabcks_expire(Carrier *w)
{
    linked_hashtable_iterator_t it;
    struct timeval now;

    gettimeofday(&now, NULL);

redo_expire:
    transacted_callbacks_iterate(w->tcallbacks, &it);
    while(transacted_callbacks_iterator_has_next(&it)) {
        TransactedCallback *tcb;
        int rc;

        rc = transacted_callbacks_iterator_next(&it, &tcb);
        if (rc == 0)
            break;

        if (rc == -1)
            goto redo_expire;

        if (timercmp(&now, &tcb->expire_time, >)) {
            linked_hashtable_iterator_remove(&it);
            transacted_callback_expire(w, tcb);
        }

        deref(tcb);
    }
}

static void do_bulkmsgs_expire(linked_hashtable_t *bulkmsgs)
{
    linked_hashtable_iterator_t it;
    struct timeval now;

    gettimeofday(&now, NULL);


redo_exipre:
    bulkmsgs_iterate(bulkmsgs, &it);
    while (bulkmsgs_iterator_has_next(&it)) {
        BulkMsg *item;
        int rc;

        rc = bulkmsgs_iterator_next(&it, &item);
        if (rc == 0)
            break;

        if (rc == -1)
            goto redo_exipre;

        if (timercmp(&now, &item->expire_time, >))
            bulkmsgs_iterator_remove(&it);

        deref(item);
    }
}

/* A friend that still pings but never acknowledges (a session that looks
 * alive and hears nothing) would otherwise hold a message for ever: the core
 * only re-routed to Express when the friend's connection dropped. Once a
 * second, hand every unconfirmed message past its deadline to Express, the
 * same way notify_friend_connection() does on disconnect. */
static void do_unconfirmed_expire(Carrier *w)
{
    linked_hashtable_iterator_t it;
    struct timeval now;

    gettimeofday(&now, NULL);
    if (timercmp(&now, &w->unconfirmed_expiretime, <))
        return;
    gettimeofday_elapsed(&w->unconfirmed_expiretime, 1);

redo_check:
    unconfirmed_iterate(w->unconfirmed, &it);
    while (unconfirmed_iterator_has_next(&it)) {
        UnconfirmedMsg *item;
        char addr[CARRIER_MAX_ID_LEN + 1];
        char *userid;
        char *ext_name;
        int rc;

        rc = unconfirmed_iterator_next(&it, &item);
        if (rc == 0)
            break;
        else if (rc == -1)
            goto redo_check;

        if (item->offline_sending || timercmp(&now, &item->expire_at, <)) {
            deref(item);
            continue;
        }

        strncpy(addr, item->to, sizeof(addr) - 1);
        addr[sizeof(addr) - 1] = '\0';
        parse_address(addr, &userid, &ext_name);

        vlogI("Carrier: No receipt for message %u to %s within %ds, resend as offline sending",
              item->msgid, userid, CARRIER_RECEIPT_TIMEOUT_SECONDS);

        rc = w->connector ? send_express_message(w, userid, item->msgid,
                                                 item->data, item->size, ext_name) : -1;
        if (rc < 0) {
            unconfirmed_iterator_remove(&it);
            if (item->callback)
                item->callback(item->msgid, CarrierReceipt_Error, item->context);
            deref(item);
            continue;
        }

        item->offline_sending = true;
        deref(item);
    }
}

static void do_express_expire(Carrier *w)
{
    struct timeval timeout;
    struct timeval now;

    if (!w->connector)
        return;

    gettimeofday(&now, NULL);
    if (timercmp(&now, &w->express_expiretime, <=))
        return;

    express_enqueue_pull_messages(w->connector);

    timeout.tv_sec  = PULLMSG_REGULAR_INTERVAL;
    timeout.tv_usec = 0;
    timeradd(&now, &timeout, &w->express_expiretime);
}


static inline int64_t current_timestamp(void)
{
    struct timeval now;
    gettimeofday(&now, NULL);

    return now.tv_sec * (int64_t)1000000 + now.tv_usec;
}

static
void handle_friend_message(Carrier *w, uint32_t friend_number, Packet *cp)
{
    FriendInfo *fi;
    char friendid[CARRIER_MAX_ID_LEN + 1];
    const char *name;
    const void *msg;
    size_t len;

    assert(w);
    assert(cp);
    assert(friend_number != UINT32_MAX);
    assert(packet_get_type(cp) == PACKET_TYPE_MESSAGE);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number %u, friend message dropped.",
              friend_number);
        return;
    }

    strcpy(friendid, fi->info.user_info.userid);
    deref(fi);

    name = packet_get_extension(cp);
    msg  = packet_get_raw_data(cp);
    len  = packet_get_raw_data_length(cp);

    if (name && *name) {
        ExtensionHolder *ext;

        ext = extensions_get(w->exts, name);
        if (ext) {
            if (ext->callbacks.friend_message)
                ext->callbacks.friend_message(w, friendid, msg, len, current_timestamp(),
                                              false, ext->ext);
            deref(ext);
        }
    } else if (w->callbacks.friend_message) {
        w->callbacks.friend_message(w, friendid, msg, len, current_timestamp(), false,
                                    w->context);
    }
}

static
void handle_friend_bulkmsg(Carrier *w, uint32_t friend_number, Packet *cp)
{
    FriendInfo *fi;
    char friendid[CARRIER_MAX_ID_LEN + 1];
    BulkMsg *msg;
    const char *name;
    const void *data;
    int64_t tid;
    size_t len;
    size_t totalsz;
    bool need_add = false;

    assert(w);
    assert(friend_number != UINT32_MAX);
    assert(cp);
    assert(packet_get_type(cp) == PACKET_TYPE_BULKMSG);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogE("Carrier: Unknown friend number %u, friend message dropped.",
              friend_number);
        return;
    }

    strcpy(friendid, fi->info.user_info.userid);
    deref(fi);

    name = packet_get_extension(cp);
    if (name && strlen(name) > CARRIER_MAX_EXTENSION_NAME_LEN) {
        vlogW("Carrier: over-long extension name from %s, dropped.", friendid);
        return;
    }
    data = packet_get_raw_data(cp);
    len  = packet_get_raw_data_length(cp);
    tid  = packet_get_tid(cp);
    totalsz = packet_get_totalsz(cp);

    msg = bulkmsgs_get(w->bulkmsgs, &tid);
    if (!msg) {
        if (!totalsz || totalsz > CARRIER_MAX_APP_BULKMSG_LEN) {
            vlogW("Carrier: Received bulk message with invalid totalsz %z,"
                  "dropped.", totalsz);
            return;
        }

        msg = (BulkMsg *)rc_zalloc(sizeof(*msg) + totalsz, NULL);
        if (!msg)
            return;

        strcpy(msg->ext, name ? name : "");
        strcpy(msg->friendid, friendid);

        msg->tid = tid;
        msg->data_cap = totalsz;
        msg->data_offset = 0;
        msg->data = (uint8_t*)(msg + 1);

        gettimeofday_elapsed(&msg->expire_time, TASSEMBLY_TIMEOUT);
        need_add = true;  //Ready to put into bulkmsgs hashtable.
    }

    if ((name && strcmp(msg->ext, name)) ||
        strcmp(msg->friendid, friendid) || !len || len > CARRIER_MAX_APP_MESSAGE_LEN ||
        msg->data_offset + len < len || msg->data_offset + len > msg->data_cap) {
        vlogE("Carrier: Inavlid bulkmsg fragment (or HACKED), dropped.");
        deref(msg);
        return;
    }

    memcpy(msg->data + msg->data_offset, data, len);
    msg->data_offset += len;

    if (msg->data_offset == msg->data_cap) {
        struct timeval now;
        gettimeofday(&now, NULL);
        int64_t timestamp = now.tv_sec * (int64_t)1000000 + now.tv_usec;

        if (name && *name) {
            ExtensionHolder *ext;

            ext = extensions_get(w->exts, name);
            if (ext) {
                if (ext->callbacks.friend_message)
                    ext->callbacks.friend_message(w, friendid, msg->data, msg->data_cap, timestamp, false, ext->ext);
                deref(ext);
            }
        } else {

            w->callbacks.friend_message(w, friendid, msg->data, msg->data_cap, timestamp, false, w->context);
        }

        if (!need_add)
            bulkmsgs_remove(w->bulkmsgs, &tid);
        else
            need_add = false;
    }

    if (need_add)
        bulkmsgs_put(w->bulkmsgs, msg);
    deref(msg);
}

static
void handle_invite_request(Carrier *w, uint32_t friend_number, Packet *cp)
{
    FriendInfo *fi;
    char friendid[CARRIER_MAX_ID_LEN + 1];
    const char *name;
    const void *data;
    const char *bundle;
    size_t bundle_len;
    size_t len;
    int64_t tid;
    size_t totalsz;
    bool need_add = false;
    char from[CARRIER_MAX_ID_LEN + CARRIER_MAX_EXTENSION_NAME_LEN + 4];
    TransactedAssembly *ireq = NULL;

    assert(w);
    assert(friend_number != UINT32_MAX);
    assert(cp);
    assert(packet_get_type(cp) == PACKET_TYPE_INVITE_REQUEST);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogE("Carrier: Unknown friend number %u, invite request dropped.",
              friend_number);
        return;
    }

    strcpy(friendid, fi->info.user_info.userid);
    deref(fi);

    bundle = packet_get_bundle(cp);
    bundle_len = bundle ? strlen(bundle) + 1 : 0;
    name = packet_get_extension(cp);
    if (name && strlen(name) > CARRIER_MAX_EXTENSION_NAME_LEN) {
        vlogW("Carrier: over-long extension name from %s, dropped.", friendid);
        return;
    }
    data = packet_get_raw_data(cp);
    len  = packet_get_raw_data_length(cp);
    tid  = packet_get_tid(cp);
    totalsz = packet_get_totalsz(cp);

    ireq = tassemblies_get(w->tassembly_ireqs, &tid);
    if (!ireq) {
        if (!totalsz || totalsz > CARRIER_MAX_INVITE_DATA_LEN) {
            vlogW("Carrier: Received invite request fragment with invalid "
                  "totalsz %z, dropped.", totalsz);
            return;
        }

        ireq = (TransactedAssembly *)rc_zalloc(sizeof(*ireq) + totalsz + bundle_len, NULL);
        if (!ireq) {
            vlogW("Carrier: Out of memory, invite request fragment dropped.");
            return;
        }

        strcpy(ireq->ext, name ? name : "");
        strcpy(ireq->friendid, friendid);
        ireq->tid = tid;
        ireq->data_len = totalsz;
        ireq->data_off = 0;
        ireq->data = (uint8_t*)(ireq + 1);
        if (bundle_len > 0) {
            ireq->bundle = (char *)(ireq->data + totalsz);
            strcpy(ireq->bundle, bundle);
        } else {
            ireq->bundle = NULL;
        }

        gettimeofday_elapsed(&ireq->expire_time, TASSEMBLY_TIMEOUT);
        need_add = true;  //Ready to put into tassembly hashtable.
    }

    if ((name && strcmp(ireq->ext, name)) ||
        strcmp(ireq->friendid, friendid) || !len || len > INVITE_DATA_UNIT ||
        ireq->data_off + len < len || ireq->data_off + len > ireq->data_len) {
        vlogE("Carrier: Inavlid invite request fragment (or HACKED), dropped.");
        deref(ireq);
        return;
    }

    memcpy(ireq->data + ireq->data_off, data, len);
    ireq->data_off += len;

    if (ireq->data_off == ireq->data_len) {
        strcpy(from, friendid);
        if (name) {
            strcat(from, ":");
            strcat(from, name);
        }
        transaction_history_put_invite(w->thistory, from, tid);

        if (name) {
            ExtensionHolder *ext;

            ext = extensions_get(w->exts, name);
            if (ext) {
                if (ext->callbacks.friend_invite)
                    ext->callbacks.friend_invite(w, friendid, ireq->bundle,
                                                 (const void *)ireq->data,
                                                 ireq->data_len, ext->ext);
                deref(ext);
            }
        } else {
            if (w->callbacks.friend_invite)
                w->callbacks.friend_invite(w, friendid, ireq->bundle,
                                           (const void *)ireq->data,
                                           ireq->data_len, w->context);
        }

        if (!need_add)
            tassemblies_remove(w->tassembly_ireqs, &tid);
        else
            need_add = false;
    }

    if (need_add)
        tassemblies_put(w->tassembly_ireqs, ireq);
    deref(ireq);
}

static
void handle_invite_response(Carrier *w, uint32_t friend_number, Packet *cp)
{
    FriendInfo *fi;
    char friendid[CARRIER_MAX_ID_LEN + 1];
    TransactedCallback *tcb;
    CarrierFriendInviteResponseCallback *callback_func;
    void *callback_ctxt;
    int64_t tid;
    size_t totalsz;
    int status;
    const char *bundle;
    const char *name;
    const void *data = NULL;
    const char *reason = NULL;
    size_t bundle_len;
    size_t reason_len = 0;
    size_t data_len = 0;
    bool need_add = false;
    TransactedAssembly *irsp = NULL;

    assert(w);
    assert(friend_number != UINT32_MAX);
    assert(cp);
    assert(packet_get_type(cp) == PACKET_TYPE_INVITE_RESPONSE);

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogE("Carrier: Unknown friend number %u, invite response dropped.",
              friend_number);
        return;
    }

    strcpy(friendid, fi->info.user_info.userid);
    deref(fi);

    tid = packet_get_tid(cp);
    tcb = transacted_callbacks_get(w->tcallbacks, tid);
    if (!tcb) {
        vlogE("Carrier: No transaction to handle invite response.");
        return;
    }

    bundle = packet_get_bundle(cp);
    bundle_len = bundle ? strlen(bundle) + 1 : 0;
    name = packet_get_extension(cp);
    if (name && strlen(name) > CARRIER_MAX_EXTENSION_NAME_LEN) {
        vlogW("Carrier: over-long extension name from %s, dropped.", friendid);
        return;
    }
    totalsz = packet_get_totalsz(cp);
    status = packet_get_status(cp);
    if (status) {
        reason = packet_get_reason(cp);
        if (!reason)
            reason = "";
        reason_len = strlen(reason) + 1;
    } else {
        data = packet_get_raw_data(cp);
        data_len = packet_get_raw_data_length(cp);
    }

    irsp = tassemblies_get(w->tassembly_irsps, &tid);
    if (!irsp) {
        if (totalsz > CARRIER_MAX_INVITE_DATA_LEN) {
            vlogW("Carrier: Received overlong invite request fragment, "
                  "dropped.");
            deref(tcb);
            return;
        }

        irsp = (TransactedAssembly *)rc_zalloc(sizeof(*irsp) + totalsz +
                                            + bundle_len + reason_len, NULL);
        if (!irsp) {
            vlogW("Carrier: Out of memory, invite response fragment dropped.");
            deref(tcb);
            return;
        }

        strcpy(irsp->ext, name ? name : "");
        strcpy(irsp->friendid, friendid);
        irsp->tid = tid;
        irsp->data_len = totalsz;
        irsp->data_off = 0;
        irsp->data = totalsz ? (uint8_t *)(irsp + 1) : NULL;

        if (bundle_len > 0) {
            irsp->bundle = (char *)(irsp + 1) + totalsz;
            strcpy(irsp->bundle, bundle);
        }

        if (reason_len > 0) {
            irsp->reason = (char *)(irsp + 1) + totalsz + bundle_len;
            strcpy(irsp->reason, reason);
        }

        gettimeofday_elapsed(&irsp->expire_time, TASSEMBLY_TIMEOUT);
        need_add = true;
    }

    if ((name && strcmp(irsp->ext, name)) || strcmp(irsp->friendid, friendid) ||
        data_len > INVITE_DATA_UNIT || irsp->data_off + data_len < data_len ||
        irsp->data_off + data_len > irsp->data_len) {
        vlogE("Carrier: Inavlid invite response fragment (or HACKED), dropped.");
        deref(irsp);
        deref(tcb);
        return;
    }

    if (data) {
        memcpy(irsp->data + irsp->data_off, data, data_len);
        irsp->data_off += data_len;
    }

    if (irsp->data_off == irsp->data_len) {
        callback_func = (CarrierFriendInviteResponseCallback *)tcb->callback_func;
        callback_ctxt = tcb->callback_context;
        assert(callback_func);

        transacted_callbacks_remove(w->tcallbacks, tid);

        callback_func(w, friendid, irsp->bundle, status, reason, irsp->data, irsp->data_len,
                      callback_ctxt);

        if (!need_add)
            tassemblies_remove(w->tassembly_irsps, &tid);
        else
            need_add = false;
    }

    if (need_add)
        tassemblies_put(w->tassembly_irsps, irsp);

    deref(irsp);
    deref(tcb);
}

static
void notify_friend_message_cb(uint32_t friend_number, const uint8_t *message,
                              size_t length, void *context)
{
    Carrier *w = (Carrier *)context;
    Packet *cp;

    cp = packet_decode(message, length);
    if (!cp) {
        vlogE("Carrier: Invalid DHT message, dropped.");
        return;
    }

    switch(packet_get_type(cp)) {
    case PACKET_TYPE_MESSAGE:
        handle_friend_message(w, friend_number, cp);
        break;
    case PACKET_TYPE_INVITE_REQUEST:
        handle_invite_request(w, friend_number, cp);
        break;
    case PACKET_TYPE_INVITE_RESPONSE:
        handle_invite_response(w, friend_number, cp);
        break;
    case PACKET_TYPE_BULKMSG:
        handle_friend_bulkmsg(w, friend_number, cp);
        break;
    case PACKET_TYPE_MAILBOX_PERMIT: {
        FriendInfo *fi = friends_get(w->friends, friend_number);
        if (fi) {
            char from[CARRIER_MAX_ID_LEN + 1];
            strcpy(from, fi->info.user_info.userid);
            deref(fi);
            handle_permit_packet(w, from, cp);
        }
        break;
    }
    default:
        vlogE("Carrier: Unknown DHT message, dropped.");
        break;
    }

    packet_free(cp);
}

static
void notify_friend_read_receipt_cb(uint32_t friend_number, uint32_t msgid,
                                   void *context)
{
    Carrier *w = (Carrier *)context;
    UnconfirmedMsg *item;

    item = unconfirmed_remove(w->unconfirmed, msgid);
    if (!item)
        return;

    if (item->callback)
        item->callback(item->msgid, CarrierReceipt_ByFriend, item->context);

    deref(item);
}

static
void notify_group_invite_cb(uint32_t friend_number, const uint8_t *cookie,
                            size_t len, void *user_data)
{
    FriendInfo *fi;
    Carrier *w = (Carrier *)user_data;

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        vlogW("Carrier: Unknown friend number %u, group invitation dropped.",
              friend_number);
        return;
    }

    if (w->callbacks.group_invite) {
        char friendid[CARRIER_MAX_ID_LEN + 1];

        strcpy(friendid, fi->info.user_info.userid);
        w->callbacks.group_invite(w, friendid, cookie, len, w->context);
    }

    deref(fi);
}

static
int get_groupid_by_number(Carrier *w, uint32_t group_number,
                          char *groupid_buf, size_t length)
{
    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
    size_t textlen = length;
    int rc;

    assert(length >= CARRIER_MAX_ID_LEN + 1);

    rc = dht_group_get_public_key(&w->dht, group_number, public_key);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    base58_encode(public_key, sizeof(public_key), groupid_buf, &textlen);

    return 0;
}

static
int get_peerid_by_number(Carrier *w, uint32_t group_number,
                         uint32_t peer_number, char *peerid_buf, size_t length)
{
    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
    size_t textlen = length;
    int rc;

    assert(length >= CARRIER_MAX_ID_LEN + 1);

    rc = dht_group_get_peer_public_key(&w->dht, group_number, peer_number,
                                       public_key);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    base58_encode(public_key, sizeof(public_key), peerid_buf, &textlen);

    return 0;
}

static
void notify_group_connected_cb(uint32_t group_number, void *user_data)
{
    Carrier *w = (Carrier *)user_data;
    char groupid[CARRIER_MAX_ID_LEN + 1];
    int rc;

    rc = get_groupid_by_number(w, group_number, groupid, sizeof(groupid));
    if (rc < 0) {
        vlogE("Carrier: Unknown group number %u, group connection dropped.",
              group_number);
        return;
    }

    if (w->callbacks.group_callbacks.group_connected)
        w->callbacks.group_callbacks.group_connected(w, groupid, w->context);
}

static
void notify_group_message_cb(uint32_t group_number, uint32_t peer_number,
                             const uint8_t *msg, size_t len, void *user_data)
{
    Carrier *w = (Carrier *)user_data;
    char groupid[CARRIER_MAX_ID_LEN + 1];
    char peerid[CARRIER_MAX_ID_LEN + 1];
    int rc;

    rc = get_groupid_by_number(w, group_number, groupid, sizeof(groupid));
    if (rc < 0) {
        vlogE("Carrier: Unknown group number %u, group message dropped.",
              group_number);
        return;
    }

    rc = get_peerid_by_number(w, group_number, peer_number, peerid,
                              sizeof(peerid));
    if (rc < 0) {
        vlogE("Carrier: Unknown peer number %u, group message dropped.",
              peer_number);
        return;
    }

    if (w->callbacks.group_callbacks.group_message)
        w->callbacks.group_callbacks.group_message(w, groupid, peerid,
                                                  msg, len, w->context);
}

static
void notify_group_title_cb(uint32_t group_number, uint32_t peer_number,
                           const uint8_t *title, size_t length, void *user_data)
{
    Carrier *w = (Carrier *)user_data;
    char groupid[CARRIER_MAX_ID_LEN + 1];
    char peerid[CARRIER_MAX_ID_LEN + 1];
    int rc;

    if (peer_number == UINT32_MAX) {
        vlogI("Carrier: Do not notify newly joined peer about the group name.");
        return;
    }

    rc = get_groupid_by_number(w, group_number, groupid, sizeof(groupid));
    if (rc < 0) {
        vlogE("Carrier: Unknown group number %u, group titile change event "
              "dropped.", group_number);
        return;
    }

    rc = get_peerid_by_number(w, group_number, peer_number, peerid,
                              sizeof(peerid));
    if (rc < 0) {
        vlogE("Carrier: Unknown peer number %u, group titile change event "
              "dropped.", peer_number);
        return;
    }

    if (w->callbacks.group_callbacks.group_title)
        w->callbacks.group_callbacks.group_title(w, groupid, peerid,
                                                length ?
                                                (const char *)title : "",
                                                w->context);

    store_persistence_data(w);
}

static
void notify_group_peer_name_cb(uint32_t group_number, uint32_t peer_number,
                               const uint8_t *name, size_t length,
                               void *user_data)
{
    Carrier *w = (Carrier *)user_data;
    char groupid[CARRIER_MAX_ID_LEN + 1];
    char peerid[CARRIER_MAX_ID_LEN + 1];
    int rc;

    rc = get_groupid_by_number(w, group_number, groupid, sizeof(groupid));
    if (rc < 0) {
        vlogE("Carrier: Unknown group number %u, group peer name change event "
              "dropped.", group_number);
        return;
    }

    rc = get_peerid_by_number(w, group_number, peer_number, peerid,
                              sizeof(peerid));
    if (rc < 0) {
        vlogE("Carrier: Unknown peer number %u, group peer name change event "
              "dropped.", peer_number);
        return;
    }

    if (w->callbacks.group_callbacks.peer_name)
        w->callbacks.group_callbacks.peer_name(w, groupid, peerid,
                                               length ? (char *)name : "",
                                               w->context);

    store_persistence_data(w);
}

static
void notify_group_peer_list_changed_cb(uint32_t group_number, void *user_data)
{
    Carrier *w = (Carrier *)user_data;
    char groupid[CARRIER_MAX_ID_LEN + 1];
    int rc;

    rc = get_groupid_by_number(w, group_number, groupid, sizeof(groupid));
    if (rc < 0) {
        vlogE("Carrier: Unknown group number %u, group titile change event "
              "dropped.", group_number);
        return;
    }

    if (w->callbacks.group_callbacks.peer_list_changed)
        w->callbacks.group_callbacks.peer_list_changed(w, groupid, w->context);

    store_persistence_data(w);
}

static void connect_to_bootstraps(Carrier *w)
{
    int i;

    for (i = 0; i < w->pref.bootstrap_size; i++) {
        BootstrapNodeBuf *bi = &w->pref.bootstrap_nodes[i];
        char id[CARRIER_MAX_ID_LEN + 1] = {0};
        size_t id_len = sizeof(id);
        int rc;

        base58_encode(bi->public_key, DHT_PUBLIC_KEY_SIZE, id, &id_len);
        rc = _dht_bootstrap(&w->dht, bi->ipv4, bi->ipv6, bi->port, bi->public_key);
        if (rc < 0) {
            vlogW("Carrier: Try to connect to bootstrap "
                  "[ipv4:%s, ipv6:%s, port:%d, public_key:%s] error.",
                  *bi->ipv4 ? bi->ipv4 : "N/A", *bi->ipv6 ? bi->ipv6 : "N/A",
                  bi->port, id);
        } else {
            vlogT("Carrier: Try to connect to bootstrap "
                  "[ipv4:%s, ipv6:%s, port:%" PRIu16 ", public_key:%s] succeess.",
                  bi->ipv4 ? bi->ipv4 : "N/A", bi->ipv6 ? bi->ipv6 : "N/A",
                  bi->port, id);
        }
    }
}

void carrier_set_network_suspended(Carrier *w, bool suspended)
{
    if (!w)
        return;

    pthread_mutex_lock(&w->network_suspend_lock);
    w->network_suspended = suspended;
    if (!suspended)
        pthread_cond_signal(&w->network_resume);
    pthread_mutex_unlock(&w->network_suspend_lock);
}

static void wait_for_network_resume(Carrier *w)
{
    pthread_mutex_lock(&w->network_suspend_lock);
    bool suspended = w->network_suspended;
    pthread_mutex_unlock(&w->network_suspend_lock);
    if (!suspended)
        return;

    dht_suspend(&w->dht, &w->dht_callbacks);
    notify_connection_cb(false, w);
    vlogI("Carrier: networking suspended");

    pthread_mutex_lock(&w->network_suspend_lock);
    while (w->network_suspended && !w->quit)
        pthread_cond_wait(&w->network_resume, &w->network_suspend_lock);
    bool quitting = w->quit;
    pthread_mutex_unlock(&w->network_suspend_lock);

    if (!quitting) {
        vlogI("Carrier: resuming networking");
        carrier_network_changed(w);
        do_network_recovery(w);
        if (w->connector)
            express_enqueue_pull_messages(w->connector);
    }
}

int carrier_run(Carrier *w, int interval)
{
    if (!w || interval < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (interval == 0)
        interval = 1000; // in milliseconds.

    ref(w);

    w->dht_callbacks.notify_connection = notify_connection_cb;
    w->dht_callbacks.notify_friend_desc = notify_friend_description_cb;
    w->dht_callbacks.notify_friend_connection = notify_friend_connection_cb;
    w->dht_callbacks.notify_friend_status = notify_friend_status_cb;
    w->dht_callbacks.notify_friend_request = carrier_notify_friend_request;
    w->dht_callbacks.notify_friend_message = notify_friend_message_cb;
    w->dht_callbacks.notify_friend_read_receipt = notify_friend_read_receipt_cb;
    w->dht_callbacks.notify_group_invite = notify_group_invite_cb;
    w->dht_callbacks.notify_group_connected = notify_group_connected_cb;
    w->dht_callbacks.notify_group_message = notify_group_message_cb;
    w->dht_callbacks.notify_group_title = notify_group_title_cb;
    w->dht_callbacks.notify_group_peer_name = notify_group_peer_name_cb;
    w->dht_callbacks.notify_group_peer_list_changed = notify_group_peer_list_changed_cb;
    w->dht_callbacks.context = w;

    notify_friends(w);

    w->running = 1;
    mailbox_start(w->mailbox);

    connect_to_bootstraps(w);
    w->net_connected = false;
    w->net_down_since = monotonic_ms();
    w->net_last_recovery = w->net_down_since;
    w->net_recovery_wait = NET_RECOVERY_FIRST_MS;

    while(!w->quit) {
        wait_for_network_resume(w);
        if (w->quit)
            break;

        int idle_interval;
        struct timeval expire;
        struct timeval check;
        struct timeval tmp;
        bool conn_made;

        gettimeofday(&expire, NULL);

        idle_interval = dht_iteration_idle(&w->dht);
        if (idle_interval > interval)
            idle_interval = interval;

        tmp.tv_sec = 0;
        tmp.tv_usec = idle_interval * 1000;

        timeradd(&expire, &tmp, &expire);

        do_friend_events(w);
        do_tassemblies_expire(w->tassembly_ireqs);
        do_tassemblies_expire(w->tassembly_irsps);
        do_transacted_callabcks_expire(w);
        do_bulkmsgs_expire(w->bulkmsgs);
        do_express_expire(w);
        do_unconfirmed_expire(w);
        do_persistence_expire(w);
        do_mailbox(w);

        if (idle_interval > 0)
            notify_idle(w);

        gettimeofday(&check, NULL);

        if (timercmp(&expire, &check, >)) {
            timersub(&expire, &check, &tmp);
            usleep(tmp.tv_usec);
        }

        do_network_recovery(w);
        dht_iterate(&w->dht, &w->dht_callbacks);
    }

    w->running = 0;

    store_persistence_data(w);

    deref(w);

    return 0;
}

char *carrier_get_address(Carrier *w, char *address, size_t length)
{
    if (!w || !address || !length) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    if (strlen(w->base58_addr) >= length) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_BUFFER_TOO_SMALL));
        return NULL;
    }

    strcpy(address, w->base58_addr);
    return address;
}

char *carrier_get_nodeid(Carrier *w, char *nodeid, size_t len)
{
    if (!w || !nodeid || !len) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return NULL;
    }

    if (strlen(w->me.userid) >= len) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_BUFFER_TOO_SMALL));
        return NULL;
    }

    strcpy(nodeid, w->me.userid);
    return nodeid;
}

char *carrier_get_userid(Carrier *w, char *userid, size_t len)
{
    return carrier_get_nodeid(w, userid, len);
}

int carrier_set_client_info(Carrier *w, const CarrierClientInfo *info)
{
    int rc;

    if (!w || !info ||
        !FIELD_TERMINATED(info->platform) ||
        !FIELD_TERMINATED(info->os_version) ||
        !FIELD_TERMINATED(info->app_version)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    w->me_client = *info;
    if (w->me_client.proto_version < CARRIER_AGENTNET_PROTO_VERSION)
        w->me_client.proto_version = CARRIER_AGENTNET_PROTO_VERSION;
    if (!*w->me_client.platform)
        strncpy(w->me_client.platform, default_platform(),
                sizeof(w->me_client.platform) - 1);

    rc = publish_self_desc(w);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }
    store_persistence_data(w);
    return 0;
}

int carrier_get_client_info(Carrier *w, CarrierClientInfo *info)
{
    if (!w || !info) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    *info = w->me_client;
    return 0;
}

static FriendInfo *lookup_friend(Carrier *w, const char *friendid)
{
    uint32_t friend_number;
    FriendInfo *fi;
    int rc;

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return NULL;
    }
    fi = friends_get(w->friends, friend_number);
    if (!fi)
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
    return fi;
}

int carrier_get_friend_client_info(Carrier *w, const char *friendid,
                                   CarrierClientInfo *info)
{
    FriendInfo *fi;

    if (!w || !friendid || !*friendid || !info) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    fi = lookup_friend(w, friendid);
    if (!fi)
        return -1;
    *info = fi->client;
    deref(fi);
    return 0;
}

int carrier_set_self_profile_ext(Carrier *w, const CarrierProfileExt *ext)
{
    CarrierProfileExt previous;
    int rc;

    if (!w || !ext ||
        !FIELD_TERMINATED(ext->avatar_url) ||
        !FIELD_TERMINATED(ext->url) ||
        !FIELD_TERMINATED(ext->ens) ||
        !FIELD_TERMINATED(ext->extra)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    previous = w->me_ext;
    w->me_ext = *ext;
    rc = publish_self_desc(w);
    if (rc < 0) {
        w->me_ext = previous;
        carrier_set_error(rc);
        return -1;
    }
    store_persistence_data(w);
    return 0;
}

int carrier_get_self_profile_ext(Carrier *w, CarrierProfileExt *ext)
{
    if (!w || !ext) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    *ext = w->me_ext;
    return 0;
}

int carrier_get_friend_profile_ext(Carrier *w, const char *friendid,
                                   CarrierProfileExt *ext)
{
    FriendInfo *fi;

    if (!w || !friendid || !*friendid || !ext) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    fi = lookup_friend(w, friendid);
    if (!fi)
        return -1;
    *ext = fi->ext;
    deref(fi);
    return 0;
}

int carrier_identity_sign(Carrier *w, const uint8_t *message, size_t length,
                          uint8_t signature[CARRIER_IDENTITY_SIGNATURE_BYTES])
{
    uint8_t secret[CARRIER_IDENTITY_SECRET_BYTES];
    int rc;

    if (!w || !message || length == 0 || !signature) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    dht_self_get_secret_key(&w->dht, secret);
    rc = xeddsa_sign(signature, secret, message, length, NULL);
    sodium_memzero(secret, sizeof(secret));
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_ENCRYPT));
        return -1;
    }
    return 0;
}

int carrier_identity_verify(const char *userid, const uint8_t *message, size_t length,
                            const uint8_t signature[CARRIER_IDENTITY_SIGNATURE_BYTES])
{
    uint8_t pk[DHT_PUBLIC_KEY_SIZE];

    if (!userid || !*userid || !message || length == 0 || !signature ||
        base58_decode(userid, strlen(userid), pk, sizeof(pk)) != DHT_PUBLIC_KEY_SIZE) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    return xeddsa_verify(pk, message, length, signature);
}

int carrier_export_secret_key(Carrier *w, uint8_t secret[CARRIER_IDENTITY_SECRET_BYTES])
{
    if (!w || !secret) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    dht_self_get_secret_key(&w->dht, secret);
    return 0;
}

int carrier_identity_create_auth_proof(
        Carrier *w,
        const uint8_t server_public_key[32],
        const uint8_t *transcript,
        size_t transcript_len,
        uint8_t proof[CARRIER_IDENTITY_AUTH_PROOF_BYTES])
{
    static const char domain[] = "RSP-CARRIER-AUTH-KEY/1";
    uint8_t identity_secret[crypto_box_SECRETKEYBYTES];
    uint8_t shared_key[crypto_box_BEFORENMBYTES];
    uint8_t auth_key[crypto_auth_hmacsha256_KEYBYTES];
    int rc = -1;

    if (!w || !server_public_key || !transcript || transcript_len == 0 ||
            transcript_len > 65536 || !proof) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    dht_self_get_secret_key(&w->dht, identity_secret);
    if (crypto_box_beforenm(shared_key, server_public_key, identity_secret) != 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_ENCRYPT));
        goto cleanup;
    }

    if (hmac_sha256(shared_key, sizeof(shared_key), domain, sizeof(domain) - 1,
                    auth_key, sizeof(auth_key)) != sizeof(auth_key) ||
            hmac_sha256(auth_key, sizeof(auth_key), transcript, transcript_len,
                    proof, CARRIER_IDENTITY_AUTH_PROOF_BYTES) !=
                    CARRIER_IDENTITY_AUTH_PROOF_BYTES) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_ENCRYPT));
        goto cleanup;
    }

    carrier_set_error(0);
    rc = 0;

cleanup:
    sodium_memzero(identity_secret, sizeof(identity_secret));
    sodium_memzero(shared_key, sizeof(shared_key));
    sodium_memzero(auth_key, sizeof(auth_key));
    if (rc != 0)
        sodium_memzero(proof, CARRIER_IDENTITY_AUTH_PROOF_BYTES);
    return rc;
}

int carrier_set_self_nospam(Carrier *w, uint32_t nospam)
{
    int rc;

    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    dht_self_set_nospam(&w->dht, nospam);

    rc = dht_get_self_info(&w->dht, get_self_info_cb, w);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    store_persistence_data(w);

    return 0;
}

int carrier_get_self_nospam(Carrier *w, uint32_t *nospam)
{
    if (!w || !nospam) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    *nospam = dht_self_get_nospam(&w->dht);

    return 0;
}

int carrier_set_self_info(Carrier *w, const CarrierUserInfo *info)
{
    Packet *cp;
    uint8_t *data;
    size_t data_len;
    bool did_changed = false;
    bool cut = false;
    CarrierUserInfo ui;

    if (!w || !info) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (strncmp(info->userid, w->me.userid, sizeof(info->userid)) != 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    /* Work on a bounded copy: a field of the caller's struct that is over
     * its limit (so not terminated inside its array) is truncated, never
     * read or copied past its end. */
    memset(&ui, 0, sizeof(ui));
    copy_peer_str(ui.userid, sizeof(ui.userid), w->me.userid);
    ui.has_avatar = info->has_avatar;
#define SELF_FIELD(field) \
    cut |= copy_fixed_field(ui.field, sizeof(ui.field), info->field, sizeof(info->field))
    SELF_FIELD(name);
    SELF_FIELD(description);
    SELF_FIELD(gender);
    SELF_FIELD(phone);
    SELF_FIELD(email);
    SELF_FIELD(region);
#undef SELF_FIELD
    if (cut)
        vlogW("Carrier: self info field over its length limit, truncated.");
    info = &ui;

    cp = packet_create(PACKET_TYPE_USERINFO, NULL);
    if (!cp) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return -1;
    }

    if (info->has_avatar != w->me.has_avatar ||
        strcmp(info->name, w->me.name) ||
        strcmp(info->description, w->me.description) ||
        strcmp(info->gender, w->me.gender) ||
        strcmp(info->phone, w->me.phone) ||
        strcmp(info->email, w->me.email) ||
        strcmp(info->region, w->me.region)) {
        did_changed = true;
    } else {
        packet_free(cp);
    }

    if (did_changed) {
        if (strcmp(info->name, w->me.name)) {
            int rc = dht_self_set_name(&w->dht, (uint8_t *)info->name,
                                       strlen(info->name) + 1);
            if (rc) {
                packet_free(cp);
                carrier_set_error(rc);
                return -1;
            }
        }

        packet_set_has_avatar(cp, !!info->has_avatar);
        packet_set_name(cp, info->name);
        packet_set_descr(cp, info->description);
        packet_set_gender(cp, info->gender);
        packet_set_phone(cp, info->phone);
        packet_set_email(cp, info->email);
        packet_set_region(cp, info->region);
        apply_self_ext_to_packet(w, cp);

        data = packet_encode(cp, &data_len);
        packet_free(cp);

        if (!data) {
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return -1;
        }

        if (data_len > CARRIER_MAX_USERINFO_PACKET_LEN) {
            free(data);
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
            return -1;
        }

        /* Use tox status message as user information. The total length of
           user information is about 700, far less than the max length
           value of status message (1007).
         */
        w->me.has_avatar = info->has_avatar;
        copy_peer_str(w->me.name, sizeof(w->me.name), info->name);
        copy_peer_str(w->me.description, sizeof(w->me.description), info->description);
        copy_peer_str(w->me.gender, sizeof(w->me.gender), info->gender);
        copy_peer_str(w->me.phone, sizeof(w->me.phone), info->phone);
        copy_peer_str(w->me.email, sizeof(w->me.email), info->email);
        copy_peer_str(w->me.region, sizeof(w->me.region), info->region);
        dht_self_set_desc(&w->dht, data, data_len);

        store_persistence_data(w);

        free(data);
    }

    return 0;
}

int carrier_get_self_info(Carrier *w, CarrierUserInfo *info)
{
    if (!w || !info) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    memcpy(info, &w->me, sizeof(CarrierUserInfo));

    return 0;
}

int carrier_set_self_presence(Carrier *w, CarrierPresenceStatus status)
{
    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (status < CarrierPresenceStatus_None ||
        status > CarrierPresenceStatus_Busy) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    dht_self_set_status(&w->dht, (int)status);

    return 0;
}

int carrier_get_self_presence(Carrier *w, CarrierPresenceStatus *status)
{
    int presence_status;

    if (!w || !status) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    presence_status = dht_self_get_status(&w->dht);

    if (presence_status < CarrierPresenceStatus_None)
        *status = CarrierPresenceStatus_None;
    else if (presence_status > CarrierPresenceStatus_Busy)
        *status = CarrierPresenceStatus_None;
    else
        *status = (CarrierPresenceStatus)presence_status;

    return 0;
}

bool carrier_is_ready(Carrier *w)
{
    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return false;
    }

    carrier_set_error(0);
    return w->is_ready;
}

int carrier_get_friends(Carrier *w,
                    CarrierFriendsIterateCallback *callback, void *context)
{
    linked_hashtable_iterator_t it;

    if (!w || !callback) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    friends_iterate(w->friends, &it);
    while(friends_iterator_has_next(&it)) {
        FriendInfo *fi;

        if (friends_iterator_next(&it, &fi) == 1) {
            CarrierFriendInfo wfi;

            memcpy(&wfi, &fi->info, sizeof(CarrierFriendInfo));
            deref(fi);

            if (!callback(&wfi, context))
                return 0;
        }
    }

    /* Friend list is end */
    callback(NULL, context);

    return 0;
}

int carrier_get_friend_info(Carrier *w, const char *friendid,
                        CarrierFriendInfo *info)
{
    uint32_t friend_number;
    FriendInfo *fi;
    int rc;

    if (!w || !friendid || !*friendid || !info) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }
    assert(!strcmp(friendid, fi->info.user_info.userid));

    memcpy(info, &fi->info, sizeof(CarrierFriendInfo));

    deref(fi);

    return 0;
}

int carrier_set_friend_label(Carrier *w,
                         const char *friendid, const char *label)
{
    uint32_t friend_number;
    FriendInfo *fi;
    int rc;

    if (!w || !friendid || !*friendid) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (label && strlen(label) > CARRIER_MAX_USER_NAME_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }
    assert(!strcmp(friendid, fi->info.user_info.userid));

    copy_peer_str(fi->info.label, sizeof(fi->info.label), label);

    deref(fi);

    store_persistence_data(w);

    return 0;
}

bool carrier_is_friend(Carrier *w, const char *userid)
{
    uint32_t friend_number;
    int rc;

    if (!w || !userid || !*userid) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return false;
    }

    rc = get_friend_number(w, userid, &friend_number);
    if (rc < 0 || friend_number == UINT32_MAX) {
        carrier_set_error(rc);
        return false;
    }

    carrier_set_error(0);
    return !!friends_exist(w->friends, friend_number);
}

int carrier_add_friend(Carrier *w, const char *address, const char *hello)
{
    uint32_t friend_number;
    FriendInfo *fi;
    uint8_t addr[DHT_ADDRESS_SIZE];
    Packet *cp;
    uint8_t *data;
    size_t data_len;
    size_t _len;
    int rc;

    if (!w || !hello || !*hello || !address || !*address) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!is_valid_address(address)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!strcmp(address, w->base58_addr)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    base58_decode(address, strlen(address), addr, sizeof(addr));

    cp = packet_create(PACKET_TYPE_FRIEND_REQUEST, NULL);
    if (!cp) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return -1;
    }

    packet_set_name(cp, w->me.name);
    packet_set_descr(cp, w->me.description);
    packet_set_hello(cp, hello);
    /* Requester's avatar (2026-11-01): the punk id (userinfo gender) and a
     * short custom avatar URL, so the receiver can draw us before accepting.
     * Empty values are not written; a URL over the request limit is left to
     * userinfo once we are friends. */
    packet_set_gender(cp, w->me.gender);
    if (strlen(w->me_ext.avatar_url) <= CARRIER_MAX_FRIEND_REQUEST_AVATAR_URL_LEN)
        packet_set_avatar_url(cp, w->me_ext.avatar_url);

    {
        bool dropped = false;
        data = packet_encode_fit(cp, CARRIER_MAX_FRIEND_REQUEST_PACKET_LEN,
                                 &data_len, &dropped);
        if (dropped)
            vlogW("Carrier: friend request to %s over %d bytes, avatar_url left out.",
                  address, CARRIER_MAX_FRIEND_REQUEST_PACKET_LEN);
    }
    packet_free(cp);

    if (!data) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return -1;
    }

    rc = dht_get_friend_number(&w->dht, addr, &friend_number);
    if (rc < 0 && rc != CARRIER_DHT_ERROR(ERROR_NOT_EXIST)) {
        carrier_set_error(rc);
        free(data);
        return -1;
    }

    if (rc == 0) { // friend already exist.
        rc = dht_friend_add(&w->dht, addr, data, data_len, &friend_number);
        free(data);

        if (rc < 0) {
            carrier_set_error(rc);
            return -1;
        }
        return 0;
    }

    // this is the first time send friend request.
    fi = (FriendInfo *)rc_zalloc(sizeof(FriendInfo), NULL);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        free(data);
        return -1;
    }

    rc = dht_friend_add(&w->dht, addr, data, data_len, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        free(data);
        deref(fi);
        return -1;
    }

    if (w->connector) {
        rc = express_enqueue_post_request(w->connector, address, data, data_len);
        if (rc < 0)
            vlogW("Carrier: Enqueue offline friend request error (%d)", rc);
    }

    free(data);

    _len = sizeof(fi->info.user_info.userid);
    base58_encode(addr, DHT_PUBLIC_KEY_SIZE, fi->info.user_info.userid, &_len);

    fi->friend_number = friend_number;
    fi->info.presence = CarrierPresenceStatus_None;
    fi->info.status   = CarrierConnectionStatus_Disconnected;
    friends_put(w->friends, fi);

    notify_friend_changed(w, &fi->info, handle_add_friend_cb);

    // Mailbox permits: rule 2 for a removed user added again; the permit
    // itself goes out when the friend first connects (add-and-connect).
    if (w->mailbox)
        mailbox_on_readded(w->mailbox, fi->info.user_info.userid, 0);

    deref(fi);

    return 0;
}

int carrier_accept_friend(Carrier *w, const char *userid)
{
    uint32_t friend_number = UINT32_MAX;
    uint8_t pubkey[DHT_PUBLIC_KEY_SIZE];
    FriendInfo *fi;
    int rc;

    if (!w || !userid || !*userid) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!is_valid_key(userid)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (strcmp(userid, w->me.userid) == 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, userid, &friend_number);
    if (rc == 0 && friend_number != UINT32_MAX) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_ALREADY_EXIST));
        return -1;
    }

    fi = (FriendInfo *)rc_zalloc(sizeof(FriendInfo), NULL);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return -1;
    }

    base58_decode(userid, strlen(userid), pubkey, sizeof(pubkey));
    rc = dht_friend_add_norequest(&w->dht, pubkey, &friend_number);
    if (rc < 0) {
        deref(fi);
        carrier_set_error(rc);
        return -1;
    }

    strcpy(fi->info.user_info.userid, userid);

    fi->friend_number = friend_number;
    fi->info.presence = CarrierPresenceStatus_None;
    fi->info.status   = CarrierConnectionStatus_Disconnected;

    friends_put(w->friends, fi);

    notify_friend_changed(w, &fi->info, handle_add_friend_cb);
    deref(fi);

    // Offline messages this sender posted before being accepted were held
    // by the Express connector; let it deliver them now.
    if (w->connector)
        express_enqueue_hold_release(w->connector);

    // Mailbox permits: a removed user accepted again loses its floor unless
    // it is known to hold permits (rule 2; a new friend's proto is not known
    // yet, so 0); then it gets a permit (issued > any floor in any case).
    if (w->mailbox) {
        mailbox_on_readded(w->mailbox, userid, 0);
        issue_and_deliver_permit(w, userid);
    }

    return 0;
}

int carrier_remove_friend(Carrier *w, const char *friendid)
{
    return carrier_remove_friend_ex(w, friendid, 0);
}

int carrier_remove_friend_ex(Carrier *w, const char *friendid, uint32_t flags)
{
    uint32_t friend_number;
    FriendInfo *fi;
    int rc;

    if (!w || !friendid || !*friendid || (flags & ~CARRIER_REMOVE_FRIEND_SILENT)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!is_valid_key(friendid)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    fi = friends_remove(w->friends, friend_number);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    dht_friend_delete(&w->dht, friend_number);

    // Mailbox floor for the removed user, PUT to the registry (queued and
    // retried). No removed-you notice in v1.1, whatever the flags.
    if (w->mailbox)
        mailbox_on_removed(w->mailbox, friendid);

    notify_friend_changed(w, &fi->info, handle_remove_friend_cb);
    deref(fi);

    return 0;
}

int carrier_set_mailbox_registry(Carrier *w, const char *url)
{
    if (!w || !w->mailbox || mailbox_set_registry_url(w->mailbox, url) < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    return 0;
}

static void parse_address(const char *addr, char **userid, char **ext)
{
    char *colon_pos = NULL;

    assert(addr);
    assert(userid);
    assert(ext);

    /* Parse address with scheme like 'userid:extension' */
    *userid = (char *)addr;

    colon_pos = strchr(addr, ':');
    if (colon_pos) {
        *ext = colon_pos+1;
        *colon_pos = 0;
    } else {
        *ext = NULL;
    }
}

static int send_general_message(Carrier *w, uint32_t friend_number,
                                    const void *msg, size_t len,
                                    const char *ext_name,
                                    uint32_t msgid)
{
    Packet *cp;
    uint8_t *data;
    size_t data_len;
    int rc;

    cp = packet_create(PACKET_TYPE_MESSAGE, ext_name);
    if (!cp)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    packet_set_raw_data(cp, msg, len);

    data = packet_encode(cp, &data_len);
    packet_free(cp);

    if (!data)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    rc = dht_friend_message(&w->dht, friend_number, data, data_len, msgid);
    free(data);

    return rc;
}

static int64_t generate_tid(void)
{
    int64_t tid;

    do {
        tid = time(NULL);
        tid += rand();
    } while (tid == 0);

    return tid;
}

static int send_bulk_message(Carrier *w, uint32_t friend_number,
                                 const void *msg, size_t len,
                                 const char *ext_name,
                                 uint32_t msgid)
{
    Packet *cp;
    int64_t tid;
    uint8_t *data;
    size_t data_len;
    char *pos = (char *)msg;
    size_t left = len;
    int index = 0;
    int rc;

    tid = generate_tid();

    do {
        size_t send_len;

        cp = packet_create(PACKET_TYPE_BULKMSG, ext_name);
        if (!cp)
            return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

        packet_set_tid(cp, &tid);
        ++index;

        if (left < CARRIER_MAX_APP_MESSAGE_LEN)
            send_len = left;
        else
            send_len = CARRIER_MAX_APP_MESSAGE_LEN;

        packet_set_totalsz(cp, (index == 1)? left : 0);
        packet_set_raw_data(cp, pos, send_len);

        pos  += send_len;
        left -= send_len;

        data = packet_encode(cp, &data_len);
        packet_free(cp);

        if (!data)
            return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

        rc = dht_friend_message(&w->dht, friend_number, data, data_len, !left ? msgid : 0);
        free(data);

    } while (left > 0 && !rc);

    return rc;
}

static int send_express_message(Carrier *w, const char *userid,
                                uint32_t msgid, const void *msg, size_t len,
                                const char *ext_name)
{
    Packet *cp;
    uint8_t *data;
    size_t data_len;
    int rc;

    assert(w->connector);

    cp = packet_create(PACKET_TYPE_MESSAGE, ext_name);
    if (!cp)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    packet_set_raw_data(cp, msg, len);

    data = packet_encode(cp, &data_len);
    packet_free(cp);

    if (!data)
        return CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY);

    rc = express_enqueue_post_message_with_receipt(w->connector, userid, data, data_len, msgid);
    free(data);

    if (rc < 0)
        vlogW("Carrier: Enqueu offline friend message error.");

    return 0;
}

/* allow_express: false for frames tied to a live session (file transfer):
 * stale by the time an offline mailbox is pulled, so they go out over the
 * session or not at all. */
static int send_friend_message_internal_ex(Carrier *w, const char *to,
                                           const void *msg, size_t len,
                                           uint32_t msgid, bool allow_express)
{
    char *addr;
    char *userid;
    char *ext_name;
    FriendInfo *fi;
    bool online;
    uint32_t friend_number;
    int rc;

    if (!w || !to || !msg || !len || len > CARRIER_MAX_APP_BULKMSG_LEN ||
        strnlen(to, CARRIER_MAX_ID_LEN + CARRIER_MAX_USER_NAME_LEN + 2) >
            CARRIER_MAX_ID_LEN + 1 + CARRIER_MAX_USER_NAME_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    addr = (char *)alloca(strlen(to) + 1);
    strcpy(addr, to);
    parse_address(addr, &userid, &ext_name);

    if (!is_valid_key(userid)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (ext_name && strlen(ext_name) > CARRIER_MAX_USER_NAME_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (strcmp(userid, w->me.userid) == 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        vlogE("Carrier: Send message to myself not allowed.");
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, userid, &friend_number);
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    fi = friends_get(w->friends, friend_number);
    if (!fi) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    online = (fi->info.status == CarrierConnectionStatus_Connected);

    /* A legacy peer drops a bulk message over its own 5 MB cap without a
     * word; refuse here instead so the caller can shrink or split it. */
    if (len > CARRIER_LEGACY_MAX_APP_BULKMSG_LEN &&
        fi->client.proto_version < 1) {
        vlogW("Carrier: %zu-byte message refused: friend %s is a legacy peer (5 MB cap)",
              len, userid);
        deref(fi);
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    deref(fi);

    if (online) {
        if (len <= CARRIER_MAX_APP_MESSAGE_LEN)
            rc = send_general_message(w, friend_number, msg, len, ext_name, msgid);
        else
            rc = send_bulk_message(w, friend_number, msg, len, ext_name, msgid);
    } else {
        rc = CARRIER_DHT_ERROR(ERROR_FRIEND_OFFLINE);
    }

    if (rc < 0 && allow_express && w->connector)
        rc = send_express_message(w, userid, msgid, msg, len, ext_name);

    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    return rc;
}

static int send_friend_message_internal(Carrier *w, const char *to,
                                        const void *msg, size_t len,
                                        uint32_t msgid)
{
    return send_friend_message_internal_ex(w, to, msg, len, msgid, true);
}

/*
 * One offline (Express) message, on the carrier thread. Its copy in the
 * Express inbox goes only when this says it was taken: by the application's
 * friend_offline_message (its return value), or, without that callback, as
 * soon as friend_message returns. What can never be delivered (not a friend
 * any more, undecodable, a named extension) counts as taken, as it was
 * always dropped. A core killed before this ran answers nothing: the next
 * run hands the message out again.
 */
static void handle_offline_friend_message_cb(EventBase *base, Carrier *w)
{
    OfflineEvent* event = (OfflineEvent *)base;
    Packet *cp;
    const char* name;
    const void* data;
    size_t len;
    bool taken = true;

    assert(event->timestamp > 0);
    assert(event->length > 0);

    if (!carrier_is_friend(w, event->from)) {
        vlogW("Carrier: Offline message is not from friends, dropped");
        goto done;
    }

    cp = packet_decode(event->data, event->length);
    if (!cp) {
        vlogE("Carrier: Decode offline message content failed, dropped");
        goto done;
    }

    if (packet_get_type(cp) == PACKET_TYPE_MAILBOX_PERMIT) {
        handle_permit_packet(w, event->from, cp);
        packet_free(cp);
        goto done;
    }

    if (packet_get_type(cp) != PACKET_TYPE_MESSAGE) {
        packet_free(cp);
        vlogE("Carrier: Invalid offline message type, dropped");
        goto done;
    }

    name = packet_get_extension(cp);
    data = packet_get_raw_data(cp);
    len  = packet_get_raw_data_length(cp);

    if (data && len > 0 && (!name || !*name)) {
        if (w->callbacks.friend_offline_message)
            taken = w->callbacks.friend_offline_message(w, event->from, data, len,
                                                        event->timestamp, w->context);
        else if (w->callbacks.friend_message)
            w->callbacks.friend_message(w, event->from, data, len, event->timestamp,
                                        true, w->context);
    }

    packet_free(cp);

done:
    if (event->item[0] && w->connector)
        express_offline_message_done(w->connector, event->item, taken);
}

static void notify_offmsg_received(Carrier *w, const char *from,
                                   const uint8_t *msg, size_t len,
                                   uint64_t timestamp, const char *item)
{
    OfflineEvent *event;

    assert(w);
    assert(from && *from);
    assert(msg);
    assert(len);

    event = rc_zalloc(sizeof(OfflineEvent) + len, NULL);
    if (!event) {
        // still on disk: handed out again later
        if (item && w->connector)
            express_offline_message_done(w->connector, item, false);
        return;
    }

    strcpy(event->from, from);
    if (item)
        strncpy(event->item, item, sizeof(event->item) - 1);
    event->timestamp = timestamp;
    event->length = len;
    memcpy(event->data, msg, len);

    event->base.le.data = event;
    event->base.handle = handle_offline_friend_message_cb;
    linked_list_push_tail(w->friend_events, &event->base.le);
    deref(event);
}

static void handle_offline_friend_request_cb(EventBase *base, Carrier *w)
{
    OfflineEvent *event = (OfflineEvent *)base;
    uint8_t pubkey[DHT_PUBLIC_KEY_SIZE] = {0};
    ssize_t len;

    len = base58_decode(event->from, strlen(event->from), pubkey, sizeof(pubkey));
    if (len != (ssize_t)sizeof(pubkey))
        vlogE("Carrier: Base8 decode offline friend request failed.", event->from);
    else
        carrier_notify_friend_request(pubkey, event->data, event->length, w);

    // Handed to the application (or never valid): the Express copy goes. A
    // core killed before this ran answers nothing: the next run hands it out.
    if (event->item[0] && w->connector)
        express_offline_message_done(w->connector, event->item, true);
}

static void notify_offreq_received(Carrier *w, const char *from,
                                   const uint8_t *greeting, size_t len,
                                   uint64_t timestamp, const char *item)
{
    OfflineEvent *event;

    assert(w);
    assert(from && *from);
    assert(greeting);
    assert(len);

    event = rc_zalloc(sizeof(OfflineEvent) + len, NULL);
    if (!event) {
        // still on disk: handed out again later
        if (item && w->connector)
            express_offline_message_done(w->connector, item, false);
        return;
    }
    {
        strcpy(event->from, from);
        if (item)
            strncpy(event->item, item, sizeof(event->item) - 1);
        event->timestamp = timestamp;
        event->length = len;
        memcpy(event->data, greeting, len);

        event->base.le.data = event;
        event->base.handle = handle_offline_friend_request_cb;
        linked_list_push_tail(w->friend_events, &event->base.le);
        deref(event);
    }
}

static void handle_offline_message_receipt_cb(EventBase *base, Carrier *w)
{
    MsgidEvent *event = (MsgidEvent *)base;
    UnconfirmedMsg *item;
    CarrierReceiptState state;

    item = unconfirmed_remove(w->unconfirmed, event->msgid);
    if (!item)
        return;

    if(event->errcode == 0)
        state = CarrierReceipt_Offline;
    else {
        state = CarrierReceipt_Error;
        /* As documented on CarrierReceipt_Error: the callback can read the
         * reason with carrier_get_error(), e.g. ERROR_NOT_FRIEND. */
        carrier_set_error(event->errcode);
    }

    if (item->callback)
        item->callback(item->msgid, state, item->context);

    deref(item);
}

static void notify_offreceipt_received(Carrier *w, const char *to,
                                       ExpressMessageType type,
                                       uint32_t msgid, int errcode)
{
    MsgidEvent *event;

    assert(w);
    assert(to && *to);

    if (type == EXPRESS_FRIEND_REQUEST) {
        vlogI("Carrier: offline request friend %s %s(%x).",
              to, (errcode == 0 ? "success" : "failed"), errcode);
        return;
    }

    event = rc_zalloc(sizeof(MsgidEvent), NULL);
    if (event) {
        strcpy(event->friendid, to);
        event->msgid = msgid;
        event->errcode = errcode;

        event->base.le.data = event;
        event->base.handle = handle_offline_message_receipt_cb;
        linked_list_push_tail(w->friend_events, &event->base.le);
        deref(event);
    }
}

static uint32_t generate_msgid(Carrier *w)
{
    static uint32_t msg_id = 0;
    uint32_t seed;

    (void)w;

    if (msg_id == 0) {
        seed = (uint32_t)((uint64_t)time(NULL) & 0x7fffffffU);
        msg_id = seed == 0 ? 1 : seed;
    }

    msg_id++;
    if (msg_id == 0)
        msg_id = 1;

    return msg_id;
}

static
int send_message_with_receipt_internal(Carrier *w, const char *to,
                                const void *msg, size_t len,
                                uint32_t *msgid,
                                CarrierFriendMessageReceiptCallback *cb,
                                void *context)
{
    UnconfirmedMsg *item;
    uint32_t _msgid;
    int rc;

    /* Checked here, before `to` and the message are copied into the
     * unconfirmed item; the send below checks the rest. */
    if (!w || !to || !*to || !msg || !len || len > CARRIER_MAX_APP_BULKMSG_LEN ||
        strnlen(to, sizeof(item->to)) >= sizeof(item->to)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    item = (UnconfirmedMsg *)rc_zalloc(sizeof(UnconfirmedMsg) + len, NULL);
    if (!item) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
        return -1;
    }

    _msgid = generate_msgid(w);

    copy_peer_str(item->to, sizeof(item->to), to);
    item->callback = cb;
    item->context  = context;
    item->size     = len;
    item->msgid    = _msgid;
    item->offline_sending = 0;
    gettimeofday_elapsed(&item->expire_at, CARRIER_RECEIPT_TIMEOUT_SECONDS);
    memcpy(item->data, msg, len);

    unconfirmed_put(w->unconfirmed, item);

    rc = send_friend_message_internal(w, to, msg, len, _msgid);
    deref(item);
    if (rc < 0) {
        deref(unconfirmed_remove(w->unconfirmed, _msgid));
        return -1;
    }

    if (msgid)
        *msgid = _msgid;

    return 0;
}

int carrier_send_friend_message(Carrier *w, const char *to,
                            const void *message, size_t len,
                            uint32_t *msgid,
                            CarrierFriendMessageReceiptCallback *cb, void *context)
{
    return send_message_with_receipt_internal(w, to, message, len, msgid, cb, context);
}

int carrier_express_pull_now(Carrier *w)
{
    int rc;

    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->connector) {    // no Express node configured
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    rc = express_enqueue_pull_messages(w->connector);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    return 0;
}

int carrier_get_express_status(Carrier *w, char *buf, size_t len)
{
    int rc;

    if (!w || !buf || len == 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->connector) {    // no Express node configured
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    rc = express_get_status(w->connector, buf, len);
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }
    return rc;
}

int carrier_send_friend_message_live(Carrier *w, const char *to,
                                     const void *message, size_t len)
{
    /* No receipt is tracked, so nothing expires into Express later either. */
    return send_friend_message_internal_ex(w, to, message, len, 0, false) < 0 ? -1 : 0;
}

int carrier_invite_friend(Carrier *w, const char *to, const char *bundle,
                      const void *data, size_t len,
                      CarrierFriendInviteResponseCallback *callback,
                      void *context)
{
    char *addr, *userid, *ext_name;
    uint32_t friend_number;
    Packet *cp;
    int rc;
    int64_t tid;
    int index = 0;
    int bundle_len = bundle ? strlen(bundle) : 0;
    char *pos = (char *)data;
    size_t send_len = 0;

    if (!w || (bundle && (!*bundle || bundle_len > CARRIER_MAX_BUNDLE_LEN))
           || !data || !len || len > CARRIER_MAX_INVITE_DATA_LEN || !callback) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!to || !(*to) || strlen(to) >
            (CARRIER_MAX_ID_LEN + sizeof(':') + CARRIER_MAX_EXTENSION_NAME_LEN)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    addr = alloca(strlen(to) + 1);
    strcpy(addr, to);
    parse_address(addr, &userid, &ext_name);

    if (!is_valid_key(userid)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (ext_name && (!(*ext_name) || strlen(ext_name) >
                                     CARRIER_MAX_EXTENSION_NAME_LEN)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, userid, &friend_number);
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    if (!friends_exist(w->friends, friend_number)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    tid = generate_tid();

    do {
        uint8_t *_data;
        size_t _data_len;

        cp = packet_create(PACKET_TYPE_INVITE_REQUEST, ext_name);
        if (!cp) {
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return -1;
        }

        packet_set_tid(cp, &tid);
        ++index;

        if (len > 0) {
            if (bundle) {
                if (len + bundle_len <= INVITE_DATA_UNIT)
                    send_len = len;
                else
                    send_len = INVITE_DATA_UNIT - bundle_len;

                if (index == 1) {
                    packet_set_bundle(cp, bundle);
                    bundle_len = 0;
                }
            } else {
                send_len = (len > INVITE_DATA_UNIT) ? INVITE_DATA_UNIT : len;
            }

            packet_set_totalsz(cp, (index == 1 ? len : 0));
            packet_set_raw_data(cp, pos, send_len);
            pos += send_len;
            len -= send_len;
        }

        _data = packet_encode(cp, &_data_len);
        packet_free(cp);

        if (!_data) {
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return -1;
        }

        if (len == 0) {
            TransactedCallback *tcb;
            tcb = (TransactedCallback *)rc_alloc(sizeof(TransactedCallback) +
                                    (bundle ? strlen(bundle) + 1 : 0), NULL);
            if (!tcb) {
                carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
                free(_data);
                return -1;
            }

            tcb->tid = tid;
            tcb->callback_func = callback;
            tcb->friend_number = friend_number;
            tcb->callback_context = context;
            if (bundle) {
                tcb->bundle = (char*)(tcb + 1);
                strcpy(tcb->bundle, bundle);
            } else {
                tcb->bundle = NULL;
            }

            transacted_callbacks_put(w->tcallbacks, tcb);
            deref(tcb);
        }

        rc = dht_friend_message(&w->dht, friend_number, _data, _data_len, 0);
        free(_data);

        if (rc < 0) {
            if (len == 0)
                transacted_callbacks_remove(w->tcallbacks, tid);

            carrier_set_error(rc);
            return -1;
        }
    } while (len > 0);

    return 0;
}

int carrier_reply_friend_invite(Carrier *w, const char *to, const char *bundle,
                            int status, const char *reason,
                            const void *data, size_t len)
{
    char *addr, *userid, *ext_name;
    uint32_t friend_number;
    int64_t tid;
    int index = 0;
    int bundle_len = bundle ? strlen(bundle) : 0;
    int reason_len = reason ? strlen(reason) : 0;
    char *pos = (char*)data;
    size_t send_len;
    Packet *cp;
    int rc;

    if (!w || (bundle && (!*bundle || bundle_len > CARRIER_MAX_BUNDLE_LEN))) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (status && (!reason || reason_len > CARRIER_MAX_INVITE_REPLY_REASON_LEN
            || data || len > 0)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!status && (reason || !data || !len || len > CARRIER_MAX_INVITE_DATA_LEN)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!to || !(*to) || strlen(to) >
            (CARRIER_MAX_ID_LEN + sizeof(':') + CARRIER_MAX_EXTENSION_NAME_LEN)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    addr = alloca(strlen(to) + 1);
    strcpy(addr, to);
    parse_address(addr, &userid, &ext_name);

    if (!is_valid_key(userid)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (ext_name && (!(*ext_name) || strlen(ext_name) >
                                     CARRIER_MAX_EXTENSION_NAME_LEN)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, userid, &friend_number);
    if (rc < 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    if (!friends_exist(w->friends, friend_number)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
        return -1;
    }

    tid = transaction_history_get_invite(w->thistory, to);
    if (tid == 0) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NO_MATCHED_REQUEST));
        return -1;
    }

    do {
        uint8_t *_data;
        size_t _data_len;

        cp = packet_create(PACKET_TYPE_INVITE_RESPONSE, ext_name);
        if (!cp) {
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return -1;
        }

        packet_set_tid(cp, &tid);
        packet_set_status(cp, status);
        ++index;

        if (index == 1) {
            if (bundle)
                packet_set_bundle(cp, bundle);

            if (status)
                packet_set_reason(cp, reason);
        }

        if (!status && pos && len > 0) {
            if (bundle_len + len <= INVITE_DATA_UNIT)
                send_len = len;
            else {
                send_len = INVITE_DATA_UNIT;
                if (bundle_len > 0) {
                    send_len -= bundle_len;
                    bundle_len = 0;
                }
            }

            packet_set_totalsz(cp, (index == 1 ? len : 0));
            packet_set_raw_data(cp, pos, send_len);

            pos += send_len;
            len -= send_len;
        }

        _data = packet_encode(cp, &_data_len);
        packet_free(cp);

        if (!_data) {
            carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_OUT_OF_MEMORY));
            return -1;
        }

        rc = dht_friend_message(&w->dht, friend_number, _data, _data_len, 0);
        free(_data);

        if (rc < 0) {
            carrier_set_error(rc);
            return -1;
        }
    } while (len > 0);

    transaction_history_remove_invite(w->thistory, to);

    return 0;
}

int carrier_new_group(Carrier *w, char *groupid, size_t length)
{
    uint32_t group_number;
    int rc;

    if (!w || !groupid || length <= CARRIER_MAX_ID_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = dht_group_new(&w->dht, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = get_groupid_by_number(w, group_number, groupid, length);
    if (rc < 0) {
        dht_group_leave(&w->dht, group_number);
        carrier_set_error(rc);
        return -1;
    }

    store_persistence_data(w);

    vlogD("Carrier: Group %s created.", groupid);

    return 0;
}

static
int get_group_number(Carrier *w, const char *groupid, uint32_t *group_number)
{
    uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
    ssize_t len;
    int rc;

    assert(w);
    assert(groupid);
    assert(group_number);

    len = base58_decode(groupid, strlen(groupid), public_key, sizeof(public_key));
    if (len != DHT_PUBLIC_KEY_SIZE) {
        vlogE("Carrier: groupid %s not base58 encoded.", groupid);
        return CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS);
    }

    rc = dht_group_number_by_public_key(&w->dht, public_key, group_number);
    if (rc < 0)
        return CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST);

    return rc;
}

int carrier_leave_group(Carrier *w, const char *groupid)
{
    uint32_t group_number;
    int rc;

    if (!w || !groupid || !*groupid) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_leave(&w->dht, group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    store_persistence_data(w);

    vlogD("Carrier: Leaved from Group %s", groupid);

    return 0;
}

int carrier_group_invite(Carrier *w, const char *groupid, const char *friendid)
{
    uint32_t friend_number;
    uint32_t group_number;
    int rc;

    if (!w || !groupid || !*groupid || !friendid || !*friendid) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_invite(&w->dht, group_number, friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    vlogD("Carrier: Invite friend %s into group %s success", friendid,
          groupid);

    return 0;
}

int carrier_group_join(Carrier *w, const char *friendid, const void *cookie,
                   size_t cookie_len, char *groupid, size_t length)
{
    uint32_t friend_number;
    uint32_t group_number;
    int rc;

    if (!w || !friendid || !*friendid || !cookie || !cookie_len ||
        !groupid || length <= CARRIER_MAX_ID_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_friend_number(w, friendid, &friend_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_join(&w->dht, friend_number, (const uint8_t *)cookie,
                        cookie_len, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = get_groupid_by_number(w, group_number, groupid, length);
    if (rc < 0) {
        dht_group_leave(&w->dht, group_number);
        carrier_set_error(rc);
        return -1;
    }

    vlogD("Carrier: Friend %s joined group %s success", friendid, groupid);

    return 0;
}

int carrier_group_send_message(Carrier *w, const char *groupid, const void *msg,
                           size_t length)
{
    uint32_t group_number;
    int rc;

    if (!w || !groupid || !*groupid || !msg || !length ||
        length > CARRIER_MAX_APP_MESSAGE_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return  -1;
    }

    rc = dht_group_send_message(&w->dht, group_number, msg, length);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    return 0;
}

int carrier_group_get_title(Carrier *w, const char *groupid, char *title,
                        size_t length)
{
    uint32_t group_number;
    int rc;

    if (!w || !groupid || !*groupid || !title || !length) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return  -1;
    }

    memset(title, 0, length);
    rc = dht_group_get_title(&w->dht, group_number, (uint8_t *)title, length);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    return 0;
}

int carrier_group_set_title(Carrier *w, const char *groupid, const char *title)
{
    uint32_t group_number;
    char buf[CARRIER_MAX_GROUP_TITLE_LEN + 1];
    int rc;

    if (!w || !groupid || !*groupid || !title || !*title ||
        strlen(title) > CARRIER_MAX_GROUP_TITLE_LEN) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_get_title(&w->dht, group_number, (uint8_t *)buf, sizeof(buf));
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    if ((rc <= 1 && !*title) || (rc > 1 && strcmp(buf, title) == 0))
        return 0;

    rc = dht_group_set_title(&w->dht, group_number, (uint8_t *)title,
                             strlen(title) + 1);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    store_persistence_data(w);

    return 0;
}

int carrier_group_get_peers(Carrier *w, const char *groupid,
                        CarrierGroupPeersIterateCallback *callback,
                        void *context)
{
    uint32_t group_number;
    uint32_t peer_count;
    uint32_t i;
    int rc;

    if (!w || !groupid || !*groupid || !callback) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_peer_count(&w->dht, group_number, &peer_count);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    for (i = 0; i < peer_count; i++) {
        uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
        CarrierGroupPeer peer;
        size_t text_sz = sizeof(peer.userid);
        char *peerid;

        rc = dht_group_get_peer_name(&w->dht, group_number, i, peer.name,
                                     sizeof(peer.name));
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu name from group:%lu error.",
                  i, group_number);
            continue;
        } else if (rc == 0) {
            peer.name[0] = '\0';
        } else {
            //Dothing.
        }

        rc = dht_group_get_peer_public_key(&w->dht, group_number, i, public_key);
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu public key from group %lu error.",
                  i, group_number);
            continue;
        }

        peerid = base58_encode(public_key, sizeof(public_key), peer.userid,
                               &text_sz);
        if (!peerid) {
            vlogW("Carrier: Convert public key to userid error");
            continue;
        }

        if (!callback(&peer, context))
            return 0;
    }

    rc = dht_group_offline_peer_count(&w->dht, group_number, &peer_count);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    for (i = 0; i < peer_count; i++) {
        uint8_t public_key[DHT_PUBLIC_KEY_SIZE];
        CarrierGroupPeer peer;
        size_t text_sz = sizeof(peer.userid);
        char *peerid;

        rc = dht_group_get_offline_peer_name(&w->dht, group_number, i, peer.name,
                                             sizeof(peer.name));
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu name from group:%lu error.",
                  i, group_number);
            continue;
        } else if (rc == 0) {
            peer.name[0] = '\0';
        } else {
            //Dothing.
        }

        rc = dht_group_get_offline_peer_public_key(&w->dht, group_number, i, public_key);
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu public key from group %lu error.",
                  i, group_number);
            continue;
        }

        peerid = base58_encode(public_key, sizeof(public_key), peer.userid,
                               &text_sz);
        if (!peerid) {
            vlogW("Carrier: Convert public key to userid error");
            continue;
        }

        if (!callback(&peer, context))
            return 0;
    }

    callback(NULL, context);
    return 0;
}

int carrier_group_get_peer(Carrier *w, const char *groupid,
                       const char *peerid, CarrierGroupPeer *peer)
{
    uint8_t peerpk[DHT_PUBLIC_KEY_SIZE];
    uint32_t group_number;
    uint32_t peer_count;
    uint32_t i;
    int rc;

    if (!w || !groupid || !*groupid || !peerid || !*peerid || !peer) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    rc = (int)base58_decode(peerid, strlen(peerid), peerpk, sizeof(peerpk));
    if (rc != sizeof(peerpk)) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    if (!w->is_ready) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_BEING_READY));
        return -1;
    }

    rc = get_group_number(w, groupid, &group_number);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    rc = dht_group_peer_count(&w->dht, group_number, &peer_count);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    for (i = 0; i < peer_count; i++) {
        uint8_t public_key[DHT_PUBLIC_KEY_SIZE];

        rc = dht_group_get_peer_public_key(&w->dht, group_number, i, public_key);
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu name from group:%lu error.",
                  i, group_number);
            continue;
        }

        if (memcmp(peerpk, public_key, sizeof(peerpk)) == 0) {
            memset(peer->name, 0, sizeof(peer->name));
            rc = dht_group_get_peer_name(&w->dht, group_number, i, peer->name,
                                         sizeof(peer->name));
            if (rc < 0) {
                vlogE("Carrier: Get peer %lu name from group:%lu error.", i,
                      group_number);
                carrier_set_error(rc);
                return -1;
            }

            strcpy(peer->userid, peerid);

            return 0;
        }
    }

    rc = dht_group_offline_peer_count(&w->dht, group_number, &peer_count);
    if (rc < 0) {
        carrier_set_error(rc);
        return -1;
    }

    for (i = 0; i < peer_count; i++) {
        uint8_t public_key[DHT_PUBLIC_KEY_SIZE];

        rc = dht_group_get_offline_peer_public_key(&w->dht, group_number, i, public_key);
        if (rc < 0) {
            vlogW("Carrier: Get peer %lu name from group:%lu error.",
                  i, group_number);
            continue;
        }

        if (memcmp(peerpk, public_key, sizeof(peerpk)) == 0) {
            memset(peer->name, 0, sizeof(peer->name));
            rc = dht_group_get_offline_peer_name(&w->dht, group_number, i, peer->name,
                                                 sizeof(peer->name));
            if (rc < 0) {
                vlogE("Carrier: Get peer %lu name from group:%lu error.", i,
                      group_number);
                carrier_set_error(rc);
                return -1;
            }

            strcpy(peer->userid, peerid);

            return 0;
        }
    }

    vlogE("Carrier: Can not find peer (%s) in group (%lu)", peerid, group_number);
    carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_NOT_EXIST));
    return -1;
}

int carrier_get_groups(Carrier *w, CarrierIterateGroupCallback *callback,
                   void *context)
{
    uint32_t group_count;
    uint32_t *group_number_list;
    uint32_t i;

    if (!w || !callback) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    group_count = dht_get_group_count(&w->dht);
    if (!group_count) {
        callback(NULL, context);
        return 0;
    }

    group_number_list = (uint32_t *)alloca(sizeof(uint32_t) * group_count);
    dht_get_group_list(&w->dht, group_number_list);

    for (i = 0; i < group_count; i++) {
        char groupid[CARRIER_MAX_ID_LEN + 1];
        int rc;

        rc = get_groupid_by_number(w, group_number_list[i], groupid,
                                   sizeof(groupid));
        if (rc < 0)
            continue;

        if (!callback(groupid, context))
            return 0;
    }

    callback(NULL, context);
    return 0;
}

int carrier_leave_all_groups(Carrier *w)
{
    uint32_t group_count;
    uint32_t *group_number_list;
    uint32_t i;

    if (!w) {
        carrier_set_error(CARRIER_GENERAL_ERROR(ERROR_INVALID_ARGS));
        return -1;
    }

    group_count = dht_get_group_count(&w->dht);
    if (!group_count)
        return 0;

    group_number_list = (uint32_t *)alloca(sizeof(uint32_t) * group_count);
    dht_get_group_list(&w->dht, group_number_list);

    for (i = 0; i < group_count; i++)
        dht_group_leave(&w->dht, group_number_list[i]);

    return 0;
}
