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

#ifndef __CARRIER_PACKET_H__
#define __CARRIER_PACKET_H__

#include <stdint.h>
#include <stdbool.h>
#include "carrier.h"

typedef struct Packet Packet;

/* WMCP types */
#define PACKET_TYPE_MIN                        1

#define PACKET_TYPE_USERINFO                   3

#define PACKET_TYPE_FRIEND_REQUEST             6
#define PACKET_TYPE_FRIEND_REMOVE              7

#define PACKET_TYPE_MESSAGE                    33
#define PACKET_TYPE_INVITE_REQUEST             34
#define PACKET_TYPE_INVITE_RESPONSE            35
#define PACKET_TYPE_BULKMSG                    36
/* Mailbox permit (spec mailbox-permits v1.1): body = the friendmsg body, msg =
 * the 140 permit bytes. Old clients drop it (unknown type, online and offline). */
#define PACKET_TYPE_MAILBOX_PERMIT             37

#define PACKET_TYPE_MAX                        95

Packet *packet_create(uint8_t type, const char *ext_name);

void packet_free(Packet *packet);

int packet_get_type(Packet *packet);

const char *packet_get_extension(Packet *packet);

const char *packet_get_name(Packet *packet);

const char *packet_get_descr(Packet *packet);

bool packet_get_has_avatar(Packet *packet);

const char *packet_get_gender(Packet *packet);

const char *packet_get_phone(Packet *packet);

const char *packet_get_email(Packet *packet);

const char *packet_get_region(Packet *packet);

/* AgentNet client metadata (appended userinfo fields). proto_version 0 and
 * NULL strings indicate a legacy peer that predates the extension. */
uint32_t packet_get_proto_version(Packet *packet);

const char *packet_get_platform(Packet *packet);

const char *packet_get_os_version(Packet *packet);

const char *packet_get_app_version(Packet *packet);

const char *packet_get_hello(Packet *packet);

int64_t packet_get_tid(Packet *packet);

size_t packet_get_totalsz(Packet *packet);

int packet_get_status(Packet *packet);

const void *packet_get_raw_data(Packet *packet);

size_t packet_get_raw_data_length(Packet *packet);

const char *packet_get_bundle(Packet *packet);

const char *packet_get_reason(Packet *packet);

void packet_set_name(Packet *packet, const char *name);

void packet_set_descr(Packet *packet, const char *descr);

void packet_set_has_avatar(Packet *packet, int has_avatar);

void packet_set_gender(Packet *packet, const char *gender);

void packet_set_phone(Packet *packet, const char *phone);

void packet_set_email(Packet *packet, const char *email);

void packet_set_region(Packet *packet, const char *region);

void packet_set_proto_version(Packet *packet, uint32_t proto_version);

void packet_set_platform(Packet *packet, const char *platform);

/* AgentNet profile extension (userinfo, proto_version >= 2). */
const char *packet_get_avatar_url(Packet *packet);
const char *packet_get_url(Packet *packet);
const char *packet_get_ens(Packet *packet);
const char *packet_get_extra(Packet *packet);
void packet_set_avatar_url(Packet *packet, const char *avatar_url);
void packet_set_url(Packet *packet, const char *url);
void packet_set_ens(Packet *packet, const char *ens);
void packet_set_extra(Packet *packet, const char *extra);

void packet_set_os_version(Packet *packet, const char *os_version);

void packet_set_app_version(Packet *packet, const char *app_version);

void packet_set_hello(Packet *packet, const char *hello);

void packet_set_tid(Packet *packet, int64_t *tid);

void packet_set_totalsz(Packet *packet, size_t totalsz);

void packet_set_status(Packet *packet, int status);

void packet_set_raw_data(Packet *packet, const void *data, size_t len);

void packet_set_bundle(Packet *packet, const char *bundle);

void packet_set_reason(Packet *packet, const char *reason);

uint8_t *packet_encode(Packet *packet, size_t *len);

/* packet_encode, then, when the result is longer than max_len and the packet
 * is a friend request carrying avatar_url, drop that field (in the packet
 * too) and encode again. The friend request rides tox_friend_add, capped at
 * CARRIER_MAX_FRIEND_REQUEST_PACKET_LEN; the avatar URL goes first, the punk
 * (gender) and name/descr/hello never. dropped_avatar_url may be NULL. */
uint8_t *packet_encode_fit(Packet *packet, size_t max_len, size_t *len,
                           bool *dropped_avatar_url);

Packet *packet_decode(const uint8_t *buf, size_t len);


typedef struct PacketPullMsg {
  uint64_t id;
  const char *from;
  uint8_t type;
  uint64_t timestamp;
  const char *address;
  const uint8_t *payload;
  size_t payload_sz;
} PacketPullMsg;
int packet_decode_pullmsg(const uint8_t *buf, size_t len, PacketPullMsg *pullmsg);

#endif /* __CARRIER_CONTROL_PACKET_H__ */
