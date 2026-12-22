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
#ifndef __CARRIER_EXPRESS__
#define __CARRIER_EXPRESS__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EXPRESS_DEFAULT_PORT    443

typedef enum {
    EXPRESS_FRIEND_REQUEST,
    EXPRESS_FRIEND_MESSAGE
} ExpressMessageType;

typedef struct ExpConnector     ExpressConnector;
/* An offline friend request, kept on disk until the carrier has handed it
 * to the application: `item` names the copy; answer with
 * express_offline_message_done(). */
typedef void (*ExpressOnRecvCallback)(Carrier *carrier,
                                      const char *from,
                                      const uint8_t *data, size_t size,
                                      uint64_t timestamp, const char *item);
/* An offline message from a friend, kept on disk until the application has
 * it: `item` names the copy; answer with express_offline_message_done(). */
typedef void (*ExpressOnMsgCallback)(Carrier *carrier,
                                     const char *from,
                                     const uint8_t *data, size_t size,
                                     uint64_t timestamp, const char *item);
typedef void (*ExpressOnStatCallback)(Carrier *carrier,
                                      const char *from, ExpressMessageType type,
                                      uint32_t msgid, int errcode);

ExpressConnector *express_connector_create(Carrier *carrier,
                                           ExpressOnMsgCallback on_msg_cb,
                                           ExpressOnRecvCallback on_req_cb,
                                           ExpressOnStatCallback on_stat_cb);

void express_connector_kill(ExpressConnector *connector);

int express_enqueue_post_request(ExpressConnector *connector,
                                 const char *address,
                                 const void *data, size_t size);

int express_enqueue_post_message_with_receipt(ExpressConnector *connector,
                                              const char *friendid,
                                              const void *data, size_t size,
                                              uint32_t msgid);

int express_enqueue_pull_messages(ExpressConnector *connector);

int express_enqueue_hold_release(ExpressConnector *connector);

void express_offline_message_done(ExpressConnector *connector, const char *item, bool taken);

int express_get_status(ExpressConnector *connector, char *buf, size_t len);

#ifdef __cplusplus
} // extern "C"
#endif

#endif //__CARRIER_EXPRESS__
