/*
 * express_timeout_test — one Express HTTP request against a given server,
 * with the real http_do() of express.c (connect timeout, low-speed abort,
 * total ceiling), timed.
 *
 *   express_timeout_test post <host> <port> <body-bytes>
 *   express_timeout_test get  <host> <port>
 *
 * Prints one line: "RESULT rc=<hex> ms=<elapsed>". rc 0 is a 201 (POST) or a
 * 200 (GET) with the whole body read. The server is run_timeout_test.py's
 * slow_server.py, which reads or sends at a set rate, stalls, or never
 * finishes the TLS handshake.
 *
 * Includes express.c (like express_parse_test) to reach the static http_do;
 * the extern names are renamed so they do not clash with libcarrier.a. The
 * request runs on the connector's laundry thread, as in production.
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

#define EXPRESS_TEST_HOOKS 1
#include "express.c"

#include <sys/stat.h>
#include <sys/time.h>
#include <sodium.h>

static Carrier *g_w;
static pthread_t g_run_thread;
static char g_data_dir[PATH_MAX];
static char g_node_pk_b58[CARRIER_MAX_ID_LEN + 1];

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

    memset(&node, 0, sizeof(node));
    node.ipv4 = "127.0.0.1";    // the carrier's own pulls: refused at once
    node.port = "1";
    node.public_key = g_node_pk_b58;

    memset(&opts, 0, sizeof(opts));
    opts.persistent_location = g_data_dir;
    opts.udp_enabled = true;
    opts.log_level = getenv("EXPRESS_TEST_LOGLEVEL") ? atoi(getenv("EXPRESS_TEST_LOGLEVEL")) : CarrierLogLevel_Warning;
    opts.express_nodes_size = 1;
    opts.express_nodes = &node;

    memset(&cbs, 0, sizeof(cbs));
    g_w = carrier_new(&opts, &cbs, NULL);
    if (!g_w) {
        fprintf(stderr, "carrier_new failed: 0x%x\n", carrier_get_error());
        exit(2);
    }
    pthread_create(&g_run_thread, NULL, run_thread, g_w);
}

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
    ExpressConnector *c = g_w->connector;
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

/* ------------------------------------------------------------------ */

typedef struct {
    const char *method;
    const char *host;
    uint16_t port;
    size_t bytes;
    int rc;
    long ms;
} Req;

static long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000L + tv.tv_usec / 1000;
}

static void request_fn(void *arg)
{
    Req *r = (Req *)arg;
    long t0;

    if (strcmp(r->method, "post") == 0) {
        ExpSendTasklet *task = rc_zalloc(sizeof(*task), NULL);
        uint8_t *body = malloc(r->bytes ? r->bytes : 1);

        randombytes_buf(body, r->bytes);
        task->base.connector = g_w->connector;
        task->type = EXPRESS_FRIEND_REQUEST;   // no permit lookup, as for an offline friend request
        strcpy(task->to, "timeout-test");
        task->crypted_data_cache.data = body;
        task->crypted_data_cache.size = (ssize_t)r->bytes;
        task->crypted_data_cache.pos = 0;

        t0 = now_ms();
        r->rc = http_do(g_w->connector, r->host, r->port, "timeout-test/post",
                        HTTP_METHOD_POST, task);
        r->ms = now_ms() - t0;
        free(body);
        deref(task);
    } else {
        ExpPullTasklet *task = rc_zalloc(sizeof(*task), NULL);
        uint8_t key[SYMMETRIC_KEY_BYTES];

        randombytes_buf(key, sizeof(key));      // the server sends only empty frames
        task->base.connector = g_w->connector;
        task->shared_key_cache = key;

        t0 = now_ms();
        r->rc = http_do(g_w->connector, r->host, r->port, "timeout-test",
                        HTTP_METHOD_GET, task);
        r->ms = now_ms() - t0;
        if (task->data)
            deref(task->data);
        deref(task);
    }
}

int main(int argc, char *argv[])
{
    uint8_t node_pk[PUBLIC_KEY_BYTES], node_sk[SECRET_KEY_BYTES];
    size_t len = sizeof(g_node_pk_b58);
    char cmd[PATH_MAX + 32];
    Req r;

    if (argc < 4 || (strcmp(argv[1], "post") && strcmp(argv[1], "get")) ||
        (strcmp(argv[1], "post") == 0 && argc < 5)) {
        fprintf(stderr, "usage: %s post <host> <port> <bytes> | get <host> <port>\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    snprintf(g_data_dir, sizeof(g_data_dir), "%s/express-timeout-test-%d",
             getenv("EXPRESS_TEST_WORKDIR") ? getenv("EXPRESS_TEST_WORKDIR") : "/tmp", (int)getpid());
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_data_dir);
    system(cmd);
    mkdir(g_data_dir, 0700);

    do {
        crypto_create_keypair(node_pk, node_sk);
    } while (node_pk[0] == 0);
    base58_encode(node_pk, sizeof(node_pk), g_node_pk_b58, &len);

    start_carrier();

    memset(&r, 0, sizeof(r));
    r.method = argv[1];
    r.host = argv[2];
    r.port = (uint16_t)atoi(argv[3]);
    r.bytes = argc > 4 ? (size_t)strtoull(argv[4], NULL, 10) : 0;
    on_laundry(request_fn, &r);

    printf("RESULT rc=%x ms=%ld\n", (unsigned)r.rc, r.ms);

    carrier_kill(g_w);
    pthread_join(g_run_thread, NULL);
    system(cmd);
    return 0;
}
