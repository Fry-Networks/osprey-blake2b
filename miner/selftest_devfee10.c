/* Standalone verification suite for the 10% (1-in-10) Fry Networks dev fee.
 *
 * Covers:
 *   1. Macro constants (DEVFEE_PERCENT == 10, DEVFEE_INTERVAL == 10).
 *   2. Verified Fry Networks public payout addresses (BTCB2/BLAKE2b bech32 &
 *      Siacoin 76-hex unlock hash).
 *   3. GBT template cadence: short runs (1..10), 100 templates = exact 10 dev
 *      / 90 user, phase at #10, NULL user_address fallback.
 *   4. Pool-epoch cadence: short runs (1..10), 100 epochs = exact 10 dev / 90
 *      user, counter isolation from GBT, skip/credit accounting across outages
 *      and reconnects.
 *   5. Default Stratum dev-fee target resolution (BTCB2 & Siacoin public
 *      addresses on user's pool host:port, plus explicit override handling).
 *   6. Live loopback Stratum integration:
 *        - Account-based pool rejects wallet auth -> dev epochs skip cleanly,
 *          user mining is never disrupted.
 *        - Address-based pool accepts wallet auth -> 1-in-10 epochs mine on the
 *          dev session and submit shares under Fry Networks' public address.
 */
#define _POSIX_C_SOURCE 200809L

#include "bech32.h"
#include "devfee.h"
#include "sia_stratum.h"
#include "stratum.h"
#include "work_item.h"
#include "worksrc.h"
#include "worksrc_stratum.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)((ms % 1000) * 1000000L) };
    nanosleep(&ts, NULL);
}

static int g_fail;

static void ok(const char *what)
{
    printf("  ok   %s\n", what);
}

static void fail(const char *what, const char *why)
{
    printf("  FAIL %s: %s\n", what, why);
    g_fail++;
}

static int hexbin(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
        o[i] = (uint8_t)v;
    }
    return 0;
}

/* ---- 1. Constants ------------------------------------------------------ */

static void test_constants(void)
{
    if (DEVFEE_PERCENT != 10) {
        char msg[128];
        snprintf(msg, sizeof msg, "DEVFEE_PERCENT=%d, expected 10", DEVFEE_PERCENT);
        fail("DEVFEE_PERCENT", msg);
    } else {
        ok("DEVFEE_PERCENT == 10");
    }

    if (DEVFEE_INTERVAL != 10) {
        char msg[128];
        snprintf(msg, sizeof msg, "DEVFEE_INTERVAL=%d, expected 10", DEVFEE_INTERVAL);
        fail("DEVFEE_INTERVAL", msg);
    } else {
        ok("DEVFEE_INTERVAL == 10 (exact 1-in-10)");
    }

    if (DEVFEE_INTERVAL * DEVFEE_PERCENT != 100) {
        fail("DEVFEE_INVARIANT", "DEVFEE_INTERVAL * DEVFEE_PERCENT != 100");
    } else {
        ok("DEVFEE_INTERVAL * DEVFEE_PERCENT == 100");
    }
}

/* ---- 2. Verified payout addresses ------------------------------------- */

static void test_addresses(void)
{
    const char *want_btc = "bc1qztsz84mn408vfklya05sgf8v4j2wtfrscszene";
    const char *want_sia =
        "6fcc0d5243aab6255a92c6e9cc992c63e1b1e2f11af77c3945ab2fd96ebb41467af0db44ae62";

    if (strcmp(DEVFEE_ADDRESS, want_btc) != 0) {
        fail("DEVFEE_ADDRESS", "does not match verified Fry Networks BTCB2/BLAKE2b address");
        return;
    }

    bech32_addr_t a;
    if (bech32_decode_addr(DEVFEE_ADDRESS, &a) != 0) {
        fail("DEVFEE_ADDRESS bech32", "bech32 decode failed");
        return;
    }
    uint8_t want_prog[20];
    hexbin("12e023d773abcec4dbe4ebe90424ecac94e5a470", want_prog, 20);
    if (strcmp(a.hrp, "bc") != 0 || a.witver != 0 || a.program_len != 20 ||
        memcmp(a.program, want_prog, 20) != 0) {
        fail("DEVFEE_ADDRESS program", "hrp/witver/program mismatch");
        return;
    }
    uint8_t spk[64];
    int n = bech32_scriptpubkey(&a, spk, sizeof spk);
    if (n != 22 || spk[0] != 0x00 || spk[1] != 0x14 || memcmp(spk + 2, want_prog, 20) != 0) {
        fail("DEVFEE_ADDRESS scriptPubKey", "not P2WPKH");
        return;
    }
    ok("DEVFEE_ADDRESS verified bech32 P2WPKH (bc1qztsz84...szene)");

    if (strcmp(DEVFEE_SIA_ADDRESS, want_sia) != 0) {
        fail("DEVFEE_SIA_ADDRESS", "does not match verified Fry Networks Siacoin address");
        return;
    }
    size_t slen = strlen(DEVFEE_SIA_ADDRESS);
    int hex_ok = (slen == 76);
    for (size_t i = 0; i < slen && hex_ok; ++i) {
        unsigned char c = (unsigned char)DEVFEE_SIA_ADDRESS[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) hex_ok = 0;
    }
    if (!hex_ok) {
        fail("DEVFEE_SIA_ADDRESS format", "expected 76 lowercase hex chars");
        return;
    }
    if (bech32_decode_addr(DEVFEE_SIA_ADDRESS, &a) == 0) {
        fail("DEVFEE_SIA_ADDRESS separation", "Sia address must not decode as bech32");
        return;
    }
    ok("DEVFEE_SIA_ADDRESS verified 76-hex unlock hash (6fcc0d52...ae62)");
}

/* ---- 3. GBT template splits (short runs 1..10 & 100 templates) -------- */

static void test_gbt_templates(void)
{
    const char *user = "bc1quser0000000000000000000000000000000000";

    /* Short runs 1..10: operator gets #1..#9, dev gets #10. */
    devfee_reset();
    for (int i = 1; i <= 10; ++i) {
        const char *p = devfee_next_payout(user);
        int expect_dev = (i == 10);
        int got_dev = (strcmp(p, DEVFEE_ADDRESS) == 0);
        if (got_dev != expect_dev || devfee_current_is_dev() != expect_dev) {
            char msg[128];
            snprintf(msg, sizeof msg, "template #%d got_dev=%d expect_dev=%d",
                     i, got_dev, expect_dev);
            fail("gbt short run 1..10", msg);
            return;
        }
        if (!expect_dev && strcmp(p, user) != 0) {
            fail("gbt short run 1..10", "non-dev template did not pay user");
            return;
        }
    }
    if (devfee_templates_total() != 10 || devfee_templates_dev() != 1) {
        fail("gbt short run counters", "expected 10 total / 1 dev");
        return;
    }
    ok("gbt short run 1..10: #1..#9 user, #10 dev");

    /* 100 templates: exact 10 dev / 90 user, dev at #10, #20, ..., #100. */
    devfee_reset();
    int devs = 0, users = 0, first_dev = -1;
    for (int i = 1; i <= 100; ++i) {
        const char *p = devfee_next_payout(user);
        int is_dev = (strcmp(p, DEVFEE_ADDRESS) == 0);
        if (is_dev != devfee_current_is_dev()) {
            fail("gbt 100 flag", "devfee_current_is_dev() disagreed with address");
            return;
        }
        if (is_dev) {
            if (i % 10 != 0) {
                char msg[128];
                snprintf(msg, sizeof msg, "unexpected dev template at #%d", i);
                fail("gbt 100 cadence", msg);
                return;
            }
            devs++;
            if (first_dev < 0) first_dev = i;
        } else {
            users++;
        }
    }
    if (devs != 10 || users != 90 || first_dev != 10 ||
        devfee_templates_total() != 100 || devfee_templates_dev() != 10) {
        char msg[160];
        snprintf(msg, sizeof msg, "devs=%d users=%d first=%d total=%llu dev_ctr=%llu",
                 devs, users, first_dev,
                 (unsigned long long)devfee_templates_total(),
                 (unsigned long long)devfee_templates_dev());
        fail("gbt 100 split", msg);
        return;
    }
    ok("gbt 100 templates: exact 10 dev / 90 user (10%), first at #10");

    /* NULL user address fallback: never returns NULL; dev counter still 1-in-10. */
    devfee_reset();
    for (int i = 1; i <= 20; ++i) {
        const char *p = devfee_next_payout(NULL);
        if (!p || strcmp(p, DEVFEE_ADDRESS) != 0) {
            fail("gbt NULL fallback", "did not fall back to DEVFEE_ADDRESS");
            return;
        }
    }
    if (devfee_templates_total() != 20 || devfee_templates_dev() != 2) {
        fail("gbt NULL fallback counters", "expected 20 total / 2 dev");
        return;
    }
    ok("gbt NULL user_address falls back safely to DEVFEE_ADDRESS");
    devfee_reset();
}

/* ---- 4. Pool epochs, skip/credit accounting, isolation ---------------- */

static void test_pool_epochs_and_accounting(void)
{
    devfee_reset();

    /* Short run 1..10 */
    for (int i = 1; i <= 10; ++i) {
        int is_dev = devfee_pool_epoch();
        int expect_dev = (i == 10);
        if (is_dev != expect_dev) {
            char msg[128];
            snprintf(msg, sizeof msg, "pool epoch #%d got=%d expect=%d", i, is_dev, expect_dev);
            fail("pool short run 1..10", msg);
            return;
        }
    }
    ok("pool short run 1..10: #1..#9 user, #10 dev");

    /* 100 epochs with simulated outages/reconnects (4 skipped, 6 credited). */
    devfee_reset();
    int dev_epochs = 0, user_epochs = 0;
    for (int i = 1; i <= 100; ++i) {
        if (devfee_pool_epoch()) {
            dev_epochs++;
            if (dev_epochs <= 4) devfee_pool_skip();   /* dev pool down / auth rejected */
            else                 devfee_pool_credit(); /* dev pool online / share sent */
        } else {
            user_epochs++;
        }
    }
    if (dev_epochs != 10 || user_epochs != 90 ||
        devfee_pool_jobs() != 100 || devfee_pool_dev_jobs() != 10 ||
        devfee_pool_skipped() != 4 || devfee_pool_shares() != 6) {
        char msg[192];
        snprintf(msg, sizeof msg,
                 "dev=%d user=%d jobs=%llu dev_jobs=%llu skipped=%llu shares=%llu",
                 dev_epochs, user_epochs,
                 (unsigned long long)devfee_pool_jobs(),
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_skipped(),
                 (unsigned long long)devfee_pool_shares());
        fail("pool 100 epochs accounting", msg);
        return;
    }
    if (devfee_templates_total() != 0 || devfee_templates_dev() != 0) {
        fail("pool/gbt isolation", "pool epochs mutated GBT template counters");
        return;
    }
    ok("pool 100 epochs: exact 10 dev / 90 user, 4 skipped / 6 credited, GBT isolated");
    devfee_reset();
}

/* ---- 5. Default Stratum dev-fee target resolution --------------------- */

static void test_stratum_defaults(void)
{
#ifndef DEVFEE_WORKER_KNOTS
    fail("stratum defaults", "DEVFEE_WORKER_KNOTS / devfee_resolve_stratum_target not implemented yet");
#else
    char pool[256];
    const char *worker = NULL;
    const char *pass = NULL;

    /* Knots/BLAKE2b default: user pool host:port + Fry BTCB2 address */
    devfee_resolve_stratum_target(0, "pool.example.com", 3333,
                                  NULL, NULL, NULL,
                                  pool, sizeof pool, &worker, &pass);
    if (strcmp(pool, "pool.example.com:3333") != 0 ||
        strcmp(worker, DEVFEE_ADDRESS ".frydev") != 0 ||
        strcmp(pass, "x") != 0) {
        fail("stratum default knots", "unexpected default pool/worker/pass");
        return;
    }
    ok("stratum default (blake2b): user pool + DEVFEE_ADDRESS.frydev");

    /* Siacoin default: user pool host:port + Fry Siacoin address */
    devfee_resolve_stratum_target(1, "sia.example.com", 7777,
                                  NULL, NULL, NULL,
                                  pool, sizeof pool, &worker, &pass);
    if (strcmp(pool, "sia.example.com:7777") != 0 ||
        strcmp(worker, DEVFEE_SIA_ADDRESS ".frydev") != 0 ||
        strcmp(pass, "x") != 0) {
        fail("stratum default sia", "unexpected default pool/worker/pass");
        return;
    }
    ok("stratum default (siacoin): user pool + DEVFEE_SIA_ADDRESS.frydev");

    /* Explicit override preserved */
    devfee_resolve_stratum_target(0, "pool.example.com", 3333,
                                  "dev.fry.invalid:4444", "custom.dev", "pw",
                                  pool, sizeof pool, &worker, &pass);
    if (strcmp(pool, "dev.fry.invalid:4444") != 0 ||
        strcmp(worker, "custom.dev") != 0 ||
        strcmp(pass, "pw") != 0) {
        fail("stratum explicit override", "explicit args were not preserved");
        return;
    }
    ok("stratum explicit override preserved verbatim");

    /* Partial override: explicit pool, NULL worker -> chain default worker */
    devfee_resolve_stratum_target(1, "sia.example.com", 7777,
                                  "dev.sia.invalid:8888", NULL, NULL,
                                  pool, sizeof pool, &worker, &pass);
    if (strcmp(pool, "dev.sia.invalid:8888") != 0 ||
        strcmp(worker, DEVFEE_SIA_ADDRESS ".frydev") != 0 ||
        strcmp(pass, "x") != 0) {
        fail("stratum partial override", "explicit pool with NULL worker failed");
        return;
    }
    ok("stratum partial override: explicit pool + default Fry chain worker");
#endif
}

/* ---- 6. Live loopback Stratum failover & routing ---------------------- */

#define CAP_COINB1 "00000031bd27d82a5b25e42446814eab790095046062020d73a167e069766bdbbf98a800000000"
#define CAP_NBITS  "d4c20319"
#define CAP_NTIME  "0000000000000000"
#define CAP_SUB    "{\"error\":null,\"id\":1,\"result\":[[[\"mining.notify\",\"lz\"]],\"2fed4795\",8]}\n"

static int loop_listen(int *out_port)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(lfd); return -1; }
    socklen_t l = sizeof sa;
    if (getsockname(lfd, (struct sockaddr *)&sa, &l) != 0) { close(lfd); return -1; }
    *out_port = ntohs(sa.sin_port);
    if (listen(lfd, 4) != 0) { close(lfd); return -1; }
    return lfd;
}

static int loop_accept(int lfd, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(lfd, &r);
    struct timeval tv = { .tv_sec = (time_t)(wait_ms / 1000), .tv_usec = (long)((wait_ms % 1000) * 1000) };
    if (select(lfd + 1, &r, NULL, NULL, &tv) <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

static ssize_t loop_recv(int cfd, char *buf, size_t sz, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(cfd, &r);
    struct timeval tv = { .tv_sec = (time_t)(wait_ms / 1000), .tv_usec = (long)((wait_ms % 1000) * 1000) };
    if (select(cfd + 1, &r, NULL, NULL, &tv) <= 0) { buf[0] = '\0'; return 0; }
    ssize_t n = recv(cfd, buf, sz - 1, 0);
    if (n < 0) n = 0;
    buf[n] = '\0';
    return n;
}

static void send_str(int fd, const char *s)
{
    size_t len = strlen(s), off = 0;
    while (off < len) {
        ssize_t n = send(fd, s + off, len - off, 0);
        if (n <= 0) break;
        off += (size_t)n;
    }
}

static void send_notify(int fd, const char *job_id, unsigned tag)
{
    char msg[512];
    snprintf(msg, sizeof msg,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"%s\","
             "\"00000000000075a242522fd4708844dfbb8d6d5c302dc356935e08513503db%02x\","
             "\"" CAP_COINB1 "\",\"\",[],\"\",\"" CAP_NBITS "\",\"" CAP_NTIME "\",true]}\n",
             job_id, tag & 0xffu);
    send_str(fd, msg);
}

static void test_loopback_failover_and_routing(void)
{
    /* Case A: Account-based pool rejects wallet auth for dev session.
     * User mining must continue 20/20 with 2 skipped dev epochs (exact 10%). */
    int main_port = 0, dev_port = 0;
    int main_lfd = loop_listen(&main_port);
    int dev_lfd  = loop_listen(&dev_port);
    if (main_lfd < 0 || dev_lfd < 0) {
        fail("loopback setup", "could not bind loopback listeners");
        return;
    }

    char dev_pool[64];
    snprintf(dev_pool, sizeof dev_pool, "127.0.0.1:%d", dev_port);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "user_acct.rig1", "x",
                              dev_pool, DEVFEE_ADDRESS ".frydev", "x", NULL);
    const worksrc_t *be = worksrc_stratum_backend();
    be->poll(1000);

    int main_cfd = loop_accept(main_lfd, 2000);
    int dev_cfd  = loop_accept(dev_lfd, 2000);
    if (main_cfd < 0 || dev_cfd < 0) {
        fail("loopback Case A accept", "main or dev session did not connect");
        if (main_cfd >= 0) close(main_cfd);
        if (dev_cfd >= 0) close(dev_cfd);
        close(main_lfd); close(dev_lfd);
        return;
    }

    char mbuf[2048], dbuf[2048];
    loop_recv(main_cfd, mbuf, sizeof mbuf, 500);
    loop_recv(dev_cfd,  dbuf, sizeof dbuf, 500);
    if (!strstr(dbuf, DEVFEE_ADDRESS ".frydev")) {
        fail("loopback Case A worker", "dev session did not authorize with Fry address");
        close(main_cfd); close(dev_cfd); close(main_lfd); close(dev_lfd);
        return;
    }

    /* Main pool accepts; dev pool rejects wallet auth (account-based pool). */
    send_str(main_cfd, CAP_SUB);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_str(main_cfd, "{\"id\":2,\"result\":true,\"error\":null}\n");

    send_str(dev_cfd, CAP_SUB);
    send_str(dev_cfd, "{\"id\":2,\"result\":false,\"error\":[24,\"unauthorized\",null]}\n");

    int ok_works = 0;
    for (unsigned i = 1; i <= 20; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "mainA_%u", i);
        send_notify(main_cfd, jid, i);
        sleep_ms(5);
        be->poll(1000 + i);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) ok_works++;
    }

    close(main_cfd);
    close(dev_cfd);

    if (ok_works != 20 || devfee_pool_jobs() != 20 ||
        devfee_pool_dev_jobs() != 2 || devfee_pool_skipped() != 2 ||
        devfee_pool_shares() != 0) {
        char msg[192];
        snprintf(msg, sizeof msg,
                 "ok_works=%d jobs=%llu dev_jobs=%llu skipped=%llu shares=%llu",
                 ok_works,
                 (unsigned long long)devfee_pool_jobs(),
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_skipped(),
                 (unsigned long long)devfee_pool_shares());
        fail("loopback Case A auth-reject failover", msg);
        close(main_lfd); close(dev_lfd);
        return;
    }
    ok("loopback Case A (account pool rejects dev auth): 20/20 user jobs uninterrupted, 2/20 skipped");

    /* Case B: Address-based pool accepts Fry wallet auth.
     * Epochs #10 and #20 route to dev session; share on #10 submits to dev socket. */
    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "bc1quser0000000000000000000000000000000000.rig1", "x",
                              dev_pool, DEVFEE_ADDRESS ".frydev", "x", NULL);
    be = worksrc_stratum_backend();
    be->poll(2000);

    main_cfd = loop_accept(main_lfd, 2000);
    dev_cfd  = loop_accept(dev_lfd, 2000);
    close(main_lfd);
    close(dev_lfd);
    if (main_cfd < 0 || dev_cfd < 0) {
        fail("loopback Case B accept", "main or dev session did not reconnect");
        if (main_cfd >= 0) close(main_cfd);
        if (dev_cfd >= 0) close(dev_cfd);
        return;
    }

    loop_recv(main_cfd, mbuf, sizeof mbuf, 500);
    loop_recv(dev_cfd,  dbuf, sizeof dbuf, 500);

    send_str(main_cfd, CAP_SUB);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_str(main_cfd, "{\"id\":2,\"result\":true,\"error\":null}\n");

    send_str(dev_cfd, CAP_SUB);
    send_str(dev_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_str(dev_cfd, "{\"id\":2,\"result\":true,\"error\":null}\n");
    send_notify(dev_cfd, "devjob_B", 0xee);

    int dev_share_sent = 0;
    ok_works = 0;
    for (unsigned i = 1; i <= 20; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "mainB_%u", i);
        send_notify(main_cfd, jid, 0x40 + i);
        sleep_ms(5);
        be->poll(2000 + i);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) {
            ok_works++;
            if (i == 10) {
                /* Verify epoch #10 used devjob_B (prevhash ends in 0xee) */
                if (ctx.ss4[31] != 0xee) {
                    fail("loopback Case B dev job selection", "epoch #10 did not pick dev session job");
                    close(main_cfd); close(dev_cfd);
                    return;
                }
                for (uint64_t nonce = 0; nonce < 8192; ++nonce) {
                    uint64_t top64 = sia_expected_top64(ctx.ss4, nonce);
                    if (be->on_candidate(&ctx, nonce, top64) == WORKSRC_CAND_SOLUTION) {
                        dev_share_sent = 1;
                        break;
                    }
                }
            }
        }
    }

    char submit_buf[2048];
    loop_recv(dev_cfd, submit_buf, sizeof submit_buf, 500);
    close(main_cfd);
    close(dev_cfd);

    if (ok_works != 20 || !dev_share_sent ||
        !strstr(submit_buf, "\"method\":\"mining.submit\"") ||
        !strstr(submit_buf, DEVFEE_ADDRESS ".frydev") ||
        !strstr(submit_buf, "\"devjob_B\"") ||
        devfee_pool_jobs() != 20 || devfee_pool_dev_jobs() != 2 ||
        devfee_pool_skipped() != 0 || devfee_pool_shares() != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "ok_works=%d sent=%d jobs=%llu dev_jobs=%llu skipped=%llu shares=%llu",
                 ok_works, dev_share_sent,
                 (unsigned long long)devfee_pool_jobs(),
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_skipped(),
                 (unsigned long long)devfee_pool_shares());
        fail("loopback Case B dev routing", msg);
        return;
    }
    ok("loopback Case B (address pool accepts dev auth): epoch #10 & #20 routed to dev, share submitted to Fry address");
    devfee_reset();
}

/* ---- 7. H1: auth-reject + immediate TCP FIN must NOT reconnect-storm -- */

static int g_l6_saw_invalid_log;
static void l6_log_sink(const char *line)
{
    if (line && strstr(line, "invalid dev-fee pool")) g_l6_saw_invalid_log++;
}

static void test_auth_reject_fin_backoff(void)
{
    /* 7a. Direct stratum_t check: authorize:false + immediate TCP FIN.
     * Must parse the buffered authorize:false line BEFORE dropping on FIN,
     * enforce >= 300s cooldown on retry_at & backoff_s, make ZERO reconnects
     * during [t+1..t+60] (and up to t+299), and reset backoff_s to 0 ONLY on
     * authorize:true (never on dial/connect). */
    int port = 0;
    int lfd = loop_listen(&port);
    if (lfd < 0) { fail("H1 setup", "could not bind loopback listener"); return; }

    stratum_t s;
    stratum_init(&s, "127.0.0.1", port, DEVFEE_ADDRESS ".frydev", "x");
    stratum_poll(&s, 1000);
    int cfd = loop_accept(lfd, 2000);
    if (cfd < 0) { fail("H1 dial", "did not connect"); close(lfd); return; }
    char buf[2048];
    loop_recv(cfd, buf, sizeof buf, 500);

    /* Send authorize:false AND immediately close socket (TCP FIN). */
    send_str(cfd, CAP_SUB);
    send_str(cfd, "{\"id\":2,\"result\":false,\"error\":[24,\"unauthorized\",null]}\n");
    close(cfd);

    sleep_ms(10);
    stratum_poll(&s, 1001);

    if (s.fd >= 0) {
        fail("H1 drop on FIN", "socket still open after peer TCP FIN");
        stratum_close(&s);
        close(lfd);
        return;
    }
    if (s.retry_at < 1001 + 300 || s.backoff_s < 300) {
        char msg[160];
        snprintf(msg, sizeof msg, "retry_at=%llu (need >=1301) backoff_s=%u (need >=300)",
                 (unsigned long long)s.retry_at, s.backoff_s);
        fail("H1 auth-reject cooldown", msg);
        close(lfd);
        return;
    }

    int extra_connects = 0;
    for (uint64_t t = 1002; t <= 1061; ++t) {
        stratum_poll(&s, t);
        int extra = loop_accept(lfd, 2);
        if (extra >= 0) { extra_connects++; close(extra); }
    }
    if (extra_connects != 0 || s.reconnects != 1) {
        char msg[128];
        snprintf(msg, sizeof msg, "reconnect storm: extra_connects=%d reconnects=%llu",
                 extra_connects, (unsigned long long)s.reconnects);
        fail("H1 no storm during 60s", msg);
        close(lfd);
        return;
    }
    ok("H1 stratum_t: authorize:false + immediate TCP FIN sets >=300s cooldown (0 reconnects in 60s)");

    /* 7b. Silent TCP FIN (no authorize:false) must ALSO schedule exponential
     * backoff (>= 5s) and must NOT reset backoff_s on connect(); backoff_s
     * resets to 0 ONLY when authorize:true arrives. */
    stratum_init(&s, "127.0.0.1", port, "worker", "x");
    stratum_poll(&s, 2000);
    cfd = loop_accept(lfd, 2000);
    if (cfd < 0) { fail("H1 silent FIN dial", "did not connect"); close(lfd); return; }
    loop_recv(cfd, buf, sizeof buf, 500);
    close(cfd);
    sleep_ms(10);
    stratum_poll(&s, 2001);

    if (s.backoff_s < 5 || s.retry_at < 2001 + 5) {
        char msg[128];
        snprintf(msg, sizeof msg, "silent FIN backoff_s=%u retry_at=%llu",
                 s.backoff_s, (unsigned long long)s.retry_at);
        fail("H1 silent FIN backoff", msg);
        close(lfd);
        return;
    }
    /* Reconnect after backoff expires: dial() must NOT zero backoff_s before auth! */
    uint64_t next_t = s.retry_at;
    stratum_poll(&s, next_t);
    cfd = loop_accept(lfd, 2000);
    if (cfd < 0) { fail("H1 post-backoff dial", "did not retry after backoff"); close(lfd); return; }
    loop_recv(cfd, buf, sizeof buf, 500);
    if (s.backoff_s == 0) {
        fail("H1 dial reset", "dial() prematurely reset backoff_s to 0 before authorize:true");
        close(cfd); close(lfd);
        return;
    }
    char auth_ok[128];
    snprintf(auth_ok, sizeof auth_ok, "{\"id\":%llu,\"result\":true,\"error\":null}\n",
             (unsigned long long)s.auth_id);
    send_str(cfd, CAP_SUB);
    send_str(cfd, auth_ok);
    sleep_ms(10);
    stratum_poll(&s, next_t + 1);
    close(cfd);
    stratum_close(&s);
    close(lfd);
    if (s.backoff_s != 0) {
        fail("H1 auth reset", "backoff_s was not reset to 0 after authorize:true");
        return;
    }
    ok("H1 silent FIN applies >=5s backoff; backoff_s resets to 0 ONLY on authorize:true");

    /* 7c. Full worksrc_stratum integration: dev pool sends authorize:false +
     * immediate TCP FIN; polling st_poll() across 60s produces connect_count==1
     * on dev_lfd while g_main continues serving work uninterrupted. */
    int main_port = 0, dev_port = 0;
    int main_lfd = loop_listen(&main_port);
    int dev_lfd  = loop_listen(&dev_port);
    if (main_lfd < 0 || dev_lfd < 0) {
        fail("H1 integration setup", "could not bind listeners");
        return;
    }
    char dev_pool[64];
    snprintf(dev_pool, sizeof dev_pool, "127.0.0.1:%d", dev_port);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "acct_user.rig1", "x",
                              dev_pool, DEVFEE_ADDRESS ".frydev", "x", NULL);
    const worksrc_t *be = worksrc_stratum_backend();
    be->poll(5000);

    int main_cfd = loop_accept(main_lfd, 2000);
    int dev_cfd  = loop_accept(dev_lfd, 2000);
    if (main_cfd < 0 || dev_cfd < 0) {
        fail("H1 integration accept", "main or dev did not connect");
        if (main_cfd >= 0) close(main_cfd);
        if (dev_cfd >= 0) close(dev_cfd);
        close(main_lfd); close(dev_lfd);
        return;
    }
    int dev_connect_count = 1;
    loop_recv(main_cfd, buf, sizeof buf, 500);
    loop_recv(dev_cfd,  buf, sizeof buf, 500);

    send_str(main_cfd, CAP_SUB);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_str(main_cfd, "{\"id\":2,\"result\":true,\"error\":null}\n");

    send_str(dev_cfd, CAP_SUB);
    send_str(dev_cfd, "{\"id\":2,\"result\":false,\"error\":[24,\"unauthorized\",null]}\n");
    close(dev_cfd); /* immediate TCP FIN! */

    sleep_ms(10);
    int ok_works = 0;
    for (unsigned t = 1; t <= 60; ++t) {
        if (t <= 10) {
            char jid[32];
            snprintf(jid, sizeof jid, "mainH1_%u", t);
            send_notify(main_cfd, jid, 0x80 + t);
            sleep_ms(3);
        }
        be->poll(5000 + t);
        int extra = loop_accept(dev_lfd, 2);
        if (extra >= 0) {
            dev_connect_count++;
            close(extra);
        }
        if (t <= 10) {
            work_ctx_t ctx;
            memset(&ctx, 0, sizeof ctx);
            if (be->get_work(&ctx) == 0 && ctx.valid) ok_works++;
        }
    }
    close(main_cfd);
    close(main_lfd);
    close(dev_lfd);

    if (dev_connect_count != 1 || ok_works != 10 || devfee_pool_skipped() != 1) {
        char msg[160];
        snprintf(msg, sizeof msg, "dev_connect_count=%d (want 1) ok_works=%d (want 10) skipped=%llu",
                 dev_connect_count, ok_works, (unsigned long long)devfee_pool_skipped());
        fail("H1 worksrc_stratum integration", msg);
        return;
    }
    ok("H1 worksrc_stratum: dev authorize:false + TCP FIN -> connect_count==1 over 60s, main uninterrupted");
    devfee_reset();
}

/* ---- 8. L6: validate devfee-pool port strictly 1..65535 --------------- */

static void test_invalid_devfee_ports(void)
{
    static const char *BAD_POOLS[] = {
        "127.0.0.1:0",
        "127.0.0.1:-1",
        "127.0.0.1:65536",
        "127.0.0.1:999999",
        "127.0.0.1:abc",
        "127.0.0.1:",
        ":3333",
    };

    for (size_t i = 0; i < sizeof BAD_POOLS / sizeof BAD_POOLS[0]; ++i) {
        g_l6_saw_invalid_log = 0;
        worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", 43101,
                                  "worker", "x",
                                  BAD_POOLS[i], DEVFEE_ADDRESS ".frydev", "x",
                                  l6_log_sink);
        if (g_l6_saw_invalid_log == 0) {
            char msg[128];
            snprintf(msg, sizeof msg, "accepted invalid devfee_pool '%s'", BAD_POOLS[i]);
            fail("L6 port validation", msg);
            return;
        }
    }
    ok("L6 worksrc_stratum rejects invalid/out-of-range devfee-pool ports (0, <0, >65535, non-numeric, empty)");
}

int main(void)
{
    printf("SELFTEST devfee10\n");
    test_constants();
    test_addresses();
    test_gbt_templates();
    test_pool_epochs_and_accounting();
    test_stratum_defaults();
    test_loopback_failover_and_routing();
    test_auth_reject_fin_backoff();
    test_invalid_devfee_ports();
    printf("SELFTEST devfee10 %s (%d failures)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}
