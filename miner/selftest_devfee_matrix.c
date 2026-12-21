/* 5-Configuration 10% (1-in-10) Dev-Fee Matrix Verification Suite (R2).
 *
 * Proves all 5 deployment configurations end-to-end against real coinbase
 * serialization and real loopback Stratum TCP servers:
 *
 *   Config 1: Solo GBT 1-in-10 coinbase payout to Fry Networks P2WPKH address
 *             (verifying actual serialized coinbase scriptPubKey bytes).
 *   Config 2: Address-based Stratum pool (both Knots/BLAKE2b and Siacoin):
 *             1-in-10 dev epoch + accepted dev share + 0 skipped.
 *   Config 3: Account-based Stratum pool rejecting wallet auth:
 *             3a. Optional fallback dev pool activates lazily ONLY after
 *                 primary auth reject, routes 1-in-10 epochs, accepts share,
 *                 0 reconnect storm on primary.
 *             3b. Unreachable / rejecting fallback dev pool falls back cleanly
 *                 to user mining + devfee_pool_skipped accounting + 0 storm.
 *             3c. Invalid fallback pool port validation (1..65535).
 *   Config 4: Explicit --devfee-pool / --devfee-worker / --devfee-pass
 *             override routing to dedicated dev endpoint.
 *   Config 5: Pool failover & reconnect stability (main disconnect +
 *             client.reconnect + dev pool drop/recovery across 40 epochs).
 */
#define _POSIX_C_SOURCE 200809L

#include "bech32.h"
#include "coinbase.h"
#include "devfee.h"
#include "sia_stratum.h"
#include "stratum.h"
#include "work_item.h"
#include "worksrc.h"
#include "worksrc_stratum.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_fail;
static int g_pass;

static void ok(const char *what)
{
    printf("  ok   %s\n", what);
    g_pass++;
}

static void fail(const char *what, const char *why)
{
    printf("  FAIL %s: %s\n", what, why);
    g_fail++;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)((ms % 1000) * 1000000L) };
    nanosleep(&ts, NULL);
}

static int loop_listen(int *out_port)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(lfd); return -1; }
    socklen_t l = sizeof sa;
    if (getsockname(lfd, (struct sockaddr *)&sa, &l) != 0) { close(lfd); return -1; }
    *out_port = ntohs(sa.sin_port);
    if (listen(lfd, 8) != 0) { close(lfd); return -1; }
    return lfd;
}

static int loop_accept(int lfd, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(lfd, &r);
    struct timeval tv = { (time_t)(wait_ms / 1000), (long)((wait_ms % 1000) * 1000) };
    if (select(lfd + 1, &r, NULL, NULL, &tv) <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

static ssize_t loop_recv(int cfd, char *buf, size_t sz, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(cfd, &r);
    struct timeval tv = { (time_t)(wait_ms / 1000), (long)((wait_ms % 1000) * 1000) };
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

#define CAP_COINB1 "00000031bd27d82a5b25e42446814eab790095046062020d73a167e069766bdbbf98a800000000"
#define CAP_NBITS  "d4c20319"
#define CAP_NTIME  "0000000000000000"
static void send_sub_ok(int fd, int id)
{
    char msg[256];
    snprintf(msg, sizeof msg,
             "{\"error\":null,\"id\":%d,\"result\":[[[\"mining.notify\",\"lz\"]],\"2fed4795\",8]}\n",
             id);
    send_str(fd, msg);
}

static void send_auth(int fd, int id, int ok_val)
{
    char msg[192];
    if (ok_val)
        snprintf(msg, sizeof msg, "{\"id\":%d,\"result\":true,\"error\":null}\n", id);
    else
        snprintf(msg, sizeof msg, "{\"id\":%d,\"result\":false,\"error\":[24,\"unauthorized\",null]}\n", id);
    send_str(fd, msg);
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

static int find_bytes(const uint8_t *hay, size_t hlen, const uint8_t *ndl, size_t nlen)
{
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        if (memcmp(hay + i, ndl, nlen) == 0) return 1;
    }
    return 0;
}

/* ---- Config 1: Solo GBT 1-in-10 coinbase payout to Fry address --------- */

static void test_config1_solo_gbt_coinbase(void)
{
    /* Valid bech32 P2WPKH user test address (all-zero witness program, valid checksum) */
    const char *user_addr = "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";
    bech32_addr_t u_dec, d_dec;
    uint8_t u_spk[32], d_spk[32];

    if (bech32_decode_addr(user_addr, &u_dec) != 0 ||
        bech32_decode_addr(DEVFEE_ADDRESS, &d_dec) != 0) {
        fail("config1 decode", "failed to decode user or dev bech32 address");
        return;
    }
    int u_len = bech32_scriptpubkey(&u_dec, u_spk, sizeof u_spk);
    int d_len = bech32_scriptpubkey(&d_dec, d_spk, sizeof d_spk);
    if (u_len != 22 || d_len != 22 || memcmp(u_spk, d_spk, 22) == 0) {
        fail("config1 spk", "invalid or identical scriptPubKeys");
        return;
    }

    devfee_reset();
    int dev_cb = 0, user_cb = 0;
    for (int i = 1; i <= 30; ++i) {
        const char *payout = devfee_next_payout(user_addr);
        coinbase_t cb;
        if (coinbase_build(&cb, payout, 312500000ULL, 970000 + i, (uint64_t)i, NULL) != 0) {
            fail("config1 coinbase_build", "failed to serialize coinbase");
            return;
        }
        int has_dev  = find_bytes(cb.raw, cb.raw_len, d_spk, 22);
        int has_user = find_bytes(cb.raw, cb.raw_len, u_spk, 22);
        int expect_dev = (i % 10 == 0);
        if (expect_dev) {
            if (!has_dev || has_user) {
                fail("config1 dev coinbase", "10th template did not embed Fry P2WPKH exclusively");
                return;
            }
            dev_cb++;
        } else {
            if (!has_user || has_dev) {
                fail("config1 user coinbase", "user template did not embed user P2WPKH exclusively");
                return;
            }
            user_cb++;
        }
    }
    if (dev_cb != 3 || user_cb != 27 ||
        devfee_templates_total() != 30 || devfee_templates_dev() != 3) {
        fail("config1 totals", "expected 3 dev / 27 user coinbases");
        return;
    }
    ok("Config 1 (Solo GBT): 3/30 coinbase txs serialize Fry P2WPKH (#10,#20,#30), 27/30 user P2WPKH");
    devfee_reset();
}

/* ---- Config 2: Address-based Stratum pool (Knots + Siacoin) ------------ */

static void run_config2_chain(worksrc_chain_t chain, const char *label, const char *want_worker)
{
    int port = 0;
    int lfd = loop_listen(&port);
    if (lfd < 0) { fail(label, "listen failed"); return; }

    char dev_pool[64];
    const char *dev_worker = NULL, *dev_pass = NULL;
    devfee_resolve_stratum_target(chain == WORKSRC_CHAIN_SIA,
                                  "127.0.0.1", port,
                                  NULL, NULL, NULL,
                                  dev_pool, sizeof dev_pool,
                                  &dev_worker, &dev_pass);

    devfee_reset();
    worksrc_stratum_configure(chain, "127.0.0.1", port,
                              "user_wallet_addr.rig01", "x",
                              dev_pool, dev_worker, dev_pass, NULL);
    const worksrc_t *be = worksrc_stratum_backend();
    be->poll(10000);

    int c1 = loop_accept(lfd, 2000);
    int c2 = loop_accept(lfd, 2000);
    close(lfd);
    if (c1 < 0 || c2 < 0) {
        fail(label, "expected 2 connections (main + dev) on address-based pool");
        if (c1 >= 0) close(c1);
        if (c2 >= 0) close(c2);
        return;
    }

    char b1[2048], b2[2048];
    loop_recv(c1, b1, sizeof b1, 500);
    loop_recv(c2, b2, sizeof b2, 500);
    int main_fd = strstr(b1, "user_wallet_addr.rig01") ? c1 : c2;
    int dev_fd  = (main_fd == c1) ? c2 : c1;
    const char *dbuf = (dev_fd == c1) ? b1 : b2;
    if (!strstr(dbuf, want_worker)) {
        fail(label, "dev session did not present expected Fry wallet worker");
        close(main_fd); close(dev_fd);
        return;
    }

    send_sub_ok(main_fd, 1);
    send_str(main_fd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_fd, 2, 1);

    send_sub_ok(dev_fd, 1);
    send_str(dev_fd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(dev_fd, 2, 1);
    send_notify(dev_fd, "dev_addr_job", 0xd1);

    int ok_works = 0, submitted = 0;
    for (unsigned i = 1; i <= 20; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "user_job_%u", i);
        send_notify(main_fd, jid, i);
        sleep_ms(5);
        be->poll(10000 + i);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) {
            ok_works++;
            if (i == 10) {
                for (uint64_t nonce = 0; nonce < 16384; ++nonce) {
                    uint64_t top64 = (chain == WORKSRC_CHAIN_SIA)
                                   ? sia_chain_expected_top64(ctx.ss4, nonce)
                                   : sia_expected_top64(ctx.ss4, nonce);
                    if (be->on_candidate(&ctx, nonce, top64) == WORKSRC_CAND_SOLUTION) {
                        submitted = 1;
                        break;
                    }
                }
            }
        }
    }

    char sbuf[2048];
    loop_recv(dev_fd, sbuf, sizeof sbuf, 500);
    /* Pool accepts the dev share (id=4 because sub=1, auth=2, suggest_diff=3, submit=4) */
    send_str(dev_fd, "{\"id\":4,\"result\":true,\"error\":null}\n");
    sleep_ms(10);
    be->poll(10025);

    worksrc_stratum_status_t st;
    worksrc_stratum_status(&st);
    close(main_fd);
    close(dev_fd);

    if (ok_works != 20 || !submitted ||
        !strstr(sbuf, "\"method\":\"mining.submit\"") ||
        !strstr(sbuf, want_worker) ||
        st.shares_accepted != 1 ||
        devfee_pool_jobs() != 20 || devfee_pool_dev_jobs() != 2 ||
        devfee_pool_skipped() != 0 || devfee_pool_shares() != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "works=%d sub=%d acc=%llu jobs=%llu dev=%llu skip=%llu dev_shares=%llu",
                 ok_works, submitted, (unsigned long long)st.shares_accepted,
                 (unsigned long long)devfee_pool_jobs(),
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_skipped(),
                 (unsigned long long)devfee_pool_shares());
        fail(label, msg);
        return;
    }
    ok(label);
    devfee_reset();
}

static void test_config2_address_pool(void)
{
    run_config2_chain(WORKSRC_CHAIN_KNOTS,
                      "Config 2a (Address-based Stratum Knots): 2/20 dev epochs, share accepted under Fry BTCB2 wallet",
                      DEVFEE_WORKER_KNOTS);
    run_config2_chain(WORKSRC_CHAIN_SIA,
                      "Config 2b (Address-based Stratum Siacoin): 2/20 dev epochs, share accepted under Fry Siacoin wallet",
                      DEVFEE_WORKER_SIA);
}

/* ---- Config 3: Account-based pool auth reject + fallback dev pool ------ */

static int g_fb_err_logs;
static void fb_log_sink(const char *line)
{
    if (line && strstr(line, "invalid dev-fee fallback pool")) g_fb_err_logs++;
}

static void test_config3_account_pool_and_fallback(void)
{
    /* 3a: Primary account-based pool rejects Fry wallet auth + sends TCP FIN.
     * Fallback dev pool MUST stay dormant before reject, activate lazily after
     * reject, serve dev epochs #10 & #20, accept dev share, 0 skipped, and
     * primary dev session must NOT reconnect-storm over 60s. */
    int main_port = 0, dev_port = 0, fb_port = 0;
    int main_lfd = loop_listen(&main_port);
    int dev_lfd  = loop_listen(&dev_port);
    int fb_lfd   = loop_listen(&fb_port);
    if (main_lfd < 0 || dev_lfd < 0 || fb_lfd < 0) {
        fail("Config 3a setup", "listen failed");
        return;
    }

    char dev_pool[64], fb_pool[64];
    snprintf(dev_pool, sizeof dev_pool, "127.0.0.1:%d", dev_port);
    snprintf(fb_pool,  sizeof fb_pool,  "127.0.0.1:%d", fb_port);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "acct_user.rig1", "x",
                              dev_pool, DEVFEE_WORKER_KNOTS, "x", NULL);
    if (worksrc_stratum_set_fallback(fb_pool, DEVFEE_WORKER_KNOTS, "x") != 0) {
        fail("Config 3a set_fallback", "valid fallback pool rejected");
        close(main_lfd); close(dev_lfd); close(fb_lfd);
        return;
    }

    const worksrc_t *be = worksrc_stratum_backend();
    be->poll(20000);

    int main_cfd = loop_accept(main_lfd, 2000);
    int dev_cfd  = loop_accept(dev_lfd, 2000);
    /* Fallback MUST NOT dial before primary auth is rejected! */
    int early_fb = loop_accept(fb_lfd, 50);
    if (early_fb >= 0) {
        fail("Config 3a lazy fallback", "fallback pool dialed BEFORE primary auth reject");
        close(early_fb); close(main_cfd); close(dev_cfd);
        close(main_lfd); close(dev_lfd); close(fb_lfd);
        return;
    }

    char buf[2048];
    loop_recv(main_cfd, buf, sizeof buf, 500);
    loop_recv(dev_cfd,  buf, sizeof buf, 500);

    send_sub_ok(main_cfd, 1);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_cfd, 2, 1);

    /* Account-based pool rejects Fry wallet + immediately closes with TCP FIN */
    send_sub_ok(dev_cfd, 1);
    send_auth(dev_cfd, 2, 0);
    close(dev_cfd);
    sleep_ms(10);

    /* Poll triggers primary auth-reject processing AND lazy fallback dial */
    be->poll(20001);
    int fb_cfd = loop_accept(fb_lfd, 2000);
    if (fb_cfd < 0) {
        fail("Config 3a fallback dial", "fallback dev pool did not activate after primary auth reject");
        close(main_cfd); close(main_lfd); close(dev_lfd); close(fb_lfd);
        return;
    }
    loop_recv(fb_cfd, buf, sizeof buf, 500);
    if (!strstr(buf, DEVFEE_WORKER_KNOTS)) {
        fail("Config 3a fallback worker", "fallback did not authorize with Fry worker");
        close(main_cfd); close(fb_cfd); close(main_lfd); close(dev_lfd); close(fb_lfd);
        return;
    }

    send_sub_ok(fb_cfd, 1);
    send_str(fb_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(fb_cfd, 2, 1);
    send_notify(fb_cfd, "fb_dev_job", 0xfb);
    sleep_ms(10);
    be->poll(20002);

    int ok_works = 0, fb_submitted = 0, primary_dev_extra = 0;
    for (unsigned t = 1; t <= 60; ++t) {
        if (t <= 20) {
            char jid[32];
            snprintf(jid, sizeof jid, "acct_main_%u", t);
            send_notify(main_cfd, jid, t);
            sleep_ms(3);
        }
        be->poll(20002 + t);
        int extra = loop_accept(dev_lfd, 2);
        if (extra >= 0) { primary_dev_extra++; close(extra); }

        if (t <= 20) {
            work_ctx_t ctx;
            memset(&ctx, 0, sizeof ctx);
            if (be->get_work(&ctx) == 0 && ctx.valid) {
                ok_works++;
                if (t == 10) {
                    if (ctx.ss4[31] != 0xfb) {
                        fail("Config 3a epoch #10", "epoch #10 did not route to fallback dev pool");
                        close(main_cfd); close(fb_cfd); close(main_lfd); close(dev_lfd); close(fb_lfd);
                        return;
                    }
                    for (uint64_t nonce = 0; nonce < 16384; ++nonce) {
                        uint64_t top64 = sia_expected_top64(ctx.ss4, nonce);
                        if (be->on_candidate(&ctx, nonce, top64) == WORKSRC_CAND_SOLUTION) {
                            fb_submitted = 1;
                            break;
                        }
                    }
                }
            }
        }
    }

    char fb_sub[2048];
    loop_recv(fb_cfd, fb_sub, sizeof fb_sub, 500);
    send_str(fb_cfd, "{\"id\":4,\"result\":true,\"error\":null}\n");
    sleep_ms(10);
    be->poll(20070);

    worksrc_stratum_status_t st;
    worksrc_stratum_status(&st);
    close(main_cfd); close(fb_cfd);
    close(main_lfd); close(dev_lfd); close(fb_lfd);

    if (ok_works != 20 || !fb_submitted || primary_dev_extra != 0 ||
        !strstr(fb_sub, "\"fb_dev_job\"") ||
        st.shares_accepted != 1 ||
        devfee_pool_jobs() != 20 || devfee_pool_dev_jobs() != 2 ||
        devfee_pool_fallback_jobs() != 2 || devfee_pool_skipped() != 0 ||
        devfee_pool_shares() != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "works=%d sub=%d extra=%d acc=%llu dev=%llu fb=%llu skip=%llu shares=%llu",
                 ok_works, fb_submitted, primary_dev_extra,
                 (unsigned long long)st.shares_accepted,
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_fallback_jobs(),
                 (unsigned long long)devfee_pool_skipped(),
                 (unsigned long long)devfee_pool_shares());
        fail("Config 3a fallback routing", msg);
        return;
    }
    ok("Config 3a (Account pool + reachable fallback): lazy activate, 2/20 fallback dev epochs, share accepted, 0 primary storm");

    /* 3b: Both primary account pool AND fallback pool reject auth + TCP FIN.
     * Must fall back cleanly to 20/20 user jobs, devfee_pool_skipped == 2,
     * and ZERO reconnect storm on either primary or fallback over 60s. */
    main_lfd = loop_listen(&main_port);
    dev_lfd  = loop_listen(&dev_port);
    fb_lfd   = loop_listen(&fb_port);
    snprintf(dev_pool, sizeof dev_pool, "127.0.0.1:%d", dev_port);
    snprintf(fb_pool,  sizeof fb_pool,  "127.0.0.1:%d", fb_port);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "acct_user.rig1", "x",
                              dev_pool, DEVFEE_WORKER_KNOTS, "x", NULL);
    worksrc_stratum_set_fallback(fb_pool, DEVFEE_WORKER_KNOTS, "x");
    be = worksrc_stratum_backend();
    be->poll(30000);

    main_cfd = loop_accept(main_lfd, 2000);
    dev_cfd  = loop_accept(dev_lfd, 2000);
    loop_recv(main_cfd, buf, sizeof buf, 500);
    loop_recv(dev_cfd,  buf, sizeof buf, 500);

    send_sub_ok(main_cfd, 1);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_cfd, 2, 1);

    send_sub_ok(dev_cfd, 1);
    send_auth(dev_cfd, 2, 0);
    close(dev_cfd);
    sleep_ms(10);

    be->poll(30001);
    fb_cfd = loop_accept(fb_lfd, 2000);
    if (fb_cfd >= 0) {
        loop_recv(fb_cfd, buf, sizeof buf, 500);
        send_sub_ok(fb_cfd, 1);
        send_auth(fb_cfd, 2, 0);
        close(fb_cfd);
    }
    sleep_ms(10);

    ok_works = 0;
    int extra_dev = 0, extra_fb = 0;
    for (unsigned t = 1; t <= 60; ++t) {
        if (t <= 20) {
            char jid[32];
            snprintf(jid, sizeof jid, "unavail_main_%u", t);
            send_notify(main_cfd, jid, 0x50 + t);
            sleep_ms(3);
        }
        be->poll(30001 + t);
        int e1 = loop_accept(dev_lfd, 2);
        if (e1 >= 0) { extra_dev++; close(e1); }
        int e2 = loop_accept(fb_lfd, 2);
        if (e2 >= 0) { extra_fb++; close(e2); }

        if (t <= 20) {
            work_ctx_t ctx;
            memset(&ctx, 0, sizeof ctx);
            if (be->get_work(&ctx) == 0 && ctx.valid) ok_works++;
        }
    }
    close(main_cfd);
    close(main_lfd); close(dev_lfd); close(fb_lfd);

    if (ok_works != 20 || extra_dev != 0 || extra_fb != 0 ||
        devfee_pool_jobs() != 20 || devfee_pool_dev_jobs() != 2 ||
        devfee_pool_skipped() != 2 || devfee_pool_fallback_jobs() != 0 ||
        devfee_pool_shares() != 0) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "works=%d extra_dev=%d extra_fb=%d dev=%llu fb=%llu skip=%llu",
                 ok_works, extra_dev, extra_fb,
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_fallback_jobs(),
                 (unsigned long long)devfee_pool_skipped());
        fail("Config 3b fallback unavailable", msg);
        return;
    }
    ok("Config 3b (Account pool + unavailable fallback): 20/20 user jobs, 2/20 devfee_pool_skipped, 0 reconnect storm");

    /* 3c: Invalid fallback pool specs rejected cleanly */
    static const char *BAD[] = { "127.0.0.1:0", "127.0.0.1:-1", "127.0.0.1:65536", "127.0.0.1:abc", ":3333" };
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", 43101,
                              "user", "x", NULL, NULL, NULL, fb_log_sink);
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; ++i) {
        g_fb_err_logs = 0;
        if (worksrc_stratum_set_fallback(BAD[i], DEVFEE_WORKER_KNOTS, "x") == 0 || g_fb_err_logs == 0) {
            fail("Config 3c validation", BAD[i]);
            return;
        }
    }
    ok("Config 3c (Fallback port validation): rejects 0, -1, 65536, non-numeric, empty host");
    devfee_reset();
}

/* ---- Config 4: Explicit --devfee-pool / --devfee-worker override ------- */

static void test_config4_explicit_override(void)
{
    int main_port = 0, custom_dev_port = 0;
    int main_lfd = loop_listen(&main_port);
    int dev_lfd  = loop_listen(&custom_dev_port);
    if (main_lfd < 0 || dev_lfd < 0) { fail("Config 4 setup", "listen failed"); return; }

    char explicit_pool[64], resolved_pool[256];
    snprintf(explicit_pool, sizeof explicit_pool, "127.0.0.1:%d", custom_dev_port);
    const char *w = NULL, *p = NULL;
    devfee_resolve_stratum_target(0, "127.0.0.1", main_port,
                                  explicit_pool, "custom_fry.override", "devpw",
                                  resolved_pool, sizeof resolved_pool, &w, &p);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "operator.rig9", "userpw",
                              resolved_pool, w, p, NULL);
    const worksrc_t *be = worksrc_stratum_backend();
    be->poll(40000);

    int main_cfd = loop_accept(main_lfd, 2000);
    int dev_cfd  = loop_accept(dev_lfd, 2000);
    /* Verify main_lfd did NOT get a second connection */
    int spurious = loop_accept(main_lfd, 50);
    close(main_lfd); close(dev_lfd);
    if (main_cfd < 0 || dev_cfd < 0 || spurious >= 0) {
        fail("Config 4 routing", "explicit devfee-pool did not isolate from main pool");
        if (main_cfd >= 0) close(main_cfd);
        if (dev_cfd >= 0) close(dev_cfd);
        if (spurious >= 0) close(spurious);
        return;
    }

    char mbuf[2048], dbuf[2048];
    loop_recv(main_cfd, mbuf, sizeof mbuf, 500);
    loop_recv(dev_cfd,  dbuf, sizeof dbuf, 500);
    if (!strstr(dbuf, "\"custom_fry.override\"") || !strstr(dbuf, "\"devpw\"")) {
        fail("Config 4 credentials", "explicit devfee worker/pass not sent");
        close(main_cfd); close(dev_cfd);
        return;
    }

    send_sub_ok(main_cfd, 1);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_cfd, 2, 1);

    send_sub_ok(dev_cfd, 1);
    send_str(dev_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(dev_cfd, 2, 1);
    send_notify(dev_cfd, "override_job", 0xc4);

    int submitted = 0;
    for (unsigned i = 1; i <= 10; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "ov_main_%u", i);
        send_notify(main_cfd, jid, i);
        sleep_ms(4);
        be->poll(40000 + i);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && i == 10) {
            for (uint64_t nonce = 0; nonce < 16384; ++nonce) {
                uint64_t top64 = sia_expected_top64(ctx.ss4, nonce);
                if (be->on_candidate(&ctx, nonce, top64) == WORKSRC_CAND_SOLUTION) {
                    submitted = 1;
                    break;
                }
            }
        }
    }
    char sbuf[2048];
    loop_recv(dev_cfd, sbuf, sizeof sbuf, 500);
    close(main_cfd); close(dev_cfd);

    if (!submitted || !strstr(sbuf, "\"custom_fry.override\"") || !strstr(sbuf, "\"override_job\"") ||
        devfee_pool_dev_jobs() != 1 || devfee_pool_skipped() != 0 || devfee_pool_shares() != 1) {
        fail("Config 4 submit", "explicit override share not submitted to custom dev pool");
        return;
    }
    ok("Config 4 (Explicit --devfee-pool/--devfee-worker/--devfee-pass): isolated dev session & share submitted");
    devfee_reset();
}

/* ---- Config 5: Pool failover & reconnect stability --------------------- */

static void test_config5_failover_reconnect_stability(void)
{
    int main_port = 0, redir_port = 0, dev_port = 0;
    int main_lfd  = loop_listen(&main_port);
    int redir_lfd = loop_listen(&redir_port);
    int dev_lfd   = loop_listen(&dev_port);
    if (main_lfd < 0 || redir_lfd < 0 || dev_lfd < 0) {
        fail("Config 5 setup", "listen failed");
        return;
    }

    char dev_pool[64];
    snprintf(dev_pool, sizeof dev_pool, "127.0.0.1:%d", dev_port);

    devfee_reset();
    worksrc_stratum_configure(WORKSRC_CHAIN_KNOTS, "127.0.0.1", main_port,
                              "user.failover", "x",
                              dev_pool, DEVFEE_WORKER_KNOTS, "x", NULL);
    const worksrc_t *be = worksrc_stratum_backend();
    uint64_t t = 50000;
    be->poll(t);

    int main_cfd = loop_accept(main_lfd, 2000);
    int dev_cfd  = loop_accept(dev_lfd, 2000);
    if (main_cfd < 0 || dev_cfd < 0) {
        fail("Config 5 initial connect", "failed to connect");
        close(main_lfd); close(redir_lfd); close(dev_lfd);
        return;
    }

    char buf[2048];
    loop_recv(main_cfd, buf, sizeof buf, 500);
    loop_recv(dev_cfd,  buf, sizeof buf, 500);

    send_sub_ok(main_cfd, 1);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_cfd, 2, 1);

    send_sub_ok(dev_cfd, 1);
    send_str(dev_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(dev_cfd, 2, 1);
    send_notify(dev_cfd, "dev_phase1", 0xa1);

    /* Phase 1 (epochs 1..10): both pools healthy -> epoch #10 mined on dev */
    int works = 0;
    for (unsigned i = 1; i <= 10; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "p1_%u", i);
        send_notify(main_cfd, jid, i);
        sleep_ms(3);
        be->poll(++t);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) works++;
    }

    /* Phase 2: Main pool sends client.reconnect to redir_port; dev pool drops! */
    char rc_msg[256];
    snprintf(rc_msg, sizeof rc_msg,
             "{\"id\":null,\"method\":\"client.reconnect\",\"params\":[\"127.0.0.1\",%d,2]}\n",
             redir_port);
    send_str(main_cfd, rc_msg);
    close(dev_cfd); dev_cfd = -1;
    sleep_ms(10);
    be->poll(++t);
    close(main_cfd); main_cfd = -1;

    /* Advance 3s so main connects to redir_port; dev is still in 5s backoff */
    t += 3;
    be->poll(t);
    int redir_cfd = loop_accept(redir_lfd, 2000);
    if (redir_cfd < 0) {
        fail("Config 5 client.reconnect", "main did not reconnect to redirect port");
        close(main_lfd); close(redir_lfd); close(dev_lfd);
        return;
    }
    loop_recv(redir_cfd, buf, sizeof buf, 500);
    send_sub_ok(redir_cfd, 4);
    send_str(redir_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(redir_cfd, 5, 1);

    /* Epochs 11..20 while dev pool is down (don't accept dev_lfd yet) -> epoch #20 skipped */
    for (unsigned i = 11; i <= 20; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "p2_%u", i);
        send_notify(redir_cfd, jid, i);
        sleep_ms(3);
        be->poll(t); /* keep same timestamp < retry_at so dev stays down */
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) works++;
    }

    /* Phase 3: Advance 10s -> dev pool reconnects & recovers!
     * Also drop redir_cfd so main reconnects back to original main_port (1-time redirect). */
    close(redir_cfd); redir_cfd = -1;
    sleep_ms(10);
    be->poll(++t);
    t += 15;
    be->poll(t);

    main_cfd = loop_accept(main_lfd, 2000);
    dev_cfd  = loop_accept(dev_lfd, 2000);
    if (main_cfd < 0 || dev_cfd < 0) {
        fail("Config 5 recovery", "main or dev did not recover after drop");
        if (main_cfd >= 0) close(main_cfd);
        if (dev_cfd >= 0) close(dev_cfd);
        close(main_lfd); close(redir_lfd); close(dev_lfd);
        return;
    }
    loop_recv(main_cfd, buf, sizeof buf, 500);
    loop_recv(dev_cfd,  buf, sizeof buf, 500);

    send_sub_ok(main_cfd, 7);
    send_str(main_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(main_cfd, 8, 1);

    send_sub_ok(dev_cfd, 4);
    send_str(dev_cfd, "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[0.0000000012]}\n");
    send_auth(dev_cfd, 5, 1);
    send_notify(dev_cfd, "dev_phase3", 0xa3);
    sleep_ms(10);
    be->poll(++t);

    /* Epochs 21..40: both pools recovered -> #30 and #40 route to dev_phase3! */
    int dev_recovered_hits = 0;
    for (unsigned i = 21; i <= 40; ++i) {
        char jid[32];
        snprintf(jid, sizeof jid, "p3_%u", i);
        send_notify(main_cfd, jid, i);
        sleep_ms(3);
        be->poll(++t);
        work_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        if (be->get_work(&ctx) == 0 && ctx.valid) {
            works++;
            if ((i == 30 || i == 40) && ctx.ss4[31] == 0xa3) dev_recovered_hits++;
        }
    }

    worksrc_stratum_status_t st;
    worksrc_stratum_status(&st);
    close(main_cfd); close(dev_cfd);
    close(main_lfd); close(redir_lfd); close(dev_lfd);

    if (works != 40 || dev_recovered_hits != 2 || st.reconnects < 3 ||
        devfee_pool_jobs() != 40 || devfee_pool_dev_jobs() != 4 ||
        devfee_pool_skipped() != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "works=%d recov=%d reconn=%llu jobs=%llu dev=%llu skip=%llu",
                 works, dev_recovered_hits, (unsigned long long)st.reconnects,
                 (unsigned long long)devfee_pool_jobs(),
                 (unsigned long long)devfee_pool_dev_jobs(),
                 (unsigned long long)devfee_pool_skipped());
        fail("Config 5 stability", msg);
        return;
    }
    ok("Config 5 (Pool failover/reconnect): 40/40 jobs across redirect+drop+recovery, 1 outage skip, 3/4 dev epochs mined");
    devfee_reset();
}

int main(void)
{
    printf("SELFTEST devfee-matrix (5-Config 10%% Matrix)\n");
    test_config1_solo_gbt_coinbase();
    test_config2_address_pool();
    test_config3_account_pool_and_fallback();
    test_config4_explicit_override();
    test_config5_failover_reconnect_stability();
    printf("SELFTEST devfee-matrix %s (%d passed, %d failures)\n",
           g_fail ? "FAIL" : "PASS", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
