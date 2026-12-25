/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
/* Time-based developer fee.
 *
 * Every DEVFEE_INTERVAL-th template is mined to the developer address instead of
 * the operator's. Templates are pushed on a fixed cadence, so a share of
 * templates is a share of hashing time, which is what makes this a *time*-based
 * fee rather than a share-based one.
 */
#ifndef OSPREY_DEVFEE_H
#define OSPREY_DEVFEE_H

#include <stddef.h>
#include <stdint.h>

#define DEVFEE_PERCENT  10
#define DEVFEE_INTERVAL 10                 /* 1 in 10 == 10% */

/* Fry Networks, BTCB2 (BLAKE2b Knots fork). Verified bech32: hrp bc, witness
 * v0, program 12e023d773abcec4dbe4ebe90424ecac94e5a470. */
#define DEVFEE_ADDRESS  "bc1qztsz84mn408vfklya05sgf8v4j2wtfrscszene"

/* Fry Networks, Siacoin payout address (76-char hex unlock hash + checksum).
 * NOT a bech32 address -- never feed to the Knots coinbase builder. */
#define DEVFEE_SIA_ADDRESS \
    "6fcc0d5243aab6255a92c6e9cc992c63e1b1e2f11af77c3945ab2fd96ebb41467af0db44ae62"

/* Default public Stratum worker identities for address-based pools when no
 * explicit --devfee-worker is provided. */
#define DEVFEE_WORKER_KNOTS  DEVFEE_ADDRESS ".frydev"
#define DEVFEE_WORKER_SIA    DEVFEE_SIA_ADDRESS ".frydev"

/* Optional documented fallback dev-fee pool target when an account-based main
 * pool rejects <fry_wallet>.frydev. Empty by default so offline/private nodes
 * never dial an unrequested host; supply via --devfee-fallback-pool HOST:PORT
 * or the OSPREY_DEVFEE_FALLBACK_POOL environment variable. */
#define DEVFEE_FALLBACK_POOL_DEFAULT ""

/* Advance the template counter and return the address to pay. Call exactly once
 * per template. */
const char *devfee_next_payout(const char *user_address);

/* Whether the CURRENT template (the one the last call selected) is a dev-fee
 * template. */
int devfee_current_is_dev(void);

uint64_t devfee_templates_total(void);
uint64_t devfee_templates_dev(void);

/* ---------------------------------------------------------------- pool mode
 *
 * Pool mining has no coinbase to redirect: the pool builds the block, and the
 * miner only ever sees a header. So the fee cannot be taken by swapping an
 * address the way devfee_next_payout() does. The equivalent is to spend one job
 * in DEVFEE_INTERVAL mining for the developer's own pool account, on a separate
 * stratum session.
 *
 * These counters are kept apart from the template counters above on purpose.
 * The GBT path's numbers are asserted by selftest_block.c and must not move,
 * and conflating "templates mined" with "pool jobs mined" would make both
 * numbers mean nothing.
 *
 * When no dev pool is configured the epoch is still counted and then recorded
 * as skipped, so status.json can report the difference between the fee that was
 * scheduled and the fee that was actually taken. Reporting a fee as taken when
 * it was not would be a lie told by a number, which is the hardest kind to
 * notice.
 */

/* Advance the pool-job counter. Returns 1 if this job is a dev-fee job. */
int devfee_pool_epoch(void);

/* A dev-fee job that could not be honoured (no dev pool, or it was not ready). */
void devfee_pool_skip(void);

/* A dev-fee job that was routed to the optional fallback dev-fee pool. */
void devfee_pool_fallback_job(void);

/* A share was actually submitted on the dev session. */
void devfee_pool_credit(void);

uint64_t devfee_pool_jobs(void);
uint64_t devfee_pool_dev_jobs(void);
uint64_t devfee_pool_fallback_jobs(void);
uint64_t devfee_pool_skipped(void);
uint64_t devfee_pool_shares(void);

/* Resolve the effective dev-fee Stratum pool/worker/password when pool mode is
 * active. Absent an explicit --devfee-pool / --devfee-worker, defaults to the
 * user's configured pool host:port using Fry Networks' public payout address
 * for the active chain (is_sia != 0 -> DEVFEE_WORKER_SIA, else
 * DEVFEE_WORKER_KNOTS). Account-based pools that reject wallet auth cause the
 * dev session to remain unauthorized and activate the optional fallback dev
 * pool (if configured) or fall back cleanly to devfee_pool_skip() without
 * disrupting user mining. */
void devfee_resolve_stratum_target(int is_sia,
                                   const char *user_host, int user_port,
                                   const char *explicit_pool,
                                   const char *explicit_worker,
                                   const char *explicit_pass,
                                   char *out_pool, size_t out_pool_sz,
                                   const char **out_worker,
                                   const char **out_pass);

/* Resolve the optional fallback dev-fee Stratum target used ONLY when the
 * primary dev session's authorize is rejected. Passing "none" or "off" as
 * explicit_pool disables fallback explicitly. */
void devfee_resolve_fallback_target(int is_sia,
                                    const char *explicit_pool,
                                    const char *explicit_worker,
                                    const char *explicit_pass,
                                    char *out_pool, size_t out_pool_sz,
                                    const char **out_worker,
                                    const char **out_pass);

/* Test seam: reset the counter so selftests are order-independent. */
void devfee_reset(void);

#endif /* OSPREY_DEVFEE_H */
