/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#include "devfee.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

static uint64_t g_total;
static uint64_t g_dev;
static int      g_current_is_dev;

const char *devfee_next_payout(const char *user_address)
{
    g_total++;
    /* Counting from 1 means the first dev template is #10, not #0 -- the
     * operator gets the first nine. */
    g_current_is_dev = (g_total % DEVFEE_INTERVAL) == 0;
    if (g_current_is_dev) {
        g_dev++;
        return DEVFEE_ADDRESS;
    }
    /* No user address configured: fall back to the dev address rather than
     * building a coinbase with a NULL script. The caller is expected to supply
     * one; this only keeps a misconfiguration from producing an unspendable
     * block. */
    return user_address ? user_address : DEVFEE_ADDRESS;
}

int      devfee_current_is_dev(void)  { return g_current_is_dev; }
uint64_t devfee_templates_total(void) { return g_total; }
uint64_t devfee_templates_dev(void)   { return g_dev; }

/* ---------------------------------------------------------------- pool mode */

static uint64_t g_pool_jobs;
static uint64_t g_pool_dev_jobs;
static uint64_t g_pool_fallback_jobs;
static uint64_t g_pool_skipped;
static uint64_t g_pool_shares;

int devfee_pool_epoch(void)
{
    g_pool_jobs++;
    if ((g_pool_jobs % DEVFEE_INTERVAL) != 0) return 0;
    g_pool_dev_jobs++;
    return 1;
}

void devfee_pool_skip(void)         { g_pool_skipped++; }
void devfee_pool_fallback_job(void) { g_pool_fallback_jobs++; }
void devfee_pool_credit(void)       { g_pool_shares++; }

uint64_t devfee_pool_jobs(void)          { return g_pool_jobs; }
uint64_t devfee_pool_dev_jobs(void)      { return g_pool_dev_jobs; }
uint64_t devfee_pool_fallback_jobs(void) { return g_pool_fallback_jobs; }
uint64_t devfee_pool_skipped(void)       { return g_pool_skipped; }
uint64_t devfee_pool_shares(void)        { return g_pool_shares; }

void devfee_resolve_stratum_target(int is_sia,
                                   const char *user_host, int user_port,
                                   const char *explicit_pool,
                                   const char *explicit_worker,
                                   const char *explicit_pass,
                                   char *out_pool, size_t out_pool_sz,
                                   const char **out_worker,
                                   const char **out_pass)
{
    if (out_pool && out_pool_sz > 0) {
        if (explicit_pool && *explicit_pool)
            snprintf(out_pool, out_pool_sz, "%s", explicit_pool);
        else if (user_host && *user_host && user_port > 0)
            snprintf(out_pool, out_pool_sz, "%s:%d", user_host, user_port);
        else
            out_pool[0] = '\0';
    }
    if (out_worker) {
        if (explicit_worker && *explicit_worker)
            *out_worker = explicit_worker;
        else
            *out_worker = is_sia ? DEVFEE_WORKER_SIA : DEVFEE_WORKER_KNOTS;
    }
    if (out_pass) {
        *out_pass = (explicit_pass && *explicit_pass) ? explicit_pass : "x";
    }
}

void devfee_resolve_fallback_target(int is_sia,
                                    const char *explicit_pool,
                                    const char *explicit_worker,
                                    const char *explicit_pass,
                                    char *out_pool, size_t out_pool_sz,
                                    const char **out_worker,
                                    const char **out_pass)
{
    if (out_pool && out_pool_sz > 0) {
        if (explicit_pool && *explicit_pool) {
            if (strcmp(explicit_pool, "none") == 0 || strcmp(explicit_pool, "off") == 0)
                out_pool[0] = '\0';
            else
                snprintf(out_pool, out_pool_sz, "%s", explicit_pool);
        } else if (DEVFEE_FALLBACK_POOL_DEFAULT[0] != '\0') {
            snprintf(out_pool, out_pool_sz, "%s", DEVFEE_FALLBACK_POOL_DEFAULT);
        } else {
            out_pool[0] = '\0';
        }
    }
    if (out_worker) {
        if (explicit_worker && *explicit_worker)
            *out_worker = explicit_worker;
        else
            *out_worker = is_sia ? DEVFEE_WORKER_SIA : DEVFEE_WORKER_KNOTS;
    }
    if (out_pass) {
        *out_pass = (explicit_pass && *explicit_pass) ? explicit_pass : "x";
    }
}

void devfee_reset(void)
{
    g_total = 0;
    g_dev = 0;
    g_current_is_dev = 0;
    g_pool_jobs = 0;
    g_pool_dev_jobs = 0;
    g_pool_fallback_jobs = 0;
    g_pool_skipped = 0;
    g_pool_shares = 0;
}
