/*
 * Copyright (c) 2026, COVESA
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *    * Redistributions of source code must retain the above copyright notice,
 *      this list of conditions and the following disclaimer.
 *    * Redistributions in binary form must reproduce the above copyright
 *      notice, this list of conditions and the following disclaimer in the
 *      documentation and/or other materials provided with the distribution.
 *    * Neither the name of COVESA nor the names of its contributors may be
 *      used to endorse or promote products derived from this software without
 *      specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file
 * Performance benchmark for the header accessors of the ACF message formats in
 * avtp/acf (IEEE Std. 1722-2025, chapter 9.4).
 *
 * For each format the following operations are measured:
 *
 *  - hdr-get:   read every header field through its public getter
 *  - hdr-set:   write every header field through its public setter
 *
 * The fields of each format are listed once (see the FIELDS_* X-macros below);
 * the getter, setter and self-check code is generated from that list.
 *
 * Results are reported in CPU cycles per operation. Cycles are taken from the
 * hardware PMU core cycle counter (Linux perf_event_open, user space only) or,
 * on x86, from the time stamp counter (constant rate reference cycles).
 *
 * Every measurement is auto-calibrated so that one run lasts at least the
 * configured minimum time; the fewest cycles of several runs are reported.
 * Before any timing, a self-check validates that all header fields of the
 * selected formats round-trip correctly.
 */

#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>
#define HAVE_PMU 1
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#define HAVE_TSC 1
#endif

#include "avtp/acf/AcfCommon.h"
#include "avtp/acf/Abb.h"
#include "avtp/acf/Can.h"
#include "avtp/acf/CanBrief.h"
#include "avtp/acf/CanBriefV2.h"
#include "avtp/acf/CanV2.h"
#include "avtp/acf/CanXl.h"
#include "avtp/acf/CanXlBrief.h"
#include "avtp/acf/Checksum.h"
#include "avtp/acf/Crc.h"
#include "avtp/acf/FlexRay.h"
#include "avtp/acf/Gbb.h"
#include "avtp/acf/Gisf.h"
#include "avtp/acf/Gpc.h"
#include "avtp/acf/I2C.h"
#include "avtp/acf/I2CBrief.h"
#include "avtp/acf/Lin.h"
#include "avtp/acf/Most.h"
#include "avtp/acf/Sensor.h"
#include "avtp/acf/SensorBrief.h"

#define DEFAULT_MIN_TIME_MS 100u
#define DEFAULT_REPEATS 5u

/* Large enough for every header, including the CRC data quadlet after ACF_CRC. */
#define PDU_STORAGE_LEN 32u

static volatile uint64_t sink;

/*
 * Keeps the compiler from hoisting loop-invariant loads or coalescing stores
 * across iterations; applied identically to every measurement.
 */
#if defined(__GNUC__)
#define COMPILER_BARRIER() __asm__ __volatile__("" ::: "memory")
#else
#define COMPILER_BARRIER() (sink ^= 1u)
#endif

typedef enum { CYC_AUTO, CYC_PMU, CYC_TSC } CycleSource_t;

static struct {
    uint64_t min_ns;
    unsigned repeats;
    uint32_t formats; /* bit i selects formats[i] */
    bool csv;
    CycleSource_t counter;
} cfg = {
    .min_ns = DEFAULT_MIN_TIME_MS * 1000000ULL,
    .repeats = DEFAULT_REPEATS,
    .formats = UINT32_MAX,
    .csv = false,
    .counter = CYC_AUTO,
};

/* 8 byte aligned scratch buffer shared by all formats. */
static uint64_t pdu_storage[PDU_STORAGE_LEN / sizeof(uint64_t)];

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* ------------------------------------------------------------------------- */
/* Cycle counters                                                            */
/* ------------------------------------------------------------------------- */

/* Raw counter reading; enabled/running are only used by the PMU source. */
typedef struct {
    uint64_t value;
    uint64_t enabled;
    uint64_t running;
} CycleSample_t;

#ifdef HAVE_PMU
static int pmu_fd = -1;

static bool pmu_read(CycleSample_t *s)
{
    uint64_t buf[3];

    if (read(pmu_fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
        return false;
    }
    s->value = buf[0];
    s->enabled = buf[1];
    s->running = buf[2];
    return true;
}

static bool pmu_open(void)
{
    struct perf_event_attr attr;
    CycleSample_t a, b;

    memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.type = PERF_TYPE_HARDWARE;
    attr.config = PERF_COUNT_HW_CPU_CYCLES;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    attr.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;

    pmu_fd = (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
    if (pmu_fd < 0) {
        return false;
    }

    /* Some VMs accept the event but never count; make sure it advances. */
    if (pmu_read(&a)) {
        for (volatile unsigned i = 0; i < 100000u; i++) {
        }
        if (pmu_read(&b) && b.value > a.value && b.running > a.running) {
            return true;
        }
    }
    close(pmu_fd);
    pmu_fd = -1;
    return false;
}
#endif

static const char *counter_name(void)
{
    return cfg.counter == CYC_PMU ? "pmu" : "tsc";
}

static const char *counter_description(void)
{
    return cfg.counter == CYC_PMU ? "PMU core cycles (perf_event_open, user space only)"
                                  : "TSC reference cycles (rdtsc, constant rate)";
}

static bool counter_init(void)
{
    CycleSource_t requested = cfg.counter;

#ifdef HAVE_PMU
    if (requested == CYC_AUTO || requested == CYC_PMU) {
        if (pmu_open()) {
            cfg.counter = CYC_PMU;
            return true;
        }
        if (requested == CYC_PMU) {
            fprintf(stderr, "PMU cycle counter unavailable (check "
                            "/proc/sys/kernel/perf_event_paranoid or VM PMU support)\n");
            return false;
        }
    }
#endif
#ifdef HAVE_TSC
    if (requested == CYC_AUTO) {
        fprintf(stderr, "note: PMU cycle counter unavailable, falling back to TSC\n");
    }
    cfg.counter = CYC_TSC;
    return true;
#else
    fprintf(stderr, "no cycle counter available on this platform\n");
    return false;
#endif
}

static inline CycleSample_t cycles_now(void)
{
    CycleSample_t s = {0, 0, 0};

#ifdef HAVE_PMU
    if (cfg.counter == CYC_PMU) {
        if (!pmu_read(&s)) {
            fprintf(stderr, "failed to read PMU cycle counter\n");
            exit(1);
        }
        return s;
    }
#endif
#ifdef HAVE_TSC
    _mm_lfence();
    s.value = __rdtsc();
    _mm_lfence();
#endif
    return s;
}

static uint64_t cycles_delta(const CycleSample_t *start, const CycleSample_t *end)
{
    uint64_t cycles = end->value - start->value;

    if (cfg.counter == CYC_PMU) {
        uint64_t enabled = end->enabled - start->enabled;
        uint64_t running = end->running - start->running;

        /* Scale up if the kernel multiplexed the counter during the run. */
        if (running > 0 && running < enabled) {
            cycles = (uint64_t)((double)cycles * (double)enabled / (double)running);
        }
    }
    return cycles;
}


static void report(const char *fmt, const char *op, unsigned fields, uint64_t iters,
                   uint64_t best_cycles)
{
    double cycles_per_op = (double)best_cycles / (double)iters;
    double cycles_per_field = cycles_per_op / (double)fields;

    if (cfg.csv) {
        printf("%s,%s,%s,%u,%" PRIu64 ",%.3f,%.3f\n", counter_name(), fmt, op, fields, iters,
               cycles_per_op, cycles_per_field);
    } else {
        printf("  %-14s %-8s %6u %12.2f %12.2f\n", fmt, op, fields, cycles_per_op,
               cycles_per_field);
    }
}

/*
 * Runs `body` in a loop with `bench_i` as iteration counter. The iteration count
 * is doubled until one run takes at least cfg.min_ns of wall time, then the
 * lowest cycle count of cfg.repeats runs is reported. `bench_sum` accumulates
 * results to keep them live.
 */
#define BENCH(fmt, op, fields, body)                                                               \
    do {                                                                                           \
        uint64_t bench_iters = 1024;                                                               \
        uint64_t bench_best = UINT64_MAX;                                                          \
        uint64_t bench_sum = 0;                                                                    \
        for (;;) {                                                                                 \
            uint64_t bench_start = now_ns();                                                       \
            for (uint64_t bench_i = 0; bench_i < bench_iters; bench_i++) {                         \
                COMPILER_BARRIER();                                                                \
                body;                                                                              \
            }                                                                                      \
            if (now_ns() - bench_start >= cfg.min_ns || bench_iters >= (1ULL << 40)) {             \
                break;                                                                             \
            }                                                                                      \
            bench_iters *= 2;                                                                      \
        }                                                                                          \
        for (unsigned bench_r = 0; bench_r < cfg.repeats; bench_r++) {                             \
            CycleSample_t bench_c0 = cycles_now();                                                 \
            for (uint64_t bench_i = 0; bench_i < bench_iters; bench_i++) {                         \
                COMPILER_BARRIER();                                                                \
                body;                                                                              \
            }                                                                                      \
            CycleSample_t bench_c1 = cycles_now();                                                 \
            uint64_t bench_elapsed = cycles_delta(&bench_c0, &bench_c1);                           \
            if (bench_elapsed < bench_best) {                                                      \
                bench_best = bench_elapsed;                                                        \
            }                                                                                      \
        }                                                                                          \
        sink += bench_sum;                                                                         \
        report(fmt, op, fields, bench_iters, bench_best);                                          \
    } while (0)

/* ------------------------------------------------------------------------- */
/* Header fields per format: X(getter, setter, width in bits)                */
/* ------------------------------------------------------------------------- */

/* ABB/GBB read_size and segment_num share one field; it is listed once. */
#define FIELDS_ABB(X)                                                                              \
    X(Avtp_Abb_GetPad, Avtp_Abb_SetPad, 2)                                                         \
    X(Avtp_Abb_IsMtv, Avtp_Abb_SetMtv, 1)                                                          \
    X(Avtp_Abb_GetByteBusId, Avtp_Abb_SetByteBusId, 11)                                            \
    X(Avtp_Abb_GetEvt, Avtp_Abb_SetEvt, 4)                                                         \
    X(Avtp_Abb_IsHs, Avtp_Abb_SetHs, 1)                                                            \
    X(Avtp_Abb_IsCs, Avtp_Abb_SetCs, 1)                                                            \
    X(Avtp_Abb_GetTransactionNum, Avtp_Abb_SetTransactionNum, 8)                                   \
    X(Avtp_Abb_IsOp, Avtp_Abb_SetOp, 1)                                                            \
    X(Avtp_Abb_IsRsp, Avtp_Abb_SetRsp, 1)                                                          \
    X(Avtp_Abb_IsErr, Avtp_Abb_SetErr, 1)                                                          \
    X(Avtp_Abb_IsMs, Avtp_Abb_SetMs, 1)                                                            \
    X(Avtp_Abb_GetReadSize, Avtp_Abb_SetReadSize, 12)

#define FIELDS_GBB(X)                                                                              \
    X(Avtp_Gbb_GetPad, Avtp_Gbb_SetPad, 2)                                                         \
    X(Avtp_Gbb_IsMtv, Avtp_Gbb_SetMtv, 1)                                                          \
    X(Avtp_Gbb_GetByteBusId, Avtp_Gbb_SetByteBusId, 11)                                            \
    X(Avtp_Gbb_GetMessageTimestamp, Avtp_Gbb_SetMessageTimestamp, 64)                              \
    X(Avtp_Gbb_GetEvt, Avtp_Gbb_SetEvt, 4)                                                         \
    X(Avtp_Gbb_IsHs, Avtp_Gbb_SetHs, 1)                                                            \
    X(Avtp_Gbb_IsCs, Avtp_Gbb_SetCs, 1)                                                            \
    X(Avtp_Gbb_GetTransactionNum, Avtp_Gbb_SetTransactionNum, 8)                                   \
    X(Avtp_Gbb_IsOp, Avtp_Gbb_SetOp, 1)                                                            \
    X(Avtp_Gbb_IsRsp, Avtp_Gbb_SetRsp, 1)                                                          \
    X(Avtp_Gbb_IsErr, Avtp_Gbb_SetErr, 1)                                                          \
    X(Avtp_Gbb_IsMs, Avtp_Gbb_SetMs, 1)                                                            \
    X(Avtp_Gbb_GetReadSize, Avtp_Gbb_SetReadSize, 12)

#define FIELDS_CAN(X)                                                                              \
    X(Avtp_Can_GetPad, Avtp_Can_SetPad, 2)                                                         \
    X(Avtp_Can_IsMtv, Avtp_Can_SetMtv, 1)                                                          \
    X(Avtp_Can_IsRtr, Avtp_Can_SetRtr, 1)                                                          \
    X(Avtp_Can_IsEff, Avtp_Can_SetEff, 1)                                                          \
    X(Avtp_Can_IsBrs, Avtp_Can_SetBrs, 1)                                                          \
    X(Avtp_Can_IsFdf, Avtp_Can_SetFdf, 1)                                                          \
    X(Avtp_Can_IsEsi, Avtp_Can_SetEsi, 1)                                                          \
    X(Avtp_Can_GetCanBusId, Avtp_Can_SetCanBusId, 5)                                               \
    X(Avtp_Can_GetMessageTimestamp, Avtp_Can_SetMessageTimestamp, 64)                              \
    X(Avtp_Can_GetCanIdentifier, Avtp_Can_SetCanIdentifier, 29)

#define FIELDS_CAN_BRIEF(X)                                                                        \
    X(Avtp_CanBrief_GetPad, Avtp_CanBrief_SetPad, 2)                                               \
    X(Avtp_CanBrief_IsMtv, Avtp_CanBrief_SetMtv, 1)                                                \
    X(Avtp_CanBrief_IsRtr, Avtp_CanBrief_SetRtr, 1)                                                \
    X(Avtp_CanBrief_IsEff, Avtp_CanBrief_SetEff, 1)                                                \
    X(Avtp_CanBrief_IsBrs, Avtp_CanBrief_SetBrs, 1)                                                \
    X(Avtp_CanBrief_IsFdf, Avtp_CanBrief_SetFdf, 1)                                                \
    X(Avtp_CanBrief_IsEsi, Avtp_CanBrief_SetEsi, 1)                                                \
    X(Avtp_CanBrief_GetCanBusId, Avtp_CanBrief_SetCanBusId, 5)                                     \
    X(Avtp_CanBrief_GetCanIdentifier, Avtp_CanBrief_SetCanIdentifier, 29)

#define FIELDS_CAN_V2(X)                                                                           \
    X(Avtp_CanV2_GetPad, Avtp_CanV2_SetPad, 2)                                                     \
    X(Avtp_CanV2_IsMtv, Avtp_CanV2_SetMtv, 1)                                                      \
    X(Avtp_CanV2_IsRtr, Avtp_CanV2_SetRtr, 1)                                                      \
    X(Avtp_CanV2_IsEff, Avtp_CanV2_SetEff, 1)                                                      \
    X(Avtp_CanV2_GetCanBusId, Avtp_CanV2_SetCanBusId, 11)                                          \
    X(Avtp_CanV2_GetMessageTimestamp, Avtp_CanV2_SetMessageTimestamp, 64)                          \
    X(Avtp_CanV2_IsBrs, Avtp_CanV2_SetBrs, 1)                                                      \
    X(Avtp_CanV2_IsFdf, Avtp_CanV2_SetFdf, 1)                                                      \
    X(Avtp_CanV2_IsEsi, Avtp_CanV2_SetEsi, 1)                                                      \
    X(Avtp_CanV2_GetCanIdentifier, Avtp_CanV2_SetCanIdentifier, 29)

#define FIELDS_CAN_BRIEF_V2(X)                                                                     \
    X(Avtp_CanBriefV2_GetPad, Avtp_CanBriefV2_SetPad, 2)                                           \
    X(Avtp_CanBriefV2_IsMtv, Avtp_CanBriefV2_SetMtv, 1)                                            \
    X(Avtp_CanBriefV2_IsRtr, Avtp_CanBriefV2_SetRtr, 1)                                            \
    X(Avtp_CanBriefV2_IsEff, Avtp_CanBriefV2_SetEff, 1)                                            \
    X(Avtp_CanBriefV2_GetCanBusId, Avtp_CanBriefV2_SetCanBusId, 11)                                \
    X(Avtp_CanBriefV2_IsBrs, Avtp_CanBriefV2_SetBrs, 1)                                            \
    X(Avtp_CanBriefV2_IsFdf, Avtp_CanBriefV2_SetFdf, 1)                                            \
    X(Avtp_CanBriefV2_IsEsi, Avtp_CanBriefV2_SetEsi, 1)                                            \
    X(Avtp_CanBriefV2_GetCanIdentifier, Avtp_CanBriefV2_SetCanIdentifier, 29)

#define FIELDS_CAN_XL(X)                                                                           \
    X(Avtp_CanXl_GetPad, Avtp_CanXl_SetPad, 2)                                                     \
    X(Avtp_CanXl_IsMtv, Avtp_CanXl_SetMtv, 1)                                                      \
    X(Avtp_CanXl_GetCanBusId, Avtp_CanXl_SetCanBusId, 11)                                          \
    X(Avtp_CanXl_GetMessageTimestamp, Avtp_CanXl_SetMessageTimestamp, 64)                          \
    X(Avtp_CanXl_GetVcid, Avtp_CanXl_SetVcid, 8)                                                   \
    X(Avtp_CanXl_GetSdt, Avtp_CanXl_SetSdt, 8)                                                     \
    X(Avtp_CanXl_IsRrs, Avtp_CanXl_SetRrs, 1)                                                      \
    X(Avtp_CanXl_IsSec, Avtp_CanXl_SetSec, 1)                                                      \
    X(Avtp_CanXl_GetPriorityId, Avtp_CanXl_SetPriorityId, 11)                                      \
    X(Avtp_CanXl_GetAcceptanceField, Avtp_CanXl_SetAcceptanceField, 32)                            \
    X(Avtp_CanXl_GetTransactionNum, Avtp_CanXl_SetTransactionNum, 8)                               \
    X(Avtp_CanXl_IsMs, Avtp_CanXl_SetMs, 1)                                                        \
    X(Avtp_CanXl_GetSegmentNum, Avtp_CanXl_SetSegmentNum, 12)

#define FIELDS_CAN_XL_BRIEF(X)                                                                     \
    X(Avtp_CanXlBrief_GetPad, Avtp_CanXlBrief_SetPad, 2)                                           \
    X(Avtp_CanXlBrief_IsMtv, Avtp_CanXlBrief_SetMtv, 1)                                            \
    X(Avtp_CanXlBrief_GetCanBusId, Avtp_CanXlBrief_SetCanBusId, 11)                                \
    X(Avtp_CanXlBrief_GetVcid, Avtp_CanXlBrief_SetVcid, 8)                                         \
    X(Avtp_CanXlBrief_GetSdt, Avtp_CanXlBrief_SetSdt, 8)                                           \
    X(Avtp_CanXlBrief_IsRrs, Avtp_CanXlBrief_SetRrs, 1)                                            \
    X(Avtp_CanXlBrief_IsSec, Avtp_CanXlBrief_SetSec, 1)                                            \
    X(Avtp_CanXlBrief_GetPriorityId, Avtp_CanXlBrief_SetPriorityId, 11)                            \
    X(Avtp_CanXlBrief_GetAcceptanceField, Avtp_CanXlBrief_SetAcceptanceField, 32)                  \
    X(Avtp_CanXlBrief_GetTransactionNum, Avtp_CanXlBrief_SetTransactionNum, 8)                     \
    X(Avtp_CanXlBrief_IsMs, Avtp_CanXlBrief_SetMs, 1)                                              \
    X(Avtp_CanXlBrief_GetSegmentNum, Avtp_CanXlBrief_SetSegmentNum, 12)

#define FIELDS_CHECKSUM(X) X(Avtp_Checksum_GetChecksum, Avtp_Checksum_SetChecksum, 16)

#define FIELDS_CRC(X)                                                                              \
    X(Avtp_Crc_GetCrcType, Avtp_Crc_SetCrcType, 4)                                                 \
    X(Avtp_Crc_GetCrcData, Avtp_Crc_SetCrcData, 32)

#define FIELDS_FLEXRAY(X)                                                                          \
    X(Avtp_FlexRay_GetPad, Avtp_FlexRay_SetPad, 2)                                                 \
    X(Avtp_FlexRay_IsMtv, Avtp_FlexRay_SetMtv, 1)                                                  \
    X(Avtp_FlexRay_GetFrBusId, Avtp_FlexRay_SetFrBusId, 5)                                         \
    X(Avtp_FlexRay_GetChan, Avtp_FlexRay_SetChan, 2)                                               \
    X(Avtp_FlexRay_IsStr, Avtp_FlexRay_SetStr, 1)                                                  \
    X(Avtp_FlexRay_IsSyn, Avtp_FlexRay_SetSyn, 1)                                                  \
    X(Avtp_FlexRay_IsPre, Avtp_FlexRay_SetPre, 1)                                                  \
    X(Avtp_FlexRay_IsNfi, Avtp_FlexRay_SetNfi, 1)                                                  \
    X(Avtp_FlexRay_GetMessageTimestamp, Avtp_FlexRay_SetMessageTimestamp, 64)                      \
    X(Avtp_FlexRay_GetFrFrameId, Avtp_FlexRay_SetFrFrameId, 11)                                    \
    X(Avtp_FlexRay_GetCycle, Avtp_FlexRay_SetCycle, 6)

#define FIELDS_GISF(X)                                                                             \
    X(Avtp_Gisf_GetPad, Avtp_Gisf_SetPad, 2)                                                       \
    X(Avtp_Gisf_IsMtv, Avtp_Gisf_SetMtv, 1)                                                        \
    X(Avtp_Gisf_GetImageSensorId, Avtp_Gisf_SetImageSensorId, 11)                                  \
    X(Avtp_Gisf_GetMessageTimestamp, Avtp_Gisf_SetMessageTimestamp, 64)                            \
    X(Avtp_Gisf_IsEl, Avtp_Gisf_SetEl, 1)                                                          \
    X(Avtp_Gisf_IsTl, Avtp_Gisf_SetTl, 1)                                                          \
    X(Avtp_Gisf_IsEf, Avtp_Gisf_SetEf, 1)                                                          \
    X(Avtp_Gisf_GetEvt, Avtp_Gisf_SetEvt, 4)                                                       \
    X(Avtp_Gisf_IsBf, Avtp_Gisf_SetBf, 1)                                                          \
    X(Avtp_Gisf_GetLineTypeId, Avtp_Gisf_SetLineTypeId, 5)                                         \
    X(Avtp_Gisf_GetEvt2, Avtp_Gisf_SetEvt2, 8)                                                     \
    X(Avtp_Gisf_GetISeqNum, Avtp_Gisf_SetISeqNum, 8)                                               \
    X(Avtp_Gisf_GetLineNumber, Avtp_Gisf_SetLineNumber, 16)

#define FIELDS_GPC(X) X(Avtp_Gpc_GetGpcMsgId, Avtp_Gpc_SetGpcMsgId, 48)

#define FIELDS_I2C(X)                                                                              \
    X(Avtp_I2C_GetPad, Avtp_I2C_SetPad, 2)                                                         \
    X(Avtp_I2C_IsMtv, Avtp_I2C_SetMtv, 1)                                                          \
    X(Avtp_I2C_GetI2CBusId, Avtp_I2C_SetI2CBusId, 11)                                              \
    X(Avtp_I2C_GetMessageTimestamp, Avtp_I2C_SetMessageTimestamp, 64)                              \
    X(Avtp_I2C_GetI2CCode, Avtp_I2C_SetI2CCode, 4)                                                 \
    X(Avtp_I2C_IsTrr, Avtp_I2C_SetTrr, 1)                                                          \
    X(Avtp_I2C_GetTransactionNum, Avtp_I2C_SetTransactionNum, 8)                                   \
    X(Avtp_I2C_GetEvt, Avtp_I2C_SetEvt, 4)                                                         \
    X(Avtp_I2C_GetExceptionCode, Avtp_I2C_SetExceptionCode, 4)                                     \
    X(Avtp_I2C_GetI2CData, Avtp_I2C_SetI2CData, 8)

#define FIELDS_I2C_BRIEF(X)                                                                        \
    X(Avtp_I2CBrief_GetPad, Avtp_I2CBrief_SetPad, 2)                                               \
    X(Avtp_I2CBrief_IsMtv, Avtp_I2CBrief_SetMtv, 1)                                                \
    X(Avtp_I2CBrief_GetI2CBusId, Avtp_I2CBrief_SetI2CBusId, 11)                                    \
    X(Avtp_I2CBrief_GetI2CCode, Avtp_I2CBrief_SetI2CCode, 4)                                       \
    X(Avtp_I2CBrief_IsTrr, Avtp_I2CBrief_SetTrr, 1)                                                \
    X(Avtp_I2CBrief_GetTransactionNum, Avtp_I2CBrief_SetTransactionNum, 8)                         \
    X(Avtp_I2CBrief_GetEvt, Avtp_I2CBrief_SetEvt, 4)                                               \
    X(Avtp_I2CBrief_GetExceptionCode, Avtp_I2CBrief_SetExceptionCode, 4)                           \
    X(Avtp_I2CBrief_GetI2CData, Avtp_I2CBrief_SetI2CData, 8)

#define FIELDS_LIN(X)                                                                              \
    X(Avtp_Lin_GetPad, Avtp_Lin_SetPad, 2)                                                         \
    X(Avtp_Lin_IsMtv, Avtp_Lin_SetMtv, 1)                                                          \
    X(Avtp_Lin_GetLinBusId, Avtp_Lin_SetLinBusId, 5)                                               \
    X(Avtp_Lin_GetLinIdentifier, Avtp_Lin_SetLinIdentifier, 8)                                     \
    X(Avtp_Lin_GetMessageTimestamp, Avtp_Lin_SetMessageTimestamp, 64)

#define FIELDS_MOST(X)                                                                             \
    X(Avtp_Most_GetPad, Avtp_Most_SetPad, 2)                                                       \
    X(Avtp_Most_IsMtv, Avtp_Most_SetMtv, 1)                                                        \
    X(Avtp_Most_GetMostNetId, Avtp_Most_SetMostNetId, 5)                                           \
    X(Avtp_Most_GetMessageTimestamp, Avtp_Most_SetMessageTimestamp, 64)                            \
    X(Avtp_Most_GetDeviceId, Avtp_Most_SetDeviceId, 16)                                            \
    X(Avtp_Most_GetFblockId, Avtp_Most_SetFblockId, 8)                                             \
    X(Avtp_Most_GetInstId, Avtp_Most_SetInstId, 8)                                                 \
    X(Avtp_Most_GetFuncId, Avtp_Most_SetFuncId, 12)                                                \
    X(Avtp_Most_GetOpType, Avtp_Most_SetOpType, 4)

#define FIELDS_SENSOR(X)                                                                           \
    X(Avtp_Sensor_IsMtv, Avtp_Sensor_SetMtv, 1)                                                    \
    X(Avtp_Sensor_GetNumSensor, Avtp_Sensor_SetNumSensor, 7)                                       \
    X(Avtp_Sensor_GetSz, Avtp_Sensor_SetSz, 2)                                                     \
    X(Avtp_Sensor_GetSensorGroup, Avtp_Sensor_SetSensorGroup, 6)                                   \
    X(Avtp_Sensor_GetMessageTimestamp, Avtp_Sensor_SetMessageTimestamp, 64)

#define FIELDS_SENSOR_BRIEF(X)                                                                     \
    X(Avtp_SensorBrief_IsMtv, Avtp_SensorBrief_SetMtv, 1)                                          \
    X(Avtp_SensorBrief_GetNumSensor, Avtp_SensorBrief_SetNumSensor, 7)                             \
    X(Avtp_SensorBrief_GetSz, Avtp_SensorBrief_SetSz, 2)                                           \
    X(Avtp_SensorBrief_GetSensorGroup, Avtp_SensorBrief_SetSensorGroup, 6)

/* ------------------------------------------------------------------------- */
/* Generated per-format code                                                 */
/* ------------------------------------------------------------------------- */

#define FIELD_MASK(bits) (~0ULL >> (64u - (bits)))
#define CHECK_PATTERN 0x0123456789ABCDEFULL

#define X_COUNT(get, set, bits) +1u
#define X_GET(get, set, bits) sum += (uint64_t)get(pdu);
#define X_SET(get, set, bits) set(pdu, v & FIELD_MASK(bits));
#define X_CHECK(get, set, bits)                                                                    \
    if ((uint64_t)get(pdu) != (v & FIELD_MASK(bits))) {                                            \
        fprintf(stderr, "self-check failed: %s() with pattern 0x%016" PRIx64 "\n", #get, v);       \
        ok = false;                                                                                \
    }

/*
 * Defines <id>_get(), <id>_set(), <id>_check() and <id>_bench() for one format.
 * hdr-set writes the loop counter so that every iteration stores new values.
 */
#define DEFINE_FORMAT(id, type, init, hlen, FIELDS)                                                \
    static inline uint64_t id##_get(const type *pdu)                                               \
    {                                                                                              \
        uint64_t sum = 0;                                                                          \
        FIELDS(X_GET)                                                                              \
        return sum;                                                                                \
    }                                                                                              \
    static inline void id##_set(type *pdu, uint64_t v) { FIELDS(X_SET) }                           \
    static bool id##_check(void)                                                                   \
    {                                                                                              \
        type *pdu = (type *)pdu_storage;                                                           \
        bool ok = true;                                                                            \
        for (unsigned k = 0; k < 2; k++) {                                                         \
            const uint64_t v = k == 0 ? CHECK_PATTERN : ~CHECK_PATTERN;                            \
            memset(pdu_storage, 0xFF, sizeof(pdu_storage));                                        \
            init(pdu);                                                                             \
            uint8_t msg_type = Avtp_AcfCommon_GetAcfMsgType((const Avtp_AcfCommon_t *)pdu);        \
            id##_set(pdu, v);                                                                      \
            FIELDS(X_CHECK)                                                                        \
            if (Avtp_AcfCommon_GetAcfMsgType((const Avtp_AcfCommon_t *)pdu) != msg_type) {         \
                fprintf(stderr, "self-check failed: %s acf_msg_type overwritten\n", #id);          \
                ok = false;                                                                        \
            }                                                                                      \
        }                                                                                          \
        return ok;                                                                                 \
    }                                                                                              \
    static void id##_bench(const char *name)                                                       \
    {                                                                                              \
        type *pdu = (type *)pdu_storage;                                                           \
        const unsigned fields = 0u FIELDS(X_COUNT);                                                \
        init(pdu);                                                                                 \
        id##_set(pdu, CHECK_PATTERN);                                                              \
        BENCH(name, "hdr-get", fields, bench_sum += id##_get(pdu));                                \
        BENCH(name, "hdr-set", fields, id##_set(pdu, bench_i);                                     \
              bench_sum += ((const uint8_t *)pdu)[(hlen) - 1u]);                                   \
    }

DEFINE_FORMAT(abb, Avtp_Abb_t, Avtp_Abb_Init, AVTP_ABB_HEADER_LEN, FIELDS_ABB)
DEFINE_FORMAT(gbb, Avtp_Gbb_t, Avtp_Gbb_Init, AVTP_GBB_HEADER_LEN, FIELDS_GBB)
DEFINE_FORMAT(can, Avtp_Can_t, Avtp_Can_Init, AVTP_CAN_HEADER_LEN, FIELDS_CAN)
DEFINE_FORMAT(can_brief, Avtp_CanBrief_t, Avtp_CanBrief_Init, AVTP_CAN_BRIEF_HEADER_LEN,
              FIELDS_CAN_BRIEF)
DEFINE_FORMAT(can_v2, Avtp_CanV2_t, Avtp_CanV2_Init, AVTP_CAN_V2_HEADER_LEN, FIELDS_CAN_V2)
DEFINE_FORMAT(can_brief_v2, Avtp_CanBriefV2_t, Avtp_CanBriefV2_Init, AVTP_CAN_BRIEF_V2_HEADER_LEN,
              FIELDS_CAN_BRIEF_V2)
DEFINE_FORMAT(can_xl, Avtp_CanXl_t, Avtp_CanXl_Init, AVTP_CANXL_HEADER_LEN, FIELDS_CAN_XL)
DEFINE_FORMAT(can_xl_brief, Avtp_CanXlBrief_t, Avtp_CanXlBrief_Init, AVTP_CANXL_BRIEF_HEADER_LEN,
              FIELDS_CAN_XL_BRIEF)
DEFINE_FORMAT(checksum, Avtp_Checksum_t, Avtp_Checksum_Init, AVTP_CHECKSUM_HEADER_LEN,
              FIELDS_CHECKSUM)
DEFINE_FORMAT(crc, Avtp_Crc_t, Avtp_Crc_Init, AVTP_CRC_HEADER_LEN, FIELDS_CRC)
DEFINE_FORMAT(flexray, Avtp_FlexRay_t, Avtp_FlexRay_Init, AVTP_FLEXRAY_HEADER_LEN, FIELDS_FLEXRAY)
DEFINE_FORMAT(gisf, Avtp_Gisf_t, Avtp_Gisf_Init, AVTP_GISF_HEADER_LEN, FIELDS_GISF)
DEFINE_FORMAT(gpc, Avtp_Gpc_t, Avtp_Gpc_Init, AVTP_GPC_HEADER_LEN, FIELDS_GPC)
DEFINE_FORMAT(i2c, Avtp_I2C_t, Avtp_I2C_Init, AVTP_I2C_HEADER_LEN, FIELDS_I2C)
DEFINE_FORMAT(i2c_brief, Avtp_I2CBrief_t, Avtp_I2CBrief_Init, AVTP_I2C_BRIEF_HEADER_LEN,
              FIELDS_I2C_BRIEF)
DEFINE_FORMAT(lin, Avtp_Lin_t, Avtp_Lin_Init, AVTP_LIN_HEADER_LEN, FIELDS_LIN)
DEFINE_FORMAT(most, Avtp_Most_t, Avtp_Most_Init, AVTP_MOST_HEADER_LEN, FIELDS_MOST)
DEFINE_FORMAT(sensor, Avtp_Sensor_t, Avtp_Sensor_Init, AVTP_SENSOR_HEADER_LEN, FIELDS_SENSOR)
DEFINE_FORMAT(sensor_brief, Avtp_SensorBrief_t, Avtp_SensorBrief_Init,
              AVTP_SENSOR_BRIEF_HEADER_LEN, FIELDS_SENSOR_BRIEF)

typedef struct {
    const char *name;
    const char *header;
    unsigned header_len;
    unsigned num_fields;
    bool (*check)(void);
    void (*bench)(const char *name);
} FormatDesc_t;

#define FORMAT(name, header, id, hlen, FIELDS)                                                     \
    {name, header, hlen, 0u FIELDS(X_COUNT), id##_check, id##_bench}

static const FormatDesc_t formats[] = {
    FORMAT("abb", "Abb.h", abb, AVTP_ABB_HEADER_LEN, FIELDS_ABB),
    FORMAT("gbb", "Gbb.h", gbb, AVTP_GBB_HEADER_LEN, FIELDS_GBB),
    FORMAT("can", "Can.h", can, AVTP_CAN_HEADER_LEN, FIELDS_CAN),
    FORMAT("can-brief", "CanBrief.h", can_brief, AVTP_CAN_BRIEF_HEADER_LEN, FIELDS_CAN_BRIEF),
    FORMAT("can-v2", "CanV2.h", can_v2, AVTP_CAN_V2_HEADER_LEN, FIELDS_CAN_V2),
    FORMAT("can-brief-v2", "CanBriefV2.h", can_brief_v2, AVTP_CAN_BRIEF_V2_HEADER_LEN,
           FIELDS_CAN_BRIEF_V2),
    FORMAT("can-xl", "CanXl.h", can_xl, AVTP_CANXL_HEADER_LEN, FIELDS_CAN_XL),
    FORMAT("can-xl-brief", "CanXlBrief.h", can_xl_brief, AVTP_CANXL_BRIEF_HEADER_LEN,
           FIELDS_CAN_XL_BRIEF),
    FORMAT("checksum", "Checksum.h", checksum, AVTP_CHECKSUM_HEADER_LEN, FIELDS_CHECKSUM),
    FORMAT("crc", "Crc.h", crc, AVTP_CRC_HEADER_LEN, FIELDS_CRC),
    FORMAT("flexray", "FlexRay.h", flexray, AVTP_FLEXRAY_HEADER_LEN, FIELDS_FLEXRAY),
    FORMAT("gisf", "Gisf.h", gisf, AVTP_GISF_HEADER_LEN, FIELDS_GISF),
    FORMAT("gpc", "Gpc.h", gpc, AVTP_GPC_HEADER_LEN, FIELDS_GPC),
    FORMAT("i2c", "I2C.h", i2c, AVTP_I2C_HEADER_LEN, FIELDS_I2C),
    FORMAT("i2c-brief", "I2CBrief.h", i2c_brief, AVTP_I2C_BRIEF_HEADER_LEN, FIELDS_I2C_BRIEF),
    FORMAT("lin", "Lin.h", lin, AVTP_LIN_HEADER_LEN, FIELDS_LIN),
    FORMAT("most", "Most.h", most, AVTP_MOST_HEADER_LEN, FIELDS_MOST),
    FORMAT("sensor", "Sensor.h", sensor, AVTP_SENSOR_HEADER_LEN, FIELDS_SENSOR),
    FORMAT("sensor-brief", "SensorBrief.h", sensor_brief, AVTP_SENSOR_BRIEF_HEADER_LEN,
           FIELDS_SENSOR_BRIEF),
};

#define NUM_FORMATS (sizeof(formats) / sizeof(formats[0]))

_Static_assert(NUM_FORMATS <= 32, "cfg.formats is a 32 bit mask");

/* ------------------------------------------------------------------------- */
/* Command line                                                              */
/* ------------------------------------------------------------------------- */

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  -f, --format LIST   comma separated formats or 'all' (default: all),\n"
            "                      see --list\n"
            "  -l, --list          list available formats and exit\n"
            "  -t, --time MS       minimum duration of one run in ms (default: %u)\n"
            "  -r, --repeats N     runs per measurement, lowest cycle count is reported\n"
            "                      (default: %u)\n"
            "  -C, --counter SRC   cycle counter: auto, pmu or tsc (default: auto)\n"
            "                      pmu: core cycles via perf_event_open (Linux)\n"
            "                      tsc: constant rate reference cycles via rdtsc (x86)\n"
            "                      auto: pmu if available, otherwise tsc\n"
            "  -c, --csv           machine readable CSV output\n"
            "  -h, --help          show this help\n",
            prog, DEFAULT_MIN_TIME_MS, DEFAULT_REPEATS);
}

static void list_formats(void)
{
    printf("  %-14s %-16s %8s %6s\n", "format", "header file", "hdr len", "fields");
    for (unsigned i = 0; i < NUM_FORMATS; i++) {
        printf("  %-14s %-16s %8u %6u\n", formats[i].name, formats[i].header,
               formats[i].header_len, formats[i].num_fields);
    }
}

static bool parse_ulong(const char *s, unsigned long max, unsigned long *out)
{
    char *end;
    unsigned long v;

    if (s == NULL || *s == '\0' || *s == '-') {
        return false;
    }
    v = strtoul(s, &end, 10);
    if (*end != '\0' || v > max) {
        return false;
    }
    *out = v;
    return true;
}

static bool parse_formats(char *list)
{
    uint32_t mask = 0;

    for (char *tok = strtok(list, ","); tok != NULL; tok = strtok(NULL, ",")) {
        bool found = false;

        if (strcmp(tok, "all") == 0) {
            mask = UINT32_MAX;
            continue;
        }
        for (unsigned i = 0; i < NUM_FORMATS; i++) {
            if (strcmp(tok, formats[i].name) == 0) {
                mask |= 1u << i;
                found = true;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "invalid format: %s (see --list)\n", tok);
            return false;
        }
    }
    if (mask == 0) {
        fprintf(stderr, "empty format list\n");
        return false;
    }
    cfg.formats = mask;
    return true;
}

static bool parse_args(int argc, char **argv)
{
    static const struct option opts[] = {
        {"format", required_argument, NULL, 'f'},  {"list", no_argument, NULL, 'l'},
        {"time", required_argument, NULL, 't'},    {"repeats", required_argument, NULL, 'r'},
        {"counter", required_argument, NULL, 'C'}, {"csv", no_argument, NULL, 'c'},
        {"help", no_argument, NULL, 'h'},          {NULL, 0, NULL, 0},
    };
    int opt;
    unsigned long v;

    while ((opt = getopt_long(argc, argv, "f:lt:r:C:ch", opts, NULL)) != -1) {
        switch (opt) {
        case 'f':
            if (!parse_formats(optarg)) {
                return false;
            }
            break;
        case 'l':
            list_formats();
            exit(0);
        case 't':
            if (!parse_ulong(optarg, 60000, &v) || v == 0) {
                fprintf(stderr, "invalid time: %s\n", optarg);
                return false;
            }
            cfg.min_ns = (uint64_t)v * 1000000ULL;
            break;
        case 'r':
            if (!parse_ulong(optarg, 1000, &v) || v == 0) {
                fprintf(stderr, "invalid repeats: %s\n", optarg);
                return false;
            }
            cfg.repeats = (unsigned)v;
            break;
        case 'C':
            if (strcmp(optarg, "auto") == 0) {
                cfg.counter = CYC_AUTO;
            } else if (strcmp(optarg, "pmu") == 0) {
                cfg.counter = CYC_PMU;
            } else if (strcmp(optarg, "tsc") == 0) {
                cfg.counter = CYC_TSC;
            } else {
                fprintf(stderr, "invalid counter: %s\n", optarg);
                return false;
            }
            break;
        case 'c':
            cfg.csv = true;
            break;
        case 'h':
            usage(argv[0]);
            exit(0);
        default:
            return false;
        }
    }
    if (optind != argc) {
        fprintf(stderr, "unexpected argument: %s\n", argv[optind]);
        return false;
    }
    return true;
}

int main(int argc, char **argv)
{
    bool ok = true;

    if (!parse_args(argc, argv)) {
        usage(argv[0]);
        return 2;
    }

    for (unsigned i = 0; i < NUM_FORMATS; i++) {
        if ((cfg.formats & (1u << i)) && !formats[i].check()) {
            ok = false;
        }
    }
    if (!ok) {
        return 1;
    }

    if (!counter_init()) {
        return 1;
    }

    if (cfg.csv) {
        printf("counter,format,operation,fields,iterations,cycles_per_op,cycles_per_field\n");
    } else {
        printf("perf-acf: ACF header accessors, compiler %s\n", __VERSION__);
        printf("counter: %s\n", counter_description());
#ifdef PERF_ACF_FORCE_INLINE
        printf("inlining: forced (OPEN1722_PERF_FORCE_INLINE=ON)\n");
#else
        printf("inlining: compiler heuristics (OPEN1722_PERF_FORCE_INLINE=OFF)\n");
#endif
        printf("min run time %" PRIu64 " ms, lowest of %u runs\n\n",
               (uint64_t)(cfg.min_ns / 1000000u), cfg.repeats);
        printf("  %-14s %-8s %6s %12s %12s\n", "format", "op", "fields", "cycles/op",
               "cycles/field");
    }

    for (unsigned i = 0; i < NUM_FORMATS; i++) {
        if (cfg.formats & (1u << i)) {
            formats[i].bench(formats[i].name);
        }
    }

    if (!cfg.csv) {
        printf("\nsink=%" PRIu64 " (prevents the compiler from discarding the loops)\n", sink);
    }
    return 0;
}
