#ifndef GHOSTLOCK_SUPPORT_CPU_PIN_H
#define GHOSTLOCK_SUPPORT_CPU_PIN_H

/*
 * The one CPU-pinning core, C-callable so the C timer and the C++ native share it.
 *
 * Dependency-free on purpose (libc + <sched.h> only, no logging, no exceptions):
 * the AArch32 compat helper and the timer are statically linked C programs that
 * must not pull in the native layers.
 *
 * Every caller keeps its own policy and log format:
 *   - the native race: two distinct roles, wait->consume, fail-closed;
 *   - the compat helper: same;
 *   - the timer: a verified set and a role layout, fail-closed;
 *   - the spray / main pin: best-effort, log-only.
 *
 * The facts this returns are distinct on purpose:
 *   set_ok       sched_setaffinity returned 0 (a single-CPU mask also means the
 *                CPU was in cpu_active_mask at that instant);
 *   readback_ok  sched_getaffinity succeeded afterwards;
 *   exact        the readback is exactly the requested CPU (mask count == 1).
 * A successful set with a non-exact readback is a vendor/cpuset override and is
 * visible, not retried here.
 *
 * `cpu_pin_probe_all` deliberately probes every CPU 0..CPU_SETSIZE-1 rather than
 * the calling thread's sched_getaffinity mask: a helper forked from an already
 * pinned thread inherits a single-CPU mask while the cpuset still permits others
 * (the 6.1.134 report: the fallback's world was one CPU and gave up).
 */

#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct cpu_pin_result {
    int set_ok;
    int readback_ok;
    int exact;
    int error;
    cpu_set_t mask;
    int now_cpu;
};

static inline int cpu_pin_valid(int cpu)
{
    return cpu >= 0 && cpu < CPU_SETSIZE;
}

static inline int cpu_pin_read_mask(cpu_set_t *out)
{
    if (out == NULL) return 0;
    CPU_ZERO(out);
    return sched_getaffinity(0, sizeof(*out), out) == 0;
}

static inline int cpu_pin_mask_count(const cpu_set_t *mask)
{
    int count = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
        if (CPU_ISSET(cpu, mask)) count++;
    return count;
}

static inline int cpu_pin_mask_is_exact(const cpu_set_t *mask, int cpu)
{
    return cpu_pin_valid(cpu) && cpu_pin_mask_count(mask) == 1 &&
           CPU_ISSET(cpu, mask);
}

/* The kernel's Cpus_allowed_list form (commas only), for the callers' logs. */
static inline int cpu_pin_format_mask(const cpu_set_t *mask, char *out,
                                      size_t cap)
{
    size_t used = 0;
    if (out == NULL || cap == 0) return 0;
    out[0] = '\0';
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        int written;
        if (!CPU_ISSET(cpu, mask)) continue;
        written = snprintf(out + used, cap - used, used ? ",%d" : "%d", cpu);
        if (written < 0 || (size_t)written >= cap - used) {
            out[cap - 1] = '\0';
            return 0;
        }
        used += (size_t)written;
    }
    if (used == 0) snprintf(out, cap, "none");
    return 1;
}

static inline struct cpu_pin_result cpu_pin_set_mask(const cpu_set_t *want)
{
    struct cpu_pin_result result;
    memset(&result, 0, sizeof(result));
    errno = 0;
    result.set_ok = sched_setaffinity(0, sizeof(*want), want) == 0;
    result.error = result.set_ok ? 0 : errno;
    if (result.set_ok) result.readback_ok = cpu_pin_read_mask(&result.mask);
    if (result.set_ok && !result.readback_ok) result.error = errno;
    result.now_cpu = sched_getcpu();
    return result;
}

/* Set one CPU on the calling thread and require the readback to be exactly it. */
static inline struct cpu_pin_result cpu_pin_exact(int cpu)
{
    struct cpu_pin_result result;
    cpu_set_t want;
    memset(&result, 0, sizeof(result));
    if (!cpu_pin_valid(cpu)) {
        result.error = EINVAL;
        result.now_cpu = sched_getcpu();
        return result;
    }
    CPU_ZERO(&want);
    CPU_SET(cpu, &want);
    result = cpu_pin_set_mask(&want);
    result.exact = result.readback_ok && cpu_pin_mask_is_exact(&result.mask, cpu);
    return result;
}

/* Probe one CPU without changing the caller's final mask: save, pin, read back,
 * restore. This is the authoritative "can this thread run here" test. */
static inline int cpu_pin_probe(int cpu)
{
    cpu_set_t saved;
    struct cpu_pin_result result;
    if (!cpu_pin_read_mask(&saved)) return 0;
    result = cpu_pin_exact(cpu);
    (void) sched_setaffinity(0, sizeof(saved), &saved);
    return result.exact;
}

/* Every CPU 0..CPU_SETSIZE-1 that accepts an exact pin, ascending; the count is
 * returned even when cap is smaller than the verified set. */
static inline int cpu_pin_probe_all(int *out, int cap)
{
    int count = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (!cpu_pin_probe(cpu)) continue;
        if (out != NULL && count < cap) out[count] = cpu;
        count++;
    }
    return count;
}

/* The CPU's hardware maximum frequency in kHz, or 0 when cpufreq is absent. */
static inline long cpu_pin_max_khz(int cpu)
{
    static const char *const names[] = {"cpuinfo_max_freq", "scaling_max_freq"};
    char path[128];
    char buffer[32];
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        FILE *f;
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/%s",
                 cpu, names[i]);
        f = fopen(path, "r");
        if (f == NULL) continue;
        if (fgets(buffer, sizeof(buffer), f) != NULL) {
            fclose(f);
            return strtol(buffer, NULL, 10);
        }
        fclose(f);
    }
    return 0;
}

/* The best verified CPU that is not `exclude`: highest max frequency, ties to
 * the lowest id (a zero frequency ranks last, as in the timer's layout). */
static inline int cpu_pin_pick_best(int exclude)
{
    int best = -1;
    long best_khz = -1;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        long khz;
        if (cpu == exclude) continue;
        if (!cpu_pin_probe(cpu)) continue;
        khz = cpu_pin_max_khz(cpu);
        if (khz > best_khz) {
            best_khz = khz;
            best = cpu;
        }
    }
    return best;
}

/* The preferred CPU, then the best ranked verified CPU that is not `exclude`,
 * re-tried `attempts` times; -1 when nothing takes an exact pin. */
static inline int cpu_pin_resolve(int preferred, int exclude, int attempts)
{
    if (attempts <= 0) attempts = 1;
    for (int attempt = 0; attempt < attempts; attempt++) {
        int best;
        if (attempt == 0 && preferred != exclude && cpu_pin_valid(preferred) &&
            cpu_pin_exact(preferred).exact)
            return preferred;
        best = cpu_pin_pick_best(exclude);
        if (best < 0) return -1;
        if (cpu_pin_exact(best).exact) return best;
    }
    return -1;
}

/* True while the calling thread is still on `cpu` (the mid-run guard). */
static inline int cpu_pin_check(int cpu)
{
    return sched_getcpu() == cpu;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* GHOSTLOCK_SUPPORT_CPU_PIN_H */
