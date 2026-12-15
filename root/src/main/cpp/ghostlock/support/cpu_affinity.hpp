#ifndef GHOSTLOCK_SUPPORT_CPU_AFFINITY_HPP
#define GHOSTLOCK_SUPPORT_CPU_AFFINITY_HPP

/*
 * The C++ face of the one CPU-pinning core (`support/cpu_pin.h`). Nothing here
 * re-implements the pin: the C core owns the set/readback/exact rules and the
 * probe-all resolver, so the native, the AArch32 helper, the host tests and the
 * C timer all run the same code.
 *
 * Every caller keeps its own policy and log format:
 *   - the native race: two distinct roles, waiter first, fail-closed;
 *   - the compat helper: the same shape;
 *   - the timer: its verified set and role layout (C, includes cpu_pin.h directly);
 *   - the spray / main pin: best-effort, log-only.
 *
 * The facts this returns are distinct on purpose:
 *   set_ok       sched_setaffinity returned 0 (a single-CPU mask also means the
 *                CPU was in cpu_active_mask at that instant);
 *   readback_ok  sched_getaffinity succeeded afterwards;
 *   exact        the readback is exactly the requested CPU (CPU_COUNT == 1).
 * A successful set with a non-exact readback is a vendor/cpuset override and is
 * visible, not retried here.
 */

#include <cstddef>

#include <sched.h>

#include "support/cpu_pin.h"

namespace ghostlock::cpu_affinity {
    struct PinResult final {
        bool set_ok = false;
        bool readback_ok = false;
        bool exact = false;
        int error = 0;
        cpu_set_t mask{};
        int now_cpu = -1;
    };

    namespace detail {
        inline PinResult convert(const struct cpu_pin_result &raw) noexcept {
            PinResult result;
            result.set_ok = raw.set_ok != 0;
            result.readback_ok = raw.readback_ok != 0;
            result.exact = raw.exact != 0;
            result.error = raw.error;
            result.mask = raw.mask;
            result.now_cpu = raw.now_cpu;
            return result;
        }
    } // namespace detail

    [[nodiscard]] inline bool valid_cpu(int cpu) noexcept {
        return cpu_pin_valid(cpu) != 0;
    }

    [[nodiscard]] inline bool read_mask(cpu_set_t *out) noexcept {
        return cpu_pin_read_mask(out) != 0;
    }

    [[nodiscard]] inline bool mask_is_exact(const cpu_set_t &mask, int cpu) noexcept {
        return cpu_pin_mask_is_exact(&mask, cpu) != 0;
    }

    /* The kernel's Cpus_allowed_list form ("0,2-3" is not produced; commas
     * only), for the callers' logs. */
    inline bool format_mask(const cpu_set_t &mask, char *out, std::size_t cap) noexcept {
        return cpu_pin_format_mask(&mask, out, cap) != 0;
    }

    inline PinResult set_mask(const cpu_set_t &want) noexcept {
        return detail::convert(cpu_pin_set_mask(&want));
    }

    /* Set one CPU on the calling thread and require the readback to be that
     * CPU. */
    inline PinResult pin_current_thread(int cpu) noexcept {
        return detail::convert(cpu_pin_exact(cpu));
    }

    /* The reset mask: every CPU bit, intersected by the kernel with the
     * process's cpuset. */
    inline PinResult pin_all_current_thread() noexcept {
        cpu_set_t want;
        for (std::size_t i = 0; i < sizeof(want); i++)
            reinterpret_cast<unsigned char *>(&want)[i] = 0xff;
        return set_mask(want);
    }

    /* Probe one CPU without changing the caller's final mask: save, pin, read
     * back, restore. This is the authoritative "can this (possibly 32-bit)
     * thread run here" test; the readback must be the single CPU. */
    [[nodiscard]] inline bool probe_cpu(int cpu, cpu_set_t *saved_out = nullptr,
                                        int *error_out = nullptr) noexcept {
        cpu_set_t saved;
        if (!read_mask(&saved)) return false;
        if (saved_out != nullptr) *saved_out = saved;
        const PinResult result = pin_current_thread(cpu);
        if (error_out != nullptr) *error_out = result.error;
        (void) sched_setaffinity(0, sizeof(saved), &saved);
        return result.exact;
    }

    /* The shared resolver, ported from the compat helper: the preferred CPU,
     * then the best ranked verified CPU that is not `exclude`, bounded. -1 when
     * nothing takes an exact pin (the caller fails closed). */
    [[nodiscard]] inline int resolve_cpu(int preferred, int exclude,
                                         int attempts) noexcept {
        return cpu_pin_resolve(preferred, exclude, attempts);
    }

    /* The best verified CPU that is not `exclude`, by max frequency (ties to
     * the lowest id); -1 when nothing takes an exact pin. */
    [[nodiscard]] inline int pick_best(int exclude) noexcept {
        return cpu_pin_pick_best(exclude);
    }

    /* The mid-run guard: true while the calling thread is still on `cpu`. */
    [[nodiscard]] inline bool check_cpu(int cpu) noexcept {
        return cpu_pin_check(cpu) != 0;
    }
} // namespace ghostlock::cpu_affinity

#endif // GHOSTLOCK_SUPPORT_CPU_AFFINITY_HPP
