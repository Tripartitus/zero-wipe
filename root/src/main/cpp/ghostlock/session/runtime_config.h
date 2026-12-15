#ifndef GHOSTLOCK_RUNTIME_CONFIG_H
#define GHOSTLOCK_RUNTIME_CONFIG_H

#include "profile/model.h"

#include <cstdint>
#include <string>

namespace ghostlock::config {
    /* User-authoritative tri-state for the vendor vr.ko tag behaviour. Auto
     * consults the version/probe recommendation; On and Off are final. */
    enum class VrKoMode : uint8_t {
        Auto = 0,
        On = 1,
        Off = 2,
    };

    /* One runtime snapshot captured once from the environment. Paths own their
     * storage; callers convert to c_str() only at syscall/exec boundaries so no
     * temporary string pointer can outlive the snapshot. */
    class RuntimeConfig final {
    public:
        int32_t main_cpu = 0;
        int32_t consumer_cpu = 1;
        /* The planned driver (the route main/owner CPU); -1 = no plan. Set by
         * the backend's setup stage. */
        int32_t driver_cpu = -1;
        std::string home_dir = "/data/local/tmp";
        std::string root_script_path = "/data/local/tmp/.zw_cleanup.sh";
        /* The cleanup script's own log file, inside the app's files folder. */
        std::string cleanup_log_path = "/data/local/tmp/zw_cleanup.log";
        /* The cleanup script writes its verdict here for the app to read. */
        std::string cleanup_result_path = "/data/local/tmp/zw_cleanup_result.txt";
        /* The app's run folder; empty disables optional diagnostic sidecars. */
        std::string debug_dir;
        /* ZW_BOOTLOADER_DIR: when set, the shell stage reads lk_a and lk_b into
         * this folder before cleanup runs. Empty keeps the 3.3 behavior. */
        std::string bootloader_backup_dir;
        /* ZW_BOOTLOADER_WRITE_DIR and the two expected SHA-256 values: when set,
         * the shell stage writes lk_a and lk_b from this folder, re-reads both
         * and checks the hash before cleanup runs. Empty keeps earlier behavior. */
        std::string bootloader_write_dir;
        std::string bootloader_write_sha_a;
        std::string bootloader_write_sha_b;
        /* ZW_BOOTLOADER_WRITE_RESULT: the app's result file for the write run. */
        std::string bootloader_write_result_path;
        /* GHOSTLOCK_ANCHOR_TRUSTED: the app proved this install's data predates
         * the current boot, so a missing anchor state file means no run has
         * happened since the region was zeroed, and slot 0 is safe. */
        bool anchor_trusted = false;

        /* GHOSTLOCK_VRKO_TAG_CLEAR: clear the vendor's per-task tags. Auto asks
         * the backend for the probe/version recommendation; On/Off are final. */
        VrKoMode vrko_tag_clear = VrKoMode::Auto;

        RuntimeConfig() noexcept = default;

        /* Capture the process environment exactly once. */
        int32_t init();

        /* Merge the profile's recommended CPU pair when both cores are in the
         * allowed cpuset; the carrier placement in run_setup overwrites it. */
        int32_t apply_profile(const profile::TargetProfile *profile);

        void log() const;
    };

    /* The process snapshot is owned by ExploitSession. Callers reach it through
     * this accessor. */
    RuntimeConfig &runtime_config_snapshot() noexcept;

    constexpr const char *vr_ko_mode_name(VrKoMode mode) noexcept {
        switch (mode) {
            case VrKoMode::On: return "on";
            case VrKoMode::Off: return "off";
            case VrKoMode::Auto: break;
        }
        return "auto";
    }
} // namespace ghostlock::config

#endif
