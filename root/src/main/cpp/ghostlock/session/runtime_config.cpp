#include "common.h"
#include "session/runtime_config.h"
#include "session/runtime_paths.h"
#include "vrko/vrko_tag.h"

using namespace ghostlock;

static int32_t runtime_config_init_cpus(config::RuntimeConfig *config) {
    config->main_cpu = 0;
    config->consumer_cpu = 1;

    cpu_set_t allowed;
    /* both CPU ids are range-checked against CPU_SETSIZE by init_cpus */
    if (ghostlock::cpu_affinity::read_mask(&allowed) &&
        (!CPU_ISSET(config->main_cpu, &allowed) ||
         !CPU_ISSET(config->consumer_cpu, &allowed))) {
        pr_warning("cores %d/%d not in allowed cpuset; falling back to 0/1\n",
                   config->main_cpu, config->consumer_cpu);
        config->main_cpu = 0;
        config->consumer_cpu = 1;
    }
    return 0;
}

static void runtime_config_init_paths(config::RuntimeConfig *config) {
    const char *home = getenv("GHOSTLOCK_HOME");
    if (!home || !home[0]) home = getenv("TMPDIR");
    if (!home || !home[0]) home = "/data/local/tmp";

    config->home_dir = ghostlock::config::normalize_home_dir(home);
    config->root_script_path =
            ghostlock::config::root_script_file(config->home_dir);

    const char *log_path = getenv("ZW_CLEANUP_LOG");
    config->cleanup_log_path = (log_path && log_path[0])
                                       ? std::string(log_path)
                                       : config->home_dir + "/zw_cleanup.log";
    const char *result_path = getenv("ZW_RESULT_PATH");
    config->cleanup_result_path = (result_path && result_path[0])
                                          ? std::string(result_path)
                                          : config->home_dir + "/zw_cleanup_result.txt";

    const char *anchor_trusted = getenv("GHOSTLOCK_ANCHOR_TRUSTED");
    config->anchor_trusted = anchor_trusted && anchor_trusted[0] &&
                             anchor_trusted[0] != '0';

    const char *debug_dir = getenv("ZW_DEBUG_DIR");
    config->debug_dir = (debug_dir && debug_dir[0]) ? std::string(debug_dir) : std::string();

    const char *backup_dir = getenv("ZW_BOOTLOADER_DIR");
    config->bootloader_backup_dir =
            (backup_dir && backup_dir[0]) ? std::string(backup_dir) : std::string();

    const char *write_dir = getenv("ZW_BOOTLOADER_WRITE_DIR");
    config->bootloader_write_dir =
            (write_dir && write_dir[0]) ? std::string(write_dir) : std::string();
    const char *write_sha_a = getenv("ZW_BOOTLOADER_WRITE_SHA_A");
    config->bootloader_write_sha_a =
            (write_sha_a && write_sha_a[0]) ? std::string(write_sha_a) : std::string();
    const char *write_sha_b = getenv("ZW_BOOTLOADER_WRITE_SHA_B");
    config->bootloader_write_sha_b =
            (write_sha_b && write_sha_b[0]) ? std::string(write_sha_b) : std::string();
    const char *write_result = getenv("ZW_BOOTLOADER_WRITE_RESULT");
    config->bootloader_write_result_path =
            (write_result && write_result[0]) ? std::string(write_result) : std::string();

    const char *tag_clear = getenv("GHOSTLOCK_VRKO_TAG_CLEAR");
    if (tag_clear && tag_clear[0]) {
        config->vrko_tag_clear =
                static_cast<ghostlock::config::VrKoMode>(vrko_mode_parse(tag_clear));
    }
}

/* Capture all process environment and CPU/path choices exactly once. */
int32_t ghostlock::config::RuntimeConfig::init() {
    main_cpu = 0;
    consumer_cpu = 1;
    driver_cpu = -1;
    home_dir.clear();
    root_script_path.clear();
    cleanup_log_path.clear();
    cleanup_result_path.clear();
    debug_dir.clear();
    bootloader_backup_dir.clear();
    bootloader_write_dir.clear();
    bootloader_write_sha_a.clear();
    bootloader_write_sha_b.clear();
    bootloader_write_result_path.clear();
    anchor_trusted = false;
    vrko_tag_clear = VrKoMode::Auto;

    runtime_config_init_cpus(this);
    runtime_config_init_paths(this);

    return 0;
}

/* Apply the profile's recommended CPU pair when both cores are usable. The
 * carrier placement in run_setup chooses the final waiter/consumer/driver. */
int32_t ghostlock::config::RuntimeConfig::apply_profile(
        const profile::TargetProfile *profile) {
    if (!profile || profile->execution() == nullptr) return -1;
    const int32_t rec_main = static_cast<int32_t>(profile->recommended_main_cpu());
    const int32_t rec_consumer = static_cast<int32_t>(profile->recommended_consumer_cpu());
    if (rec_main < 0 || rec_consumer < 0 ||
        rec_main >= CPU_SETSIZE || rec_consumer >= CPU_SETSIZE ||
        rec_main == rec_consumer) {
        return 0;
    }
    cpu_set_t allowed;
    if (!ghostlock::cpu_affinity::read_mask(&allowed) ||
        CPU_ISSET(rec_main, &allowed) || CPU_ISSET(rec_consumer, &allowed)) {
        main_cpu = rec_main;
        consumer_cpu = rec_consumer;
    }
    return 0;
}

/* Log the immutable runtime snapshot. */
void ghostlock::config::RuntimeConfig::log() const {
    pr_info("cpu pair: main=%d consumer=%d\n", main_cpu, consumer_cpu);
    pr_info("runtime home=%s script=%s\n", home_dir.c_str(),
            root_script_path.c_str());
    pr_info("vr.ko choice: tag_clear=%s\n",
            vr_ko_mode_name(vrko_tag_clear));
    if (!bootloader_backup_dir.empty()) {
        pr_info("bootloader backup dir=%s\n", bootloader_backup_dir.c_str());
    }
    if (!bootloader_write_dir.empty()) {
        pr_info("bootloader write dir=%s\n", bootloader_write_dir.c_str());
    }
}
