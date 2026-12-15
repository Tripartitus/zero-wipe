/*
 * ZeroWipe 4.1 — read-only bootloader backup.
 *
 * The rooted child opens the two bootloader partitions read only, copies their
 * bytes into the app's staging folder, and reports sizes and status back to the
 * native parent. No function here opens a bootloader partition for writing.
 * Every pathname passed to a syscall is kept in a stack buffer; 4.0 passed heap
 * std::string pointers and the rooted child got EFAULT from open().
 */

#ifndef GHOSTLOCK_BOOTLOADER_BACKUP_HPP
#define GHOSTLOCK_BOOTLOADER_BACKUP_HPP

#include <cstdint>
#include <string>

namespace ghostlock::attack::bootloader_backup {
    /* The fixed partition list. The app shows the same two names. */
    inline constexpr const char *kPartitions[2] = {"lk_a", "lk_b"};
    inline constexpr uint64_t kMaxBytes = 64ULL * 1024ULL * 1024ULL;

    enum Status : uint32_t {
        kOk = 0,
        kNoDir = 1,
        kOpenFailed = 2,
        kSizeFailed = 3,
        kReadFailed = 4,
        kWriteFailed = 5,
        kTooLarge = 6,
        kEmpty = 7,
    };

    /* One fixed-size reply for both partitions, written to the reply pipe. */
    struct Result {
        uint32_t status[2];
        uint32_t error[2];
        uint64_t bytes[2];
    };
    static_assert(sizeof(Result) == 32, "the backup reply layout is fixed");

    const char *status_name(uint32_t status);

    /* Runs in the rooted child (uid 0). Reads lk_a and lk_b through
     * /dev/block/by-name/<name> and stack-buffer fallbacks (readlink target,
     * openat by-name dirfd, stat major:minor, platform by-name, sysfs dev and
     * /proc/partitions), then writes <dir>/<name>.img with mode 0644. The
     * source partition is only read. */
    Result capture(const std::string &dir);
} // namespace ghostlock::attack::bootloader_backup

#endif
