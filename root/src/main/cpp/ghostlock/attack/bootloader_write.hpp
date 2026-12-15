/*
 * ZeroWipe 4.4 — write the two exact patched bootloader images and verify them.
 *
 * The rooted child writes lk_a, re-reads lk_a and compares its SHA-256 with the
 * expected hash. If that fails, lk_b is not touched. Only when lk_a matches
 * does it write lk_b, re-read lk_b and compare. Both read-back images are also
 * saved in the staging folder so the app can hash them again.
 *
 * This is ZeroWipe's own code. No third-party bootloader patching code is
 * used. The write runs only in the existing rooted child during the shell
 * stage, before the cleanup script runs.
 */

#ifndef GHOSTLOCK_BOOTLOADER_WRITE_HPP
#define GHOSTLOCK_BOOTLOADER_WRITE_HPP

#include <cstdint>
#include <string>

namespace ghostlock::attack::bootloader_write {
    inline constexpr const char *kPartitions[2] = {"lk_a", "lk_b"};
    inline constexpr uint64_t kImageBytes = 16ULL * 1024ULL * 1024ULL;

    enum Status : uint32_t {
        kNotAttempted = 0,
        kOk = 1,
        kBadRequest = 2,
        kSourceOpenFailed = 3,
        kSourceSizeFailed = 4,
        kSourceHashMismatch = 5,
        kPartitionOpenFailed = 6,
        kSizeFailed = 7,
        kSizeMismatch = 8,
        kWriteFailed = 9,
        kReadbackOpenFailed = 10,
        kReadbackFailed = 11,
        kReadbackSaveFailed = 12,
        kVerifyMismatch = 13,
    };

    /* One fixed-size reply for both slots, written to the reply pipe. */
    struct Result {
        uint32_t status[2];
        uint32_t error[2];
        uint64_t bytes[2];
        uint32_t wrote[2];
        uint32_t verified[2];
    };
    static_assert(sizeof(Result) == 48, "the write reply layout is fixed");

    const char *status_name(uint32_t status);

    /* Runs in the rooted child (uid 0). Reads <dir>/lk_a.img and <dir>/lk_b.img,
     * checks each SHA-256 against the expected hex string, writes the partition
     * through /dev/block/by-name/<name> with stack-buffer fallbacks, re-reads it,
     * checks the SHA-256 again and saves <dir>/readback_<name>.img. Stops before
     * the second slot after any failure or mismatch. */
    Result apply(const std::string &dir, const std::string &expected_a,
                 const std::string &expected_b);
} // namespace ghostlock::attack::bootloader_write

#endif
