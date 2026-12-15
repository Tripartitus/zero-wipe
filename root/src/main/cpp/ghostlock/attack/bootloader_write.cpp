/*
 * ZeroWipe 4.4 — write lk_a and lk_b, re-read, compare SHA-256.
 *
 * Every path passed to a syscall is held in a caller-owned stack buffer, the
 * same rule as the 4.1 backup code, because the rooted child got EFAULT from
 * heap paths before. Each slot is written only after its source file matches
 * the exact expected SHA-256 and the partition size is 16,777,216 bytes.
 */

#include "attack/bootloader_write.hpp"
#include "attack/sha256.hpp"
#include "attack/ops.hpp"

#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace ghostlock::attack::bootloader_write {
    namespace {
        constexpr size_t kChunk = 32U * 1024U;
        constexpr size_t kPath = 512;
        constexpr size_t kSmall = 128;
        constexpr size_t kProcPartitions = 16U * 1024U;
        constexpr int kMaxDirEntries = 16;

        struct OpenResult {
            int fd = -1;
            int error = 0;
            char method[48] = {};
            char path[kPath] = {};
        };

        bool format_path(char *out, size_t cap, const char *fmt, ...) {
            va_list args;
            va_start(args, fmt);
            const int n = vsnprintf(out, cap, fmt, args);
            va_end(args);
            return n > 0 && static_cast<size_t>(n) < cap;
        }

        void trim_line(char *text) {
            if (text == nullptr) return;
            size_t len = strlen(text);
            while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                               text[len - 1] == ' ')) {
                text[--len] = 0;
            }
        }

        bool read_text_file(const char *path, char *out, size_t cap) {
            if (cap == 0) return false;
            out[0] = 0;
            errno = 0;
            const int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return false;
            const ssize_t n = read(fd, out, cap - 1);
            close(fd);
            if (n <= 0) {
                out[0] = 0;
                return false;
            }
            out[n] = 0;
            trim_line(out);
            return true;
        }

        void base_name(const char *path, char *out, size_t cap) {
            if (cap == 0) return;
            const char *slash = strrchr(path, '/');
            const char *base = slash != nullptr ? slash + 1 : path;
            snprintf(out, cap, "%s", base);
        }

        int raw_openat(int dirfd, const char *path, int flags, mode_t mode) {
            errno = 0;
            const long r = syscall(SYS_openat, dirfd, path, flags, mode);
            if (r < 0) return -1;
            return static_cast<int>(r);
        }

        int open_write_path(const char *name, const char *method, const char *path,
                            OpenResult &out) {
            errno = 0;
            int fd = open(path, O_RDWR | O_CLOEXEC);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader write: %s open ok mode=rw method=%s path=%s\n",
                        name, method, path);
                return 0;
            }
            const int libc_error = errno;
            fd = raw_openat(AT_FDCWD, path, O_RDWR | O_CLOEXEC, 0);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s+raw", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader write: %s open ok mode=rw method=%s+raw path=%s "
                        "(libc errno=%d)\n", name, method, path, libc_error);
                return 0;
            }
            const int raw_error = errno;
            out.error = libc_error;
            pr_warning("bootloader write: %s open failed mode=rw method=%s path=%s "
                       "errno=%d (%s) raw_errno=%d (%s)\n",
                       name, method, path, libc_error, strerror(libc_error),
                       raw_error, strerror(raw_error));
            return -1;
        }

        int open_read_path(const char *name, const char *method, const char *path,
                           OpenResult &out) {
            errno = 0;
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader write: %s readback open ok method=%s path=%s\n",
                        name, method, path);
                return 0;
            }
            const int libc_error = errno;
            fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s+raw", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader write: %s readback open ok method=%s+raw path=%s "
                        "(libc errno=%d)\n", name, method, path, libc_error);
                return 0;
            }
            const int raw_error = errno;
            out.error = libc_error;
            pr_warning("bootloader write: %s readback open failed method=%s path=%s "
                       "errno=%d (%s) raw_errno=%d (%s)\n",
                       name, method, path, libc_error, strerror(libc_error),
                       raw_error, strerror(raw_error));
            return -1;
        }

        int open_dirfd_mode(const char *name, const char *dir, const char *method,
                            bool write_mode, OpenResult &out) {
            char dir_path[kPath];
            char rel[kSmall];
            if (!format_path(dir_path, sizeof(dir_path), "%s", dir) ||
                !format_path(rel, sizeof(rel), "%s", name)) {
                return -1;
            }
            errno = 0;
            const int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd < 0) return -1;
            const int flags = write_mode ? (O_RDWR | O_CLOEXEC) : (O_RDONLY | O_CLOEXEC);
            errno = 0;
            int fd = openat(dfd, rel, flags);
            if (fd < 0) fd = raw_openat(dfd, rel, flags, 0);
            close(dfd);
            if (fd < 0) {
                out.error = errno;
                return -1;
            }
            out.fd = fd;
            out.error = 0;
            snprintf(out.method, sizeof(out.method), "%s", method);
            if (!format_path(out.path, sizeof(out.path), "%s/%s", dir_path, rel)) {
                snprintf(out.path, sizeof(out.path), "%s", dir_path);
            }
            pr_info("bootloader write: %s open ok mode=%s method=%s path=%s\n", name,
                    write_mode ? "rw" : "ro", method, out.path);
            return 0;
        }

        int open_dev_number_mode(const char *name, dev_t rdev, const char *method,
                                 bool write_mode, OpenResult &out) {
            char path[kPath];
            if (!format_path(path, sizeof(path), "/dev/block/%u:%u",
                             static_cast<unsigned>(major(rdev)),
                             static_cast<unsigned>(minor(rdev)))) {
                return -1;
            }
            return write_mode ? open_write_path(name, method, path, out)
                              : open_read_path(name, method, path, out);
        }

        int open_sysfs_dev_mode(const char *name, const char *base,
                                bool write_mode, OpenResult &out) {
            if (base == nullptr || base[0] == 0) return -1;
            char sysfs_path[kPath];
            if (!format_path(sysfs_path, sizeof(sysfs_path), "/sys/class/block/%s/dev",
                             base)) {
                return -1;
            }
            char text[kSmall] = {};
            if (!read_text_file(sysfs_path, text, sizeof(text))) return -1;
            bool colon = false;
            bool valid = true;
            for (const char *p = text; *p != 0; p++) {
                if (*p == ':') {
                    colon = true;
                } else if (*p < '0' || *p > '9') {
                    valid = false;
                    break;
                }
            }
            if (!valid || !colon) return -1;
            char dev_path[kPath];
            if (!format_path(dev_path, sizeof(dev_path), "/dev/block/%s", text)) {
                return -1;
            }
            return write_mode ? open_write_path(name, "sysfs-dev", dev_path, out)
                              : open_read_path(name, "sysfs-dev", dev_path, out);
        }

        int probe_stat_mode(const char *name, dev_t rdev, bool write_mode,
                            OpenResult &out) {
            return open_dev_number_mode(name, rdev, "stat-devnum", write_mode, out);
        }

        int open_proc_partitions_mode(const char *name, const char *base,
                                      bool write_mode, OpenResult &out) {
            char path[kSmall];
            if (!format_path(path, sizeof(path), "%s", "/proc/partitions")) return -1;
            errno = 0;
            const int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return -1;
            char buf[kProcPartitions] = {};
            size_t used = 0;
            while (used + 1 < sizeof(buf)) {
                const ssize_t n = read(fd, buf + used, sizeof(buf) - 1 - used);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n == 0) break;
                used += static_cast<size_t>(n);
            }
            close(fd);
            buf[used] = 0;
            char *cursor = buf;
            while (cursor != nullptr && *cursor != 0) {
                char *line = cursor;
                char *nl = strchr(line, '\n');
                if (nl != nullptr) {
                    *nl = 0;
                    cursor = nl + 1;
                } else {
                    cursor = nullptr;
                }
                unsigned maj = 0;
                unsigned min = 0;
                unsigned long long blocks = 0;
                char pname[kSmall] = {};
                if (sscanf(line, "%u %u %llu %127s", &maj, &min, &blocks, pname) != 4) {
                    continue;
                }
                const bool name_match = strcmp(pname, name) == 0;
                const bool base_match = base != nullptr && base[0] != 0 &&
                                        strcmp(pname, base) == 0;
                if (!name_match && !base_match) continue;
                char dev_path[kPath];
                if (!format_path(dev_path, sizeof(dev_path), "/dev/block/%u:%u", maj,
                                 min)) {
                    continue;
                }
                const int rc = write_mode
                                       ? open_write_path(name, "proc-partitions", dev_path, out)
                                       : open_read_path(name, "proc-partitions", dev_path, out);
                if (rc == 0) return 0;
            }
            return -1;
        }

        int open_platform_by_name_mode(const char *name, bool write_mode, OpenResult &out) {
            char root[kPath];
            if (!format_path(root, sizeof(root), "%s", "/dev/block/platform")) return -1;
            errno = 0;
            DIR *platform = opendir(root);
            if (platform == nullptr) return -1;
            int controllers = 0;
            int rc = -1;
            struct dirent *entry = nullptr;
            while (rc != 0 && (entry = readdir(platform)) != nullptr &&
                   controllers < kMaxDirEntries) {
                if (entry->d_name[0] == '.') continue;
                controllers++;
                char base[kPath];
                if (!format_path(base, sizeof(base), "%s/%s", root, entry->d_name)) {
                    continue;
                }
                char candidate[kPath];
                if (format_path(candidate, sizeof(candidate), "%s/by-name/%s", base,
                                name)) {
                    rc = write_mode ? open_write_path(name, "platform-by-name", candidate, out)
                                    : open_read_path(name, "platform-by-name", candidate, out);
                    if (rc == 0) break;
                    char link[kPath] = {};
                    errno = 0;
                    const ssize_t n = readlink(candidate, link, sizeof(link) - 1);
                    if (n > 0) {
                        link[n] = 0;
                        char resolved[kPath];
                        bool ok = false;
                        if (link[0] == '/') {
                            ok = format_path(resolved, sizeof(resolved), "%s", link);
                        } else {
                            ok = format_path(resolved, sizeof(resolved), "%s/%s", base, link);
                        }
                        if (ok) {
                            rc = write_mode
                                         ? open_write_path(name, "platform-readlink", resolved, out)
                                         : open_read_path(name, "platform-readlink", resolved, out);
                            if (rc == 0) break;
                        }
                        char link_base[kSmall] = {};
                        base_name(link, link_base, sizeof(link_base));
                        if (link_base[0] != 0 &&
                            open_sysfs_dev_mode(name, link_base, write_mode, out) == 0) {
                            return 0;
                        }
                    }
                    struct stat st {};
                    if (stat(candidate, &st) == 0 && S_ISBLK(st.st_mode)) {
                        if (probe_stat_mode(name, st.st_rdev, write_mode, out) == 0) return 0;
                    }
                }
                errno = 0;
                DIR *bus = opendir(base);
                if (bus == nullptr) continue;
                int subs = 0;
                struct dirent *sub = nullptr;
                while (rc != 0 && (sub = readdir(bus)) != nullptr &&
                       subs < kMaxDirEntries) {
                    if (sub->d_name[0] == '.') continue;
                    subs++;
                    char nested[kPath];
                    if (!format_path(nested, sizeof(nested), "%s/%s/by-name/%s", base,
                                     sub->d_name, name)) {
                        continue;
                    }
                    rc = write_mode ? open_write_path(name, "platform-by-name", nested, out)
                                    : open_read_path(name, "platform-by-name", nested, out);
                }
                closedir(bus);
            }
            closedir(platform);
            return rc;
        }

        int find_partition_mode(const char *name, bool write_mode, OpenResult &out) {
            char by_name[kPath];
            if (!format_path(by_name, sizeof(by_name), "/dev/block/by-name/%s", name)) {
                out.error = ENAMETOOLONG;
                return -1;
            }
            int rc = write_mode ? open_write_path(name, "by-name", by_name, out)
                                : open_read_path(name, "by-name", by_name, out);
            if (rc == 0) return 0;

            char link[kPath] = {};
            errno = 0;
            const ssize_t n = readlink(by_name, link, sizeof(link) - 1);
            struct stat st {};
            const bool have_stat = stat(by_name, &st) == 0;
            char link_base[kSmall] = {};
            if (n > 0) {
                link[n] = 0;
                base_name(link, link_base, sizeof(link_base));
                char resolved[kPath];
                bool ok = false;
                if (link[0] == '/') {
                    ok = format_path(resolved, sizeof(resolved), "%s", link);
                } else {
                    ok = format_path(resolved, sizeof(resolved), "%s/%s",
                                     "/dev/block/by-name", link);
                }
                if (ok) {
                    rc = write_mode ? open_write_path(name, "readlink", resolved, out)
                                    : open_read_path(name, "readlink", resolved, out);
                    if (rc == 0) return 0;
                }
            }
            if (open_dirfd_mode(name, "/dev/block/by-name", "by-name-dirfd", write_mode, out) == 0) {
                return 0;
            }
            if (have_stat && S_ISBLK(st.st_mode)) {
                if (probe_stat_mode(name, st.st_rdev, write_mode, out) == 0) return 0;
            }
            if (link_base[0] != 0) {
                if (open_sysfs_dev_mode(name, link_base, write_mode, out) == 0) return 0;
            }
            if (open_platform_by_name_mode(name, write_mode, out) == 0) return 0;
            if (open_proc_partitions_mode(name, link_base, write_mode, out) == 0) return 0;
            if (out.error == 0) out.error = ENOENT;
            return -1;
        }

        struct SlotOutcome {
            uint32_t status = kOk;
            uint32_t error = 0;
            uint64_t bytes = 0;
            uint32_t wrote = 0;
            uint32_t verified = 0;
        };

        uint32_t hash_fd(int fd, uint64_t expected_bytes, sha256::Hasher &hasher,
                         uint64_t &read_bytes, int &error_out,
                         bool write_readback, int readback_fd) {
            std::array<unsigned char, kChunk> buffer{};
            uint64_t total = 0;
            while (total < expected_bytes) {
                const uint64_t left = expected_bytes - total;
                const size_t want = left < static_cast<uint64_t>(kChunk)
                                            ? static_cast<size_t>(left)
                                            : kChunk;
                errno = 0;
                const ssize_t got = read(fd, buffer.data(), want);
                if (got < 0) {
                    if (errno == EINTR) continue;
                    error_out = errno;
                    return kReadbackFailed;
                }
                if (got == 0) {
                    error_out = 0;
                    return kReadbackFailed;
                }
                const size_t count = static_cast<size_t>(got);
                hasher.update(buffer.data(), count);
                if (write_readback && readback_fd >= 0) {
                    size_t written = 0;
                    while (written < count) {
                        errno = 0;
                        const ssize_t w = write(readback_fd, buffer.data() + written,
                                                count - written);
                        if (w < 0) {
                            if (errno == EINTR) continue;
                            error_out = errno;
                            return kReadbackSaveFailed;
                        }
                        written += static_cast<size_t>(w);
                    }
                }
                total += static_cast<uint64_t>(got);
            }
            read_bytes = total;
            return kOk;
        }

        bool hash_source_file(const char *source_path, const char *name,
                              std::array<uint8_t, 32> &digest_out, int &error_out) {
            errno = 0;
            int fd = open(source_path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) fd = raw_openat(AT_FDCWD, source_path, O_RDONLY | O_CLOEXEC, 0);
            if (fd < 0) {
                error_out = errno;
                pr_warning("bootloader write: %s source open failed path=%s errno=%d (%s)\n",
                           name, source_path, error_out, strerror(error_out));
                return false;
            }
            struct stat st {};
            if (fstat(fd, &st) != 0) {
                error_out = errno;
                close(fd);
                return false;
            }
            if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
                static_cast<uint64_t>(st.st_size) != kImageBytes) {
                error_out = 0;
                pr_warning("bootloader write: %s source size=%lld expected=%llu\n", name,
                           static_cast<long long>(st.st_size),
                           static_cast<unsigned long long>(kImageBytes));
                close(fd);
                return false;
            }
            sha256::Hasher hasher;
            std::array<unsigned char, kChunk> buffer{};
            uint64_t total = 0;
            while (total < kImageBytes) {
                const uint64_t left = kImageBytes - total;
                const size_t want = left < static_cast<uint64_t>(kChunk)
                                            ? static_cast<size_t>(left)
                                            : kChunk;
                errno = 0;
                const ssize_t got = read(fd, buffer.data(), want);
                if (got < 0) {
                    if (errno == EINTR) continue;
                    error_out = errno;
                    close(fd);
                    return false;
                }
                if (got == 0) {
                    error_out = 0;
                    close(fd);
                    return false;
                }
                hasher.update(buffer.data(), static_cast<size_t>(got));
                total += static_cast<uint64_t>(got);
            }
            close(fd);
            digest_out = hasher.finish();
            error_out = 0;
            return true;
        }

        SlotOutcome write_one(const std::string &dir, int index,
                              const std::array<uint8_t, 32> &expected) {
            const char *name = kPartitions[index];
            SlotOutcome out{};
            out.status = kOk;
            out.error = 0;
            out.bytes = 0;
            out.wrote = 0;
            out.verified = 0;

            char dir_buf[kPath];
            char source_path[kPath];
            char readback_path[kPath];
            if (!format_path(dir_buf, sizeof(dir_buf), "%s", dir.c_str()) ||
                !format_path(source_path, sizeof(source_path), "%s/%s.img", dir_buf, name) ||
                !format_path(readback_path, sizeof(readback_path), "%s/readback_%s.img",
                             dir_buf, name)) {
                out.status = kBadRequest;
                out.error = ENAMETOOLONG;
                pr_warning("bootloader write: %s staging path is too long\n", name);
                return out;
            }
            const std::string expected_hex = sha256::hex(expected);
            pr_info("bootloader write: %s start expected_sha256=%s source=%s\n", name,
                    expected_hex.c_str(), source_path);

            std::array<uint8_t, 32> source_digest{};
            int source_error = 0;
            if (!hash_source_file(source_path, name, source_digest, source_error)) {
                out.status = source_error == 0 ? kSourceSizeFailed : kSourceOpenFailed;
                out.error = static_cast<uint32_t>(source_error);
                pr_warning("bootloader write: %s source refused status=%s errno=%d\n",
                           name, status_name(out.status), out.error);
                return out;
            }
            const std::string source_hex = sha256::hex(source_digest);
            if (source_digest != expected) {
                out.status = kSourceHashMismatch;
                out.error = 0;
                pr_warning("bootloader write: %s source hash mismatch got=%s expected=%s; "
                           "no write\n", name, source_hex.c_str(), expected_hex.c_str());
                return out;
            }
            pr_info("bootloader write: %s source hash ok sha256=%s\n", name,
                    source_hex.c_str());

            OpenResult target;
            if (find_partition_mode(name, true, target) != 0) {
                out.status = kPartitionOpenFailed;
                out.error = static_cast<uint32_t>(target.error != 0 ? target.error : ENOENT);
                pr_warning("bootloader write: %s partition open failed errno=%d (%s); "
                           "no write\n", name, out.error, strerror(static_cast<int>(out.error)));
                return out;
            }
            uint64_t part_size = 0;
            errno = 0;
            if (ioctl(target.fd, BLKGETSIZE64, &part_size) != 0) {
                out.status = kSizeFailed;
                out.error = static_cast<uint32_t>(errno);
                pr_warning("bootloader write: %s BLKGETSIZE64 failed errno=%d (%s); no write\n",
                           name, errno, strerror(errno));
                close(target.fd);
                return out;
            }
            pr_info("bootloader write: %s partition path=%s method=%s size=%llu bytes\n",
                    name, target.path, target.method,
                    static_cast<unsigned long long>(part_size));
            if (part_size != kImageBytes) {
                out.status = kSizeMismatch;
                out.error = 0;
                pr_warning("bootloader write: %s partition size=%llu expected=%llu; no write\n",
                           name, static_cast<unsigned long long>(part_size),
                           static_cast<unsigned long long>(kImageBytes));
                close(target.fd);
                return out;
            }

            errno = 0;
            int sfd = open(source_path, O_RDONLY | O_CLOEXEC);
            if (sfd < 0) sfd = raw_openat(AT_FDCWD, source_path, O_RDONLY | O_CLOEXEC, 0);
            if (sfd < 0) {
                out.status = kSourceOpenFailed;
                out.error = static_cast<uint32_t>(errno);
                close(target.fd);
                return out;
            }
            errno = 0;
            if (lseek(target.fd, 0, SEEK_SET) < 0) {
                out.status = kWriteFailed;
                out.error = static_cast<uint32_t>(errno);
                pr_warning("bootloader write: %s lseek partition failed errno=%d (%s)\n",
                           name, errno, strerror(errno));
                close(sfd);
                close(target.fd);
                return out;
            }
            std::array<unsigned char, kChunk> buffer{};
            uint64_t total = 0;
            bool write_failed = false;
            while (total < kImageBytes) {
                const uint64_t left = kImageBytes - total;
                const size_t want = left < static_cast<uint64_t>(kChunk)
                                            ? static_cast<size_t>(left)
                                            : kChunk;
                errno = 0;
                const ssize_t got = read(sfd, buffer.data(), want);
                if (got < 0) {
                    if (errno == EINTR) continue;
                    out.status = kSourceOpenFailed;
                    out.error = static_cast<uint32_t>(errno);
                    write_failed = true;
                    break;
                }
                if (got == 0) {
                    out.status = kSourceSizeFailed;
                    out.error = 0;
                    write_failed = true;
                    break;
                }
                const size_t count = static_cast<size_t>(got);
                size_t sent = 0;
                while (sent < count) {
                    errno = 0;
                    const ssize_t w = write(target.fd, buffer.data() + sent, count - sent);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        out.status = kWriteFailed;
                        out.error = static_cast<uint32_t>(errno);
                        write_failed = true;
                        break;
                    }
                    if (w > 0) out.wrote = 1;
                    sent += static_cast<size_t>(w);
                }
                if (write_failed) break;
                total += static_cast<uint64_t>(got);
            }
            close(sfd);
            if (!write_failed) {
                errno = 0;
                if (fsync(target.fd) != 0) {
                    out.status = kWriteFailed;
                    out.error = static_cast<uint32_t>(errno);
                    write_failed = true;
                }
            }
            close(target.fd);
            if (write_failed) {
                pr_warning("bootloader write: %s write failed status=%s errno=%u bytes=%llu\n",
                           name, status_name(out.status), out.error,
                           static_cast<unsigned long long>(total));
                return out;
            }
            out.bytes = total;
            pr_info("bootloader write: %s write ok bytes=%llu\n", name,
                    static_cast<unsigned long long>(total));

            OpenResult readback;
            if (find_partition_mode(name, false, readback) != 0) {
                out.status = kReadbackOpenFailed;
                out.error = static_cast<uint32_t>(readback.error != 0 ? readback.error : ENOENT);
                pr_warning("bootloader write: %s readback open failed errno=%d (%s)\n",
                           name, out.error, strerror(static_cast<int>(out.error)));
                return out;
            }
            errno = 0;
            int rbfd = open(readback_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (rbfd < 0) rbfd = raw_openat(AT_FDCWD, readback_path,
                                            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (rbfd < 0) {
                out.status = kReadbackSaveFailed;
                out.error = static_cast<uint32_t>(errno);
                close(readback.fd);
                pr_warning("bootloader write: %s readback file create failed path=%s errno=%d (%s)\n",
                           name, readback_path, out.error, strerror(static_cast<int>(out.error)));
                return out;
            }
            (void) fchmod(rbfd, 0644);
            sha256::Hasher hasher;
            uint64_t read_total = 0;
            int read_error = 0;
            const uint32_t read_status = hash_fd(readback.fd, kImageBytes, hasher,
                                                 read_total, read_error, true, rbfd);
            close(readback.fd);
            if (read_status == kOk) {
                errno = 0;
                if (close(rbfd) != 0) {
                    out.status = kReadbackSaveFailed;
                    out.error = static_cast<uint32_t>(errno);
                    pr_warning("bootloader write: %s readback file close failed errno=%u\n",
                               name, out.error);
                    return out;
                }
            } else {
                close(rbfd);
                out.status = read_status;
                out.error = static_cast<uint32_t>(read_error);
                pr_warning("bootloader write: %s readback failed status=%s errno=%u bytes=%llu\n",
                           name, status_name(out.status), out.error,
                           static_cast<unsigned long long>(read_total));
                return out;
            }
            const std::array<uint8_t, 32> readback_digest = hasher.finish();
            const std::string readback_hex = sha256::hex(readback_digest);
            if (readback_digest != expected) {
                out.status = kVerifyMismatch;
                out.error = 0;
                pr_warning("bootloader write: %s VERIFY MISMATCH readback_sha256=%s "
                           "expected_sha256=%s; stopping\n", name,
                           readback_hex.c_str(), expected_hex.c_str());
                return out;
            }
            out.status = kOk;
            out.error = 0;
            out.verified = 1;
            pr_info("bootloader write: %s verified readback_sha256=%s expected_sha256=%s "
                    "bytes=%llu match=yes\n", name, readback_hex.c_str(),
                    expected_hex.c_str(), static_cast<unsigned long long>(out.bytes));
            return out;
        }
    } // namespace

    const char *status_name(uint32_t status) {
        switch (status) {
            case kNotAttempted: return "not-attempted";
            case kOk: return "ok";
            case kBadRequest: return "bad-request";
            case kSourceOpenFailed: return "source-open-failed";
            case kSourceSizeFailed: return "source-size-failed";
            case kSourceHashMismatch: return "source-hash-mismatch";
            case kPartitionOpenFailed: return "partition-open-failed";
            case kSizeFailed: return "size-failed";
            case kSizeMismatch: return "size-mismatch";
            case kWriteFailed: return "write-failed";
            case kReadbackOpenFailed: return "readback-open-failed";
            case kReadbackFailed: return "readback-failed";
            case kReadbackSaveFailed: return "readback-save-failed";
            case kVerifyMismatch: return "verify-mismatch";
            default: return "unknown";
        }
    }

    Result apply(const std::string &dir, const std::string &expected_a,
                 const std::string &expected_b) {
        Result out{};
        for (int i = 0; i < 2; i++) {
            out.status[i] = kNotAttempted;
            out.error[i] = 0;
            out.bytes[i] = 0;
            out.wrote[i] = 0;
            out.verified[i] = 0;
        }
        std::array<uint8_t, 32> expected[2]{};
        bool valid = !dir.empty() && dir.size() < kPath;
        if (valid) {
            std::string_view a = expected_a;
            std::string_view b = expected_b;
            while (!a.empty() && (a.front() == ' ' || a.front() == '\n' || a.front() == '\r')) a.remove_prefix(1);
            while (!a.empty() && (a.back() == ' ' || a.back() == '\n' || a.back() == '\r')) a.remove_suffix(1);
            while (!b.empty() && (b.front() == ' ' || b.front() == '\n' || b.front() == '\r')) b.remove_prefix(1);
            while (!b.empty() && (b.back() == ' ' || b.back() == '\n' || b.back() == '\r')) b.remove_suffix(1);
            valid = sha256::parse_hex(a, expected[0]) && sha256::parse_hex(b, expected[1]);
        }
        if (!valid) {
            out.status[0] = kBadRequest;
            out.status[1] = kBadRequest;
            out.error[0] = EINVAL;
            out.error[1] = EINVAL;
            pr_warning("bootloader write: refused before any open: missing or bad folder or "
                       "expected SHA-256 values\n");
            return out;
        }
        pr_info("bootloader write: start uid=%u dir=%s expected_a=%s expected_b=%s\n",
                static_cast<unsigned>(getuid()), dir.c_str(), expected_a.c_str(),
                expected_b.c_str());
        bool stop = false;
        for (int i = 0; i < 2; i++) {
            if (stop) {
                out.status[i] = kNotAttempted;
                out.error[i] = 0;
                out.bytes[i] = 0;
                out.wrote[i] = 0;
                out.verified[i] = 0;
                pr_info("bootloader write: %s not attempted after earlier stop\n",
                        kPartitions[i]);
                continue;
            }
            const SlotOutcome slot = write_one(dir, i, expected[i]);
            out.status[i] = slot.status;
            out.error[i] = slot.error;
            out.bytes[i] = slot.bytes;
            out.wrote[i] = slot.wrote;
            out.verified[i] = slot.verified;
            if (slot.status != kOk) stop = true;
        }
        pr_info("bootloader write: done lk_a=%s verified=%u lk_b=%s verified=%u\n",
                status_name(out.status[0]), out.verified[0],
                status_name(out.status[1]), out.verified[1]);
        return out;
    }
} // namespace ghostlock::attack::bootloader_write
