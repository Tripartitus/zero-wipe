/*
 * ZeroWipe 4.1 — read-only bootloader backup.
 *
 * This file is part of ZeroWipe's own additions. The rooted child calls
 * capture() before the cleanup script runs. It opens lk_a and lk_b read only,
 * asks the block device for its size (BLKGETSIZE64) or reads until end of file,
 * and writes the bytes to the staging folder. It never issues a write to a
 * bootloader partition.
 *
 * 4.1 fix: every path passed to a syscall in the rooted child is held in a
 * fixed stack buffer. The 4.0 code passed heap-owned std::string::c_str()
 * pointers to open(); on the phone the kernel rejected those with EFAULT
 * (Bad address), the same failure cleanup had already hit with a heap path in
 * execl() until the path was copied into a stack array. The backup now also
 * logs diagnostics for a failed path and tries other ways to reach the block
 * node: the readlink target, openat() from the by-name directory, the
 * major:minor node from stat, the platform by-name tree, sysfs dev and
 * /proc/partitions. The method and path that worked are logged.
 */

#include "attack/bootloader_backup.hpp"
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
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace ghostlock::attack::bootloader_backup {
    namespace {
        constexpr size_t kChunk = 32U * 1024U; /* stack read/write chunk */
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

        struct PathProbe {
            bool have_lstat = false;
            bool have_stat = false;
            bool have_link = false;
            struct stat lst {};
            struct stat st {};
            char link[kPath] = {};
            char link_base[kSmall] = {};
        };

        /* Always formats into a caller-owned stack buffer. */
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

        int raw_rename(const char *from, const char *to) {
            return static_cast<int>(syscall(SYS_renameat, AT_FDCWD, from, AT_FDCWD, to));
        }

        void unlink_stack_path(const char *path) {
            errno = 0;
            if (unlink(path) == 0) return;
            if (errno == EFAULT) {
                (void) syscall(SYS_unlinkat, AT_FDCWD, path, 0);
            }
        }

        int rename_stack_path(const char *from, const char *to) {
            errno = 0;
            if (rename(from, to) == 0) return 0;
            if (errno != EFAULT) return -1;
            errno = 0;
            if (raw_rename(from, to) == 0) return 0;
            return -1;
        }

        void log_context() {
            char attr_path[kSmall];
            char mnt_path[kSmall];
            char attr[kSmall] = "unreadable";
            char mnt[kSmall] = "unreadable";
            format_path(attr_path, sizeof(attr_path), "%s", "/proc/self/attr/current");
            if (!read_text_file(attr_path, attr, sizeof(attr))) {
                snprintf(attr, sizeof(attr), "unreadable");
            }
            format_path(mnt_path, sizeof(mnt_path), "%s", "/proc/self/ns/mnt");
            errno = 0;
            const ssize_t n = readlink(mnt_path, mnt, sizeof(mnt) - 1);
            if (n > 0) {
                mnt[n] = 0;
            } else {
                const int e = errno;
                snprintf(mnt, sizeof(mnt), "unreadable(errno=%d)", e);
            }
            pr_info("bootloader backup: context uid=%u euid=%u gid=%u pid=%d attr=%s mnt=%s\n",
                    static_cast<unsigned>(getuid()), static_cast<unsigned>(geteuid()),
                    static_cast<unsigned>(getgid()), static_cast<int>(getpid()), attr, mnt);
        }

        void log_by_name_dir() {
            char dir_path[kSmall];
            char target[kPath] = {};
            format_path(dir_path, sizeof(dir_path), "%s", "/dev/block/by-name");
            errno = 0;
            const ssize_t n = readlink(dir_path, target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = 0;
                pr_info("bootloader backup: by-name dir is a symlink to %s\n", target);
            } else if (n == 0) {
                pr_info("bootloader backup: by-name dir readlink returned 0\n");
            } else {
                const int e = errno;
                pr_info("bootloader backup: by-name dir readlink errno=%d (%s)\n", e,
                        strerror(e));
            }
        }

        /* Logs lstat, readlink and stat for the by-name path. All inputs are
         * stack buffers; the result feeds the fallback methods. */
        void probe_path(const char *name, const char *path, PathProbe &probe) {
            errno = 0;
            if (lstat(path, &probe.lst) == 0) {
                probe.have_lstat = true;
                pr_info("bootloader backup: %s lstat ok islink=%d isblk=%d mode=%04o "
                        "rdev=%u:%u size=%lld\n",
                        name, S_ISLNK(probe.lst.st_mode) ? 1 : 0,
                        S_ISBLK(probe.lst.st_mode) ? 1 : 0,
                        static_cast<unsigned>(probe.lst.st_mode & 07777),
                        static_cast<unsigned>(major(probe.lst.st_rdev)),
                        static_cast<unsigned>(minor(probe.lst.st_rdev)),
                        static_cast<long long>(probe.lst.st_size));
            } else {
                const int e = errno;
                pr_warning("bootloader backup: %s lstat %s failed errno=%d (%s)\n", name,
                           path, e, strerror(e));
            }

            errno = 0;
            const ssize_t n = readlink(path, probe.link, sizeof(probe.link) - 1);
            if (n > 0) {
                probe.link[n] = 0;
                probe.have_link = true;
                base_name(probe.link, probe.link_base, sizeof(probe.link_base));
                pr_info("bootloader backup: %s readlink target=%s base=%s\n", name,
                        probe.link, probe.link_base);
            } else if (n == 0) {
                pr_warning("bootloader backup: %s readlink returned 0\n", name);
            } else {
                const int e = errno;
                pr_warning("bootloader backup: %s readlink failed errno=%d (%s)\n", name, e,
                           strerror(e));
            }

            errno = 0;
            if (stat(path, &probe.st) == 0) {
                probe.have_stat = true;
                pr_info("bootloader backup: %s stat ok isblk=%d isreg=%d mode=%04o "
                        "rdev=%u:%u size=%lld\n",
                        name, S_ISBLK(probe.st.st_mode) ? 1 : 0,
                        S_ISREG(probe.st.st_mode) ? 1 : 0,
                        static_cast<unsigned>(probe.st.st_mode & 07777),
                        static_cast<unsigned>(major(probe.st.st_rdev)),
                        static_cast<unsigned>(minor(probe.st.st_rdev)),
                        static_cast<long long>(probe.st.st_size));
            } else {
                const int e = errno;
                pr_warning("bootloader backup: %s stat failed errno=%d (%s)\n", name, e,
                           strerror(e));
            }
        }

        /* Opens a read-only path with a stack-resident pathname. Tries libc
         * open() first and the raw openat syscall second, so the log tells
         * libc wrapper errors apart from kernel path errors. */
        bool open_ro_path(const char *name, const char *method, const char *path,
                          OpenResult &out) {
            errno = 0;
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader backup: %s open ok method=%s path=%s\n", name, method,
                        path);
                return true;
            }
            const int libc_error = errno;
            fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
            if (fd >= 0) {
                out.fd = fd;
                out.error = 0;
                snprintf(out.method, sizeof(out.method), "%s+raw", method);
                snprintf(out.path, sizeof(out.path), "%s", path);
                pr_info("bootloader backup: %s open ok method=%s+raw path=%s "
                        "(libc errno=%d)\n",
                        name, method, path, libc_error);
                return true;
            }
            const int raw_error = errno;
            out.error = libc_error;
            pr_warning("bootloader backup: %s open failed method=%s path=%s errno=%d (%s) "
                       "raw_errno=%d (%s)\n",
                       name, method, path, libc_error, strerror(libc_error), raw_error,
                       strerror(raw_error));
            return false;
        }

        bool open_dev_number(const char *name, dev_t rdev, const char *method,
                             OpenResult &out) {
            char path[kPath];
            if (!format_path(path, sizeof(path), "/dev/block/%u:%u",
                             static_cast<unsigned>(major(rdev)),
                             static_cast<unsigned>(minor(rdev)))) {
                return false;
            }
            return open_ro_path(name, method, path, out);
        }

        /* Opens <dir>/<name> with openat() from a directory fd. The relative
         * name is a short stack string, not a heap pointer. */
        bool open_dirfd(const char *name, const char *dir, const char *method,
                        OpenResult &out) {
            char dir_path[kPath];
            char rel[kSmall];
            if (!format_path(dir_path, sizeof(dir_path), "%s", dir) ||
                !format_path(rel, sizeof(rel), "%s", name)) {
                return false;
            }
            errno = 0;
            const int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd < 0) {
                const int e = errno;
                pr_info("bootloader backup: %s dir open failed method=%s dir=%s errno=%d "
                        "(%s)\n",
                        name, method, dir_path, e, strerror(e));
                return false;
            }
            errno = 0;
            int fd = openat(dfd, rel, O_RDONLY | O_CLOEXEC);
            const int libc_error = errno;
            if (fd < 0) {
                fd = raw_openat(dfd, rel, O_RDONLY | O_CLOEXEC, 0);
                if (fd < 0) {
                    const int raw_error = errno;
                    pr_warning("bootloader backup: %s openat failed method=%s dir=%s "
                               "name=%s errno=%d (%s) raw_errno=%d (%s)\n",
                               name, method, dir_path, rel, libc_error,
                               strerror(libc_error), raw_error, strerror(raw_error));
                }
            }
            close(dfd);
            if (fd < 0) return false;
            out.fd = fd;
            out.error = 0;
            snprintf(out.method, sizeof(out.method), "%s", method);
            if (!format_path(out.path, sizeof(out.path), "%s/%s", dir_path, rel)) {
                snprintf(out.path, sizeof(out.path), "%s", dir_path);
            }
            pr_info("bootloader backup: %s open ok method=%s path=%s\n", name, method,
                    out.path);
            return true;
        }

        /* Reads /sys/class/block/<base>/dev ("major:minor") and opens
         * /dev/block/<major>:<minor>. */
        bool open_sysfs_dev(const char *name, const char *base, OpenResult &out) {
            if (base == nullptr || base[0] == 0) return false;
            char sysfs_path[kPath];
            if (!format_path(sysfs_path, sizeof(sysfs_path), "/sys/class/block/%s/dev",
                             base)) {
                return false;
            }
            char text[kSmall] = {};
            if (!read_text_file(sysfs_path, text, sizeof(text))) {
                pr_info("bootloader backup: %s sysfs %s is unreadable\n", name, sysfs_path);
                return false;
            }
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
            if (!valid || !colon) {
                pr_info("bootloader backup: %s sysfs %s text=%s is not major:minor\n", name,
                        sysfs_path, text);
                return false;
            }
            char dev_path[kPath];
            if (!format_path(dev_path, sizeof(dev_path), "/dev/block/%s", text)) {
                return false;
            }
            pr_info("bootloader backup: %s sysfs %s -> %s\n", name, sysfs_path, text);
            return open_ro_path(name, "sysfs-dev", dev_path, out);
        }

        /* Reads /proc/partitions and tries /dev/block/<major>:<minor> for the
         * partition name or, when readlink gave a block name such as sde12, for
         * that block name. */
        bool open_proc_partitions(const char *name, const char *base,
                                  const PathProbe &probe, OpenResult &out) {
            char path[kSmall];
            if (!format_path(path, sizeof(path), "%s", "/proc/partitions")) return false;
            errno = 0;
            const int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                const int e = errno;
                pr_info("bootloader backup: %s /proc/partitions open failed errno=%d (%s)\n",
                        name, e, strerror(e));
                return false;
            }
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

            int entries = 0;
            bool stat_seen = false;
            bool opened = false;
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
                entries++;
                if (probe.have_stat && S_ISBLK(probe.st.st_mode) && !stat_seen &&
                    maj == static_cast<unsigned>(major(probe.st.st_rdev)) &&
                    min == static_cast<unsigned>(minor(probe.st.st_rdev))) {
                    stat_seen = true;
                    pr_info("bootloader backup: %s proc-partitions stat dev=%u:%u is %s "
                            "blocks=%llu\n",
                            name, maj, min, pname, blocks);
                }
                const bool name_match = strcmp(pname, name) == 0;
                const bool base_match =
                        base != nullptr && base[0] != 0 && strcmp(pname, base) == 0;
                if (!name_match && !base_match) continue;
                pr_info("bootloader backup: %s proc-partitions match name=%s major=%u "
                        "minor=%u blocks=%llu\n",
                        name, pname, maj, min, blocks);
                char dev_path[kPath];
                if (!format_path(dev_path, sizeof(dev_path), "/dev/block/%u:%u", maj,
                                 min)) {
                    continue;
                }
                if (open_ro_path(name, "proc-partitions", dev_path, out)) {
                    opened = true;
                    break;
                }
            }
            if (!opened) {
                pr_info("bootloader backup: %s proc-partitions scan entries=%d match=%s\n",
                        name, entries, stat_seen ? "stat-dev-only" : "none");
            }
            return opened;
        }

        bool try_platform_candidate(const char *name, const char *candidate,
                                    OpenResult &out) {
            if (open_ro_path(name, "platform-by-name", candidate, out)) return true;

            char link[kPath] = {};
            errno = 0;
            const ssize_t n = readlink(candidate, link, sizeof(link) - 1);
            const int link_error = errno;
            if (n > 0) {
                link[n] = 0;
                const char *slash = strrchr(link, '/');
                const char *base = slash != nullptr ? slash + 1 : link;
                if (base[0] != 0 && open_sysfs_dev(name, base, out)) return true;
                char dir[kPath];
                snprintf(dir, sizeof(dir), "%s", candidate);
                char *cut = strrchr(dir, '/');
                if (cut != nullptr) *cut = 0;
                char resolved[kPath];
                bool ok = false;
                if (link[0] == '/') {
                    ok = format_path(resolved, sizeof(resolved), "%s", link);
                } else {
                    ok = format_path(resolved, sizeof(resolved), "%s/%s", dir, link);
                }
                if (ok) {
                    pr_info("bootloader backup: %s platform readlink %s -> %s\n", name,
                            candidate, resolved);
                    if (open_ro_path(name, "platform-readlink", resolved, out)) return true;
                }
            } else if (n == 0) {
                pr_info("bootloader backup: %s platform readlink %s returned 0\n", name,
                        candidate);
            } else {
                pr_info("bootloader backup: %s platform readlink %s errno=%d (%s)\n", name,
                        candidate, link_error, strerror(link_error));
            }

            struct stat st {};
            errno = 0;
            if (stat(candidate, &st) == 0 && S_ISBLK(st.st_mode)) {
                if (open_dev_number(name, st.st_rdev, "platform-devnum", out)) return true;
            }

            char dir[kPath];
            snprintf(dir, sizeof(dir), "%s", candidate);
            char *cut = strrchr(dir, '/');
            if (cut != nullptr) {
                *cut = 0;
                if (open_dirfd(name, dir, "platform-dirfd", out)) return true;
            }
            return false;
        }

        bool open_platform_by_name(const char *name, OpenResult &out) {
            char root[kPath];
            if (!format_path(root, sizeof(root), "%s", "/dev/block/platform")) return false;
            errno = 0;
            DIR *platform = opendir(root);
            if (platform == nullptr) {
                const int e = errno;
                pr_info("bootloader backup: %s platform opendir %s failed errno=%d (%s)\n",
                        name, root, e, strerror(e));
                return false;
            }
            int controllers = 0;
            int candidates = 0;
            struct dirent *entry = nullptr;
            while ((entry = readdir(platform)) != nullptr && controllers < kMaxDirEntries) {
                if (entry->d_name[0] == '.') continue;
                controllers++;
                char base[kPath];
                if (!format_path(base, sizeof(base), "%s/%s", root, entry->d_name)) {
                    continue;
                }
                char candidate[kPath];
                if (format_path(candidate, sizeof(candidate), "%s/by-name/%s", base,
                                name)) {
                    candidates++;
                    if (try_platform_candidate(name, candidate, out)) {
                        closedir(platform);
                        return true;
                    }
                }
                errno = 0;
                DIR *bus = opendir(base);
                if (bus == nullptr) continue;
                int subs = 0;
                struct dirent *sub = nullptr;
                while ((sub = readdir(bus)) != nullptr && subs < kMaxDirEntries) {
                    if (sub->d_name[0] == '.') continue;
                    subs++;
                    char nested[kPath];
                    if (!format_path(nested, sizeof(nested), "%s/%s/by-name/%s", base,
                                     sub->d_name, name)) {
                        continue;
                    }
                    candidates++;
                    if (try_platform_candidate(name, nested, out)) {
                        closedir(bus);
                        closedir(platform);
                        return true;
                    }
                }
                closedir(bus);
            }
            closedir(platform);
            if (candidates == 0) {
                pr_info("bootloader backup: %s no platform by-name candidate\n", name);
            }
            return false;
        }

        /* Tries every read-only method in order until one opens the partition. */
        bool find_partition(const char *name, const char *by_name, const PathProbe &probe,
                            OpenResult &out) {
            if (open_ro_path(name, "by-name", by_name, out)) return true;

            if (probe.have_link && probe.link[0] != 0) {
                char resolved[kPath];
                bool ok = false;
                if (probe.link[0] == '/') {
                    ok = format_path(resolved, sizeof(resolved), "%s", probe.link);
                } else {
                    ok = format_path(resolved, sizeof(resolved), "%s/%s",
                                     "/dev/block/by-name", probe.link);
                }
                if (ok && open_ro_path(name, "readlink", resolved, out)) return true;
            }

            if (open_dirfd(name, "/dev/block/by-name", "by-name-dirfd", out)) return true;

            if (probe.have_stat && S_ISBLK(probe.st.st_mode)) {
                if (open_dev_number(name, probe.st.st_rdev, "stat-devnum", out)) return true;
            }

            if (probe.have_link && probe.link_base[0] != 0) {
                if (open_sysfs_dev(name, probe.link_base, out)) return true;
            }

            if (open_platform_by_name(name, out)) return true;

            if (open_proc_partitions(name, probe.have_link ? probe.link_base : "", probe,
                                     out)) {
                return true;
            }
            return false;
        }

        uint32_t copy_one(const std::string &dir, int index, Result &out) {
            const char *name = kPartitions[index];
            out.status[index] = kOk;
            out.error[index] = 0;
            out.bytes[index] = 0;

            char dir_buf[kPath];
            char part_path[kPath];
            char final_path[kPath];
            if (!format_path(dir_buf, sizeof(dir_buf), "%s", dir.c_str()) ||
                !format_path(part_path, sizeof(part_path), "%s/.%s.img.part", dir_buf,
                             name) ||
                !format_path(final_path, sizeof(final_path), "%s/%s.img", dir_buf,
                             name)) {
                out.status[index] = kNoDir;
                out.error[index] = static_cast<uint32_t>(ENAMETOOLONG);
                pr_warning("bootloader backup: %s backup dir path is too long\n", name);
                return out.status[index];
            }

            char by_name[kPath];
            if (!format_path(by_name, sizeof(by_name), "/dev/block/by-name/%s", name)) {
                out.status[index] = kOpenFailed;
                out.error[index] = static_cast<uint32_t>(ENAMETOOLONG);
                pr_warning("bootloader backup: %s by-name path is too long\n", name);
                return out.status[index];
            }
            PathProbe probe;
            probe_path(name, by_name, probe);

            OpenResult source;
            if (!find_partition(name, by_name, probe, source)) {
                const int e = source.error != 0 ? source.error : ENOENT;
                out.status[index] = kOpenFailed;
                out.error[index] = static_cast<uint32_t>(e);
                pr_warning("bootloader backup: %s open failed every method errno=%d (%s) "
                           "direct=%s\n",
                           name, e, strerror(e), by_name);
                return out.status[index];
            }
            const int in = source.fd;

            uint64_t size = 0;
            bool have_size = false;
            errno = 0;
            if (ioctl(in, BLKGETSIZE64, &size) == 0) {
                have_size = true;
            } else {
                size = 0;
            }
            pr_info("bootloader backup: %s open path=%s method=%s size_source=%s\n", name,
                    source.path, source.method,
                    have_size ? "BLKGETSIZE64" : "read-until-eof");
            if (have_size) {
                pr_info("bootloader backup: %s size=%llu bytes\n", name,
                        static_cast<unsigned long long>(size));
                if (size == 0) {
                    close(in);
                    out.status[index] = kEmpty;
                    pr_warning("bootloader backup: %s is empty\n", name);
                    return out.status[index];
                }
                if (size > kMaxBytes) {
                    close(in);
                    out.status[index] = kTooLarge;
                    out.error[index] = 0;
                    pr_warning("bootloader backup: %s size=%llu is above the %llu byte cap\n",
                               name, static_cast<unsigned long long>(size),
                               static_cast<unsigned long long>(kMaxBytes));
                    return out.status[index];
                }
            }

            errno = 0;
            int outfd = open(part_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (outfd < 0) {
                const int libc_error = errno;
                outfd = raw_openat(AT_FDCWD, part_path,
                                   O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (outfd < 0) {
                    const int raw_error = errno;
                    close(in);
                    out.status[index] = kWriteFailed;
                    out.error[index] = static_cast<uint32_t>(libc_error);
                    pr_warning("bootloader backup: %s create failed path=%s errno=%d (%s) "
                               "raw_errno=%d (%s)\n",
                               name, part_path, libc_error, strerror(libc_error),
                               raw_error, strerror(raw_error));
                    return out.status[index];
                }
            }

            /* The app process umask may be 0077; make sure the app (not root)
             * can read the saved copy after the run. */
            if (fchmod(outfd, 0644) != 0) {
                const int e = errno;
                pr_warning("bootloader backup: %s chmod failed errno=%d (%s)\n", name, e,
                           strerror(e));
            }

            std::array<unsigned char, kChunk> buffer{};
            uint64_t total = 0;
            bool failed = false;
            while (!failed) {
                size_t want = kChunk;
                if (have_size) {
                    const uint64_t left = size - total;
                    if (left == 0) break;
                    if (left < static_cast<uint64_t>(want)) {
                        want = static_cast<size_t>(left);
                    }
                } else if (total >= kMaxBytes) {
                    /* Read one more byte to tell a full cap from end of file. */
                    want = 1;
                }
                errno = 0;
                const ssize_t got = read(in, buffer.data(), want);
                if (got < 0) {
                    if (errno == EINTR) continue;
                    const int e = errno;
                    out.status[index] = kReadFailed;
                    out.error[index] = static_cast<uint32_t>(e);
                    pr_warning("bootloader backup: %s read failed at %llu errno=%d (%s)\n",
                               name, static_cast<unsigned long long>(total), e,
                               strerror(e));
                    failed = true;
                    break;
                }
                if (got == 0) {
                    if (have_size && total < size) {
                        out.status[index] = kReadFailed;
                        out.error[index] = 0;
                        pr_warning("bootloader backup: %s short read %llu of %llu bytes\n",
                                   name, static_cast<unsigned long long>(total),
                                   static_cast<unsigned long long>(size));
                        failed = true;
                    }
                    break;
                }
                if (!have_size &&
                    total + static_cast<uint64_t>(got) > kMaxBytes) {
                    out.status[index] = kTooLarge;
                    out.error[index] = 0;
                    pr_warning("bootloader backup: %s is above the %llu byte cap\n", name,
                               static_cast<unsigned long long>(kMaxBytes));
                    failed = true;
                    break;
                }
                size_t written = 0;
                const size_t chunk_size = static_cast<size_t>(got);
                while (written < chunk_size) {
                    errno = 0;
                    const ssize_t w = write(outfd, buffer.data() + written,
                                            chunk_size - written);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        const int e = errno;
                        out.status[index] = kWriteFailed;
                        out.error[index] = static_cast<uint32_t>(e);
                        pr_warning("bootloader backup: %s write failed at %llu errno=%d "
                                   "(%s)\n",
                                   name,
                                   static_cast<unsigned long long>(total + written), e,
                                   strerror(e));
                        failed = true;
                        break;
                    }
                    written += static_cast<size_t>(w);
                }
                if (failed) break;
                total += static_cast<uint64_t>(got);
                if (!have_size) {
                    pr_info("bootloader backup: %s read %llu bytes so far\n", name,
                            static_cast<unsigned long long>(total));
                }
            }
            close(in);

            if (!failed && total == 0) {
                out.status[index] = kEmpty;
                pr_warning("bootloader backup: %s read 0 bytes\n", name);
                failed = true;
            }
            if (!failed && close(outfd) != 0) {
                const int e = errno;
                out.status[index] = kWriteFailed;
                out.error[index] = static_cast<uint32_t>(e);
                pr_warning("bootloader backup: %s close failed errno=%d (%s)\n", name, e,
                           strerror(e));
                failed = true;
            }
            if (failed) {
                unlink_stack_path(part_path);
                return out.status[index];
            }
            if (rename_stack_path(part_path, final_path) != 0) {
                const int e = errno;
                unlink_stack_path(part_path);
                out.status[index] = kWriteFailed;
                out.error[index] = static_cast<uint32_t>(e);
                pr_warning("bootloader backup: %s rename failed errno=%d (%s)\n", name, e,
                           strerror(e));
                return out.status[index];
            }
            out.bytes[index] = total;
            pr_info("bootloader backup: %s saved file=%s bytes=%llu method=%s source=%s\n",
                    name, final_path, static_cast<unsigned long long>(total),
                    source.method, source.path);
            return kOk;
        }
    } // namespace

    const char *status_name(uint32_t status) {
        switch (status) {
            case kOk: return "ok";
            case kNoDir: return "no-dir";
            case kOpenFailed: return "open-failed";
            case kSizeFailed: return "size-failed";
            case kReadFailed: return "read-failed";
            case kWriteFailed: return "write-failed";
            case kTooLarge: return "too-large";
            case kEmpty: return "empty";
            default: return "unknown";
        }
    }

    Result capture(const std::string &dir) {
        Result out{};
        for (int i = 0; i < 2; i++) {
            out.status[i] = kNoDir;
            out.error[i] = 0;
            out.bytes[i] = 0;
        }
        if (dir.empty()) {
            pr_warning("bootloader backup: no backup directory given\n");
            return out;
        }
        pr_info("bootloader backup: start uid=%u dir=%s read_only=yes\n",
                static_cast<unsigned>(getuid()), dir.c_str());
        log_context();
        log_by_name_dir();
        for (int i = 0; i < 2; i++) (void) copy_one(dir, i, out);
        pr_info("bootloader backup: done lk_a=%s lk_b=%s\n",
                status_name(out.status[0]), status_name(out.status[1]));
        return out;
    }
} // namespace ghostlock::attack::bootloader_backup
