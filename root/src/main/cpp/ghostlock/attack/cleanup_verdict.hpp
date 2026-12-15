/*
 * GhostLock — ZeroWipe cleanup verdict parsing and messages.
 *
 * The cleanup worker runs as a rooted child. Once enforcing is restored, its
 * SELinux domain may deny later result-file or stdout writes. The script
 * therefore encodes the restore result in its exit code, and its supervisor
 * passes that exit code to the native parent, which no LSM check can deny.
 * These helpers decode the status and build a plain message that names the
 * step that failed.
 */

#pragma once

#include <signal.h>
#include <sys/wait.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace ghostlock::attack::cleanup_verdict {
    /* Must stay below RootStages.SHELL_TIMEOUT_MS and above the script's
     * worst case (8 attempts * (5 s load limit + 1 s retry sleep) + margin). */
    inline constexpr uint64_t kWaitMs = 80000;

    inline constexpr int kCodePostDenied = 0x80;
    inline constexpr int kCodeSignal = 0x40;
    inline constexpr int kCodeValid = 0x20;

    inline const char *signal_name(int sig) {
        switch (sig) {
            case 0: return "none";
            case SIGHUP: return "SIGHUP";
            case SIGINT: return "SIGINT";
            case SIGQUIT: return "SIGQUIT";
            case SIGILL: return "SIGILL";
            case SIGTRAP: return "SIGTRAP";
            case SIGABRT: return "SIGABRT";
            case SIGBUS: return "SIGBUS";
            case SIGFPE: return "SIGFPE";
            case SIGKILL: return "SIGKILL";
            case SIGSEGV: return "SIGSEGV";
            case SIGPIPE: return "SIGPIPE";
            case SIGALRM: return "SIGALRM";
            case SIGTERM: return "SIGTERM";
            case SIGCHLD: return "SIGCHLD";
            case SIGCONT: return "SIGCONT";
            case SIGSTOP: return "SIGSTOP";
            case SIGTSTP: return "SIGTSTP";
            case SIGTTIN: return "SIGTTIN";
            case SIGTTOU: return "SIGTTOU";
            case SIGSYS: return "SIGSYS";
            default: return "unknown";
        }
    }

    inline std::string signal_label(int sig) {
        return std::string(signal_name(sig)) + " (" + std::to_string(sig) + ")";
    }

    inline std::string_view trim_view(std::string_view value) {
        while (!value.empty() &&
               (value.back() == '\n' || value.back() == '\r' ||
                value.back() == ' ' || value.back() == '\t')) {
            value.remove_suffix(1);
        }
        while (!value.empty() &&
               (value.front() == ' ' || value.front() == '\t' ||
                value.front() == '\r' || value.front() == '\n')) {
            value.remove_prefix(1);
        }
        return value;
    }

    inline std::string field(std::string_view text, std::string_view key) {
        while (!text.empty()) {
            const std::size_t newline = text.find('\n');
            std::string_view line = newline == std::string_view::npos
                                            ? text
                                            : text.substr(0, newline);
            if (newline == std::string_view::npos) {
                text = {};
            } else {
                text.remove_prefix(newline + 1);
            }
            line = trim_view(line);
            if (line.size() > key.size() &&
                line.substr(0, key.size()) == key &&
                line[key.size()] == '=') {
                return std::string(trim_view(line.substr(key.size() + 1)));
            }
        }
        return {};
    }

    inline std::string last_nonempty_line(std::string_view text) {
        std::string last;
        while (!text.empty()) {
            const std::size_t newline = text.find('\n');
            std::string_view line = newline == std::string_view::npos
                                            ? text
                                            : text.substr(0, newline);
            if (newline == std::string_view::npos) {
                text = {};
            } else {
                text.remove_prefix(newline + 1);
            }
            line = trim_view(line);
            if (!line.empty()) last.assign(line);
        }
        return last;
    }

    inline std::string shorten(std::string text, std::size_t limit) {
        if (text.size() > limit) {
            text.resize(limit);
            text += "...";
        }
        return text;
    }

    struct Status {
        bool have_status = false;
        bool signaled = false;
        bool direct_signal = false; /* supervisor itself was killed by the signal */
        int signal = 0;
        int exit_code = -1;
        bool valid = false;
        int cause = -1;          /* 0 ok, 1 fixup-failed, 2 not-root, 3 setup */
        int restore_bits = -1;
        bool post_denied = false;
        bool restore_ok = false;
        std::string restore_wrote;
        std::string restore_readback;
    };

    inline Status decode_status(int wait_status) {
        Status out;
        out.have_status = true;
        if (WIFSIGNALED(wait_status)) {
            out.signaled = true;
            out.direct_signal = true;
            out.signal = WTERMSIG(wait_status);
            return out;
        }
        if (!WIFEXITED(wait_status)) return out;
        const int code = WEXITSTATUS(wait_status);
        out.exit_code = code;
        if ((code & kCodeSignal) != 0) {
            out.signaled = true;
            out.signal = code & 0x1f;
            return out;
        }
        if ((code & kCodeValid) == 0) return out;
        out.valid = true;
        out.post_denied = (code & kCodePostDenied) != 0;
        const int low = code & 0x3f;
        out.cause = (low >> 3) & 0x3;
        out.restore_bits = low & 0x7;
        out.restore_ok = out.restore_bits == 0 || out.restore_bits == 1 ||
                         out.restore_bits == 2 || out.restore_bits == 3 ||
                         out.restore_bits == 6;
        switch (out.restore_bits) {
            case 0:
                out.restore_wrote = "1";
                out.restore_readback = "1";
                break;
            case 1:
                out.restore_wrote = "1";
                out.restore_readback = "unreadable";
                break;
            case 2:
                out.restore_wrote = "0";
                out.restore_readback = "1";
                break;
            case 3:
                out.restore_wrote = "0";
                out.restore_readback = "unreadable";
                break;
            case 4:
                out.restore_wrote = "0";
                out.restore_readback = "0";
                break;
            case 5:
                out.restore_wrote = "0";
                out.restore_readback = "absent";
                break;
            case 6:
                out.restore_wrote = "1";
                out.restore_readback = "0";
                break;
            default:
                out.restore_wrote = "unknown";
                out.restore_readback = "unknown";
                out.restore_ok = false;
                break;
        }
        return out;
    }

    struct Report {
        bool have_result = false;
        std::string cleanup;
        std::string reason;
        std::string fixup;
        std::string attempts;
        std::string max_attempts;
        std::string last_error;
        std::string uid;
        std::string id;
        std::string pid;
        std::string log;
        std::string restore_before;
        std::string restore_wrote;
        std::string restore_readback;
        std::string restore_done;
        std::string signal_policy;
        bool restore_ok = false;
        int exit_code = -1;
        int signal = 0;
        bool valid = false;
        bool signaled = false;
        bool direct_signal = false;
        bool have_status = false;
        bool post_denied = false;
        int cause = -1;
    };

    inline Report build_report(std::string_view result, const Status &status) {
        Report out;
        out.have_result = result.find("cleanup=") != std::string_view::npos;
        out.cleanup = field(result, "cleanup");
        out.reason = field(result, "reason");
        out.fixup = field(result, "fixup");
        out.attempts = field(result, "attempts");
        out.max_attempts = field(result, "max_attempts");
        out.last_error = field(result, "last_error");
        out.uid = field(result, "uid");
        out.id = field(result, "id");
        out.pid = field(result, "pid");
        out.log = field(result, "log");
        out.restore_before = field(result, "restore_before");
        const std::string result_readback = field(result, "restore_readback");
        const std::string result_wrote = field(result, "restore_wrote");
        out.restore_done = field(result, "restore_done");
        out.signal_policy = field(result, "signal_policy");
        if (out.cleanup.empty()) out.cleanup = "unknown";
        if (out.reason.empty()) out.reason = "none";
        if (out.fixup.empty()) out.fixup = "unknown";
        if (out.attempts.empty()) out.attempts = "0";
        if (out.max_attempts.empty()) out.max_attempts = "8";
        if (out.last_error.empty()) out.last_error = "none";
        if (out.uid.empty()) out.uid = "unknown";
        if (out.id.empty()) out.id = "unknown";
        if (out.pid.empty()) out.pid = "unknown";
        if (out.restore_before.empty()) out.restore_before = "unknown";
        if (out.signal_policy.empty()) out.signal_policy = "unknown";
        out.have_status = status.have_status;
        out.exit_code = status.exit_code;
        out.signal = status.signal;
        out.valid = status.valid;
        out.signaled = status.signaled;
        out.direct_signal = status.direct_signal;
        out.post_denied = status.post_denied;
        out.cause = status.cause;
        if (status.valid) {
            out.restore_wrote = status.restore_wrote;
            out.restore_readback = status.restore_readback;
            if (!result_wrote.empty() && result_wrote == status.restore_wrote) {
                out.restore_wrote = result_wrote;
            }
            if (!result_readback.empty() && result_readback == status.restore_readback) {
                out.restore_readback = result_readback;
            }
            out.restore_ok = status.restore_ok;
        } else if (out.restore_done == "1") {
            out.restore_wrote = result_wrote.empty() ? "unknown" : result_wrote;
            out.restore_readback = result_readback.empty() ? "unknown" : result_readback;
            out.restore_ok = out.restore_wrote == "1" || out.restore_readback == "1" ||
                             (out.restore_wrote == "0" && out.restore_readback == "unreadable");
        } else {
            out.restore_wrote = "unknown";
            out.restore_readback = "unknown";
            out.restore_ok = false;
        }
        return out;
    }

    inline std::string restore_phrase(const Report &report) {
        std::string text = "SELinux enforcing restore: wrote=" +
                           (report.restore_wrote.empty() ? "unknown" : report.restore_wrote) +
                           ", readback=" +
                           (report.restore_readback.empty() ? "unknown" : report.restore_readback);
        if (report.restore_wrote == "1" || report.restore_readback == "1") {
            text += " (confirmed)";
        } else if (report.restore_wrote == "0" && report.restore_readback == "unreadable") {
            text += " (read denied, treated as enforcing)";
        } else {
            text += " (not confirmed)";
        }
        return text;
    }

    inline std::string identity(const Report &report) {
        std::string text = " Cleanup uid=" + (report.uid.empty() ? "unknown" : report.uid);
        if (!report.id.empty() && report.id != "unknown") {
            text += " (" + report.id + ")";
        }
        text += ".";
        return text;
    }

    inline constexpr std::string_view kNoShell =
            "Stopped before the root shell: the upstream shell stage starts a root "
            "manager, which ZeroWipe never includes. No root shell and no root "
            "access are kept.";

    /* Name the sender class for a real kill. The script ignores TERM/HUP/INT
     * once started, so only SIGKILL or a signal delivered before that rule
     * (or to the supervisor) can end cleanup. ZeroWipe's own code never sends
     * TERM/HUP/INT or SIGKILL to the detached worker. */
    inline std::string signal_origin_phrase(const Report &report) {
        if (report.signal == SIGKILL) {
            if (report.direct_signal) {
                return "ZeroWipe's 80 s cleanup timeout did not fire, so a process "
                       "outside ZeroWipe (the system or another app) sent SIGKILL to "
                       "the cleanup supervisor.";
            }
            return "ZeroWipe does not send SIGKILL to the detached cleanup worker, so a "
                   "process outside ZeroWipe (the system or another app) sent it.";
        }
        if (report.signal == SIGTERM || report.signal == SIGHUP || report.signal == SIGINT) {
            if (report.direct_signal) {
                return "ZeroWipe does not send this signal to the cleanup supervisor; a "
                       "process outside ZeroWipe sent it.";
            }
            return "ZeroWipe does not send this signal to the cleanup worker, and the 3.2 "
                   "script ignores it once started; it arrived before the script's ignore "
                   "rule started.";
        }
        if (report.signal == SIGSEGV || report.signal == SIGBUS || report.signal == SIGILL ||
            report.signal == SIGFPE || report.signal == SIGABRT || report.signal == SIGSYS ||
            report.signal == SIGTRAP) {
            return "This is a crash signal, not a timeout or a kill from ZeroWipe.";
        }
        return "ZeroWipe's cleanup path does not send this signal.";
    }

    inline std::string shell_message(const Report &report,
                                     bool timed_out,
                                     std::string_view last_line) {
        std::string text(kNoShell);
        if (timed_out) {
            text += " The cleanup script did not finish within 80 s. The native parent "
                    "stopped the rooted cleanup supervisor with SIGKILL.";
            if (report.have_result) text += identity(report);
            if (!last_line.empty()) {
                text += " Last line: " + shorten(std::string(last_line), 120) + ".";
            }
            text += " SELinux enforcing restore is not confirmed. Reboot the phone now.";
            return text;
        }
        if (!report.have_status) {
            text += " The cleanup script gave no exit status.";
            if (report.have_result) text += identity(report);
            if (!last_line.empty()) {
                text += " Last line: " + shorten(std::string(last_line), 120) + ".";
            }
            text += " SELinux enforcing restore is not confirmed. Reboot the phone now.";
            return text;
        }
        if (report.signaled) {
            if (report.direct_signal) {
                text += " The cleanup supervisor was killed by " +
                        signal_label(report.signal) +
                        " before it could pass the worker's verdict.";
            } else {
                text += " The cleanup worker was killed by " +
                        signal_label(report.signal) +
                        " before it reported a verdict.";
                if (report.have_result && !report.attempts.empty() &&
                    report.attempts != "0") {
                    text += " Last recorded step: policy repair attempt " + report.attempts +
                            "/" + report.max_attempts + ".";
                }
            }
            text += " " + signal_origin_phrase(report);
            if (report.have_result) text += identity(report);
            text += " " + restore_phrase(report) + ". Reboot the phone now.";
            return text;
        }
        if (!report.valid) {
            text += " The cleanup script exited with code " +
                    std::to_string(report.exit_code) +
                    " without a cleanup verdict.";
            if (report.have_result) text += identity(report);
            if (!last_line.empty()) {
                text += " Last line: " + shorten(std::string(last_line), 120) + ".";
            }
            text += " " + restore_phrase(report) + ". Reboot the phone now.";
            return text;
        }
        text += identity(report) + " Exit code " + std::to_string(report.exit_code) + ".";
        if (report.cause == 0 && report.restore_ok) {
            text += " Step result: policy repair succeeded in " + report.attempts +
                    " attempt(s); " + restore_phrase(report) + ".";
            return text;
        }
        if (report.cause == 0) {
            text += " Step failed: SELinux enforcing restore. " + restore_phrase(report) +
                    ". Reboot the phone now.";
            return text;
        }
        if (report.cause == 1) {
            text += " Step failed: policy repair after " + report.attempts + "/" +
                    report.max_attempts + " attempts (last error: " +
                    shorten(report.last_error, 80) + "). " + restore_phrase(report) +
                    ". Reboot the phone now.";
            return text;
        }
        if (report.cause == 2) {
            text += " Step failed: root check (cleanup started without uid 0). " +
                    restore_phrase(report) + ". Reboot the phone now.";
            return text;
        }
        text += " Step failed: cleanup setup (last error: " +
                shorten(report.last_error, 80) + "). " + restore_phrase(report) +
                ". Reboot the phone now.";
        return text;
    }

    inline std::string cause_name(int cause) {
        switch (cause) {
            case 0: return "ok";
            case 1: return "fixup-failed";
            case 2: return "not-root";
            case 3: return "setup-failed";
            default: return "unknown";
        }
    }
} // namespace ghostlock::attack::cleanup_verdict
