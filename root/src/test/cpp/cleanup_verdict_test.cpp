/*
 * Phone-free host test for the native cleanup verdict decoder.
 * Built and run by CleanupContractTest.kt with g++.
 */
#include "attack/cleanup_verdict.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>

using ghostlock::attack::cleanup_verdict::build_report;
using ghostlock::attack::cleanup_verdict::cause_name;
using ghostlock::attack::cleanup_verdict::decode_status;
using ghostlock::attack::cleanup_verdict::Report;
using ghostlock::attack::cleanup_verdict::shell_message;

static int failures = 0;

static void check(bool ok, const char *what) {
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}

static int exited(int code) {
    return (code & 0xff) << 8;
}

int main() {
    /* Success: cause ok, wrote=1 readback=1 -> 0x20 | 0 = 32. */
    {
        const int code = 0x20 | (0 << 3) | 0;
        auto status = decode_status(exited(code));
        check(status.valid, "success status valid");
        check(status.cause == 0 && cause_name(status.cause) == "ok", "success cause");
        check(status.restore_ok && status.restore_wrote == "1" &&
              status.restore_readback == "1", "success restore");
        const std::string result =
                "cleanup=ok\nfixup=0\nattempts=1\nmax_attempts=8\n"
                "last_error=none\nuid=0\nid=uid=0(root) gid=0(root)\n"
                "restore_wrote=1\nrestore_readback=1\nrestore_done=1\n";
        Report r = build_report(result, status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("Step result: policy repair succeeded") != std::string::npos,
              "success message names success");
        check(msg.find("wrote=1, readback=1 (confirmed)") != std::string::npos,
              "success message shows readback");
        check(msg.find("Exit code 32") != std::string::npos,
              "success message shows exit code");
        check(msg.find("uid=0") != std::string::npos, "success message shows who ran");
        check(msg.find("Reboot the phone now") == std::string::npos,
              "success message does not ask for reboot");
    }

    /* Fixup failure with successful restore: 0x20 | (1 << 3) | 0 = 40. */
    {
        const int code = 0x20 | (1 << 3) | 0;
        auto status = decode_status(exited(code));
        check(status.valid && status.cause == 1, "fixup failure cause");
        check(status.restore_ok, "fixup failure restore ok");
        Report r = build_report(
                "cleanup=fixup-failed\nfixup=1\nattempts=8\nmax_attempts=8\n"
                "last_error=load_policy_rc_1\nuid=0\nid=uid=0(root)\n",
                status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("Step failed: policy repair after 8/8 attempts") != std::string::npos,
              "fixup failure names repair step");
        check(msg.find("last error: load_policy_rc_1") != std::string::npos,
              "fixup failure names last error");
        check(msg.find("wrote=1, readback=1 (confirmed)") != std::string::npos,
              "fixup failure shows restore readback");
        check(msg.find("Reboot the phone now") != std::string::npos,
              "fixup failure asks for reboot");
    }

    /* Post-restore writes denied on a successful restore: 0x80 | 0x20 = 160. */
    {
        const int code = 0x80 | 0x20 | (0 << 3) | 1; /* wrote 1, readback unreadable */
        auto status = decode_status(exited(code));
        check(status.valid && status.post_denied, "denied marker decoded");
        check(status.restore_ok && status.restore_readback == "unreadable",
              "denied readback decoded from exit code");
        Report r = build_report(
                "cleanup=ok\nfixup=0\nattempts=1\nuid=0\nid=uid=0(root)\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("readback=unreadable") != std::string::npos,
              "message shows readback even after post-restore denial");
        check(msg.find("Step result: policy repair succeeded") != std::string::npos,
              "post-restore denial still allows success verdict");
    }

    /* Restore write failed, readback 0: 0x20 | 0 | 4 = 36. */
    {
        const int code = 0x20 | (0 << 3) | 4;
        auto status = decode_status(exited(code));
        check(status.valid && status.cause == 0 && !status.restore_ok,
              "restore failure decoded");
        Report r = build_report("cleanup=ok\nfixup=0\nattempts=1\nuid=0\nid=uid=0(root)\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("Step failed: SELinux enforcing restore") != std::string::npos,
              "restore failure names restore step");
        check(msg.find("wrote=0, readback=0 (not confirmed)") != std::string::npos,
              "restore failure shows readback");
    }

    /* Not root: 0x20 | (2 << 3) | 0 = 48. */
    {
        const int code = 0x20 | (2 << 3) | 0;
        auto status = decode_status(exited(code));
        Report r = build_report(
                "cleanup=failed\nreason=not-root\nuid=1000\nid=uid=1000(shell)\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("Step failed: root check") != std::string::npos,
              "not-root names root check");
        check(msg.find("uid=1000") != std::string::npos, "not-root shows uid");
    }

    /* Supervisor-encoded worker TERM: 0x40 | 15 = 79. */
    {
        auto status = decode_status(exited(0x40 | 15));
        check(status.signaled && status.signal == 15 && !status.direct_signal,
              "worker signal decoded");
        Report r = build_report(
                "cleanup=running\nattempts=1\nmax_attempts=8\nlast_error=none\nuid=0\n"
                "id=uid=0(root)\nsignal_policy=ignore-term-hup-int\n", status);
        check(r.signal_policy == "ignore-term-hup-int", "signal policy parsed");
        std::string msg = shell_message(r, false, "");
        check(msg.find("cleanup worker was killed by SIGTERM (15)") != std::string::npos,
              "worker TERM named");
        check(msg.find("ZeroWipe does not send this signal to the cleanup worker") !=
              std::string::npos, "worker TERM source named");
        check(msg.find("Last recorded step: policy repair attempt 1/8") != std::string::npos,
              "worker kill shows last step");
        check(msg.find("Reboot the phone now") != std::string::npos, "signal asks for reboot");
    }

    /* Supervisor-encoded worker SIGKILL: 0x40 | 9 = 73. */
    {
        auto status = decode_status(exited(0x40 | 9));
        check(status.signaled && status.signal == 9 && !status.direct_signal,
              "worker SIGKILL decoded");
        Report r = build_report("cleanup=running\nattempts=2\nmax_attempts=8\nuid=0\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("cleanup worker was killed by SIGKILL (9)") != std::string::npos,
              "worker SIGKILL named");
        check(msg.find("does not send SIGKILL to the detached cleanup worker") !=
              std::string::npos, "worker SIGKILL source named");
        check(msg.find("Reboot the phone now") != std::string::npos,
              "SIGKILL asks for reboot");
    }

    /* Direct supervisor kill by SIGKILL: raw WIFSIGNALED status 9. */
    {
        auto status = decode_status(9);
        check(status.signaled && status.direct_signal && status.signal == 9,
              "direct signal decoded");
        Report r = build_report("cleanup=running\nuid=0\nid=uid=0(root)\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("cleanup supervisor was killed by SIGKILL (9)") != std::string::npos,
              "supervisor SIGKILL named");
        check(msg.find("80 s cleanup timeout did not fire") != std::string::npos,
              "supervisor SIGKILL source named");
    }

    /* Crash signal names the signal and does not call it a ZeroWipe kill. */
    {
        auto status = decode_status(exited(0x40 | 11));
        Report r = build_report("cleanup=running\nuid=0\n", status);
        std::string msg = shell_message(r, false, "");
        check(msg.find("SIGSEGV (11)") != std::string::npos, "crash signal named");
        check(msg.find("crash signal, not a timeout or a kill") != std::string::npos,
              "crash signal source named");
    }

    /* Unexpected shell exit code: no valid marker. */
    {
        auto status = decode_status(exited(2));
        check(!status.valid && status.exit_code == 2, "unexpected exit not valid");
        Report r = build_report("", status);
        std::string msg = shell_message(r, false, "sh: syntax error");
        check(msg.find("exited with code 2 without a cleanup verdict") != std::string::npos,
              "unexpected exit message");
    }

    /* Timeout path reports the last script line and asks for reboot. */
    {
        Report r;
        r.have_result = true;
        r.uid = "0";
        r.id = "uid=0(root)";
        std::string msg = shell_message(r, true, "[!] cleanup: policy repair attempt 3/8");
        check(msg.find("did not finish within 80 s") != std::string::npos,
              "timeout message names limit");
        check(msg.find("native parent stopped the rooted cleanup supervisor with SIGKILL") !=
              std::string::npos, "timeout names the native SIGKILL");
        check(msg.find("Last line: [!] cleanup: policy repair attempt 3/8") != std::string::npos,
              "timeout message shows last script line");
        check(msg.find("Reboot the phone now") != std::string::npos, "timeout asks for reboot");
    }

    if (failures == 0) std::printf("cleanup_verdict_test: ok\n");
    return failures == 0 ? 0 : 1;
}
