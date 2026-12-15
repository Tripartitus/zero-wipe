/*
 * GhostLock — ZeroWipe cleanup script writer.
 *
 * Derived from the upstream root-script prologue (SELinux policy fixup and
 * enforcing restore, commit fb3b44648ca9bb56b7519f74124549dd53180a, Apache-2.0). ZeroWipe keeps only the
 * cleanup part: restore the policy capabilities the W1 page-free write changed,
 * reload the policy, restore enforcing, and record the cleanup verdict. No
 * root manager, no module, no root shell, no mount and no /system write is
 * present here.
 *
 * ZeroWipe 3.1 changes:
 *   - the policy header glob has the 16 wildcard bytes `od -N24` emits;
 *   - policy repair retries up to 8 times with a 5 s load_policy limit;
 *   - every script line goes to stdout (the native log) and the cleanup log;
 *   - who ran the script, each attempt, the last error, and the pre-restore
 *     verdict are written before enforcing returns;
 *   - restore outcome is encoded in the exit code too, because a rooted worker
 *     checked as kernel SID can be denied writes once enforcing is back.
 *
 * ZeroWipe 3.2 changes:
 *   - TERM, HUP and INT are ignored for the whole script, so a nonfatal stop
 *     signal cannot abort setup or skip the policy repair;
 *   - the load_policy limit uses a marker the timeout helper checks; the
 *     script never sends TERM to its own helper;
 *   - the result records the signal policy; a signal that really kills the
 *     worker is named by the supervisor and verdict instead of the old
 *     generic interrupted_by_signal;
 *   - the 3.1 timeout-helper cleanup `kill "$SPID"` sent default SIGTERM and
 *     was first reached after the 3.1 policy-header fix. The old signal trap
 *     turned that TERM into a fatal setup abort. That kill is gone.
 */

#include "attack/ops.hpp"

#include <cerrno>
#include <cstdio>
#include <string>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ghostlock::attack {
    namespace {
        std::string shell_quote(const std::string &value) {
            std::string out = "'";
            for (const char c: value) {
                if (c == '\'')
                    out += "'\\''";
                else
                    out += c;
            }
            out += "'";
            return out;
        }

        /*
         * Exit code contract (shared with zw_main.cpp / cleanup_verdict.hpp):
         *   bit 7 (0x80): post-restore result writes were denied
         *   bit 6 (0x40): worker killed by a signal (set by the supervisor)
         *   bit 5 (0x20): valid script verdict marker
         *   bits 4-3: cause: 0=ok, 1=fixup-failed, 2=not-root, 3=setup-failed
         *   bits 2-0: restore state:
         *     0 = wrote 1, readback 1
         *     1 = wrote 1, readback unreadable/other
         *     2 = wrote 0, readback 1
         *     3 = wrote 0, readback unreadable
         *     4 = wrote 0, readback 0
         *     5 = enforce node absent
         *     6 = wrote 1, readback 0
         *     7 = reserved
         * The script's constants below must match the timeout budget tests.
         */
        const char *kCleanupScript = R"SH(#!/system/bin/sh
umask 022
if [ -r "$0.conf" ]; then . "$0.conf"; fi
HOME_DIR="${HOME_DIR:-/data/local/tmp}"
LOG="${LOG:-$HOME_DIR/zw_cleanup.log}"
RESULT_FILE="${RESULT_FILE:-$HOME_DIR/zw_cleanup_result.txt}"
SELINUX_DIR="${ZW_SELINUX_DIR:-/sys/fs/selinux}"
ENFORCE_NODE="$SELINUX_DIR/enforce"
POLICY_NODE="$SELINUX_DIR/policy"
STATUS_NODE="$SELINUX_DIR/status"
CHECKREQ_NODE="$SELINUX_DIR/checkreqprot"
MAX_ATTEMPTS=8
LOAD_TIMEOUT=5
RETRY_SLEEP=1
mkdir -p "$HOME_DIR" 2>/dev/null

# Nonfatal stop signals must not abort setup or the policy repair. Ignoring
# them at the shell level also keeps wait from returning early. Only an
# untrapped signal (SIGKILL) from outside can stop this script; the supervisor
# reports that signal by name. Never send TERM to our own helper.
trap '' TERM HUP INT

log_line() {
  echo "$*" >>"$LOG" 2>/dev/null
}
say() {
  echo "$*"
  log_line "$*"
}
read_enforce() {
  if [ -e "$ENFORCE_NODE" ]; then
    v=$(cat "$ENFORCE_NODE" 2>/dev/null)
    if [ -n "$v" ]; then echo "$v"; else echo unreadable; fi
  else
    echo absent
  fi
}

CLEANUP_CAUSE=0
CAUSE_TEXT=ok
LAST_ERROR=none
FIXUP_RC=1
ATTEMPTS_DONE=0
ID_OUT=unknown
UID_NOW=unknown
PID_NOW=$$
RESTORE_BEFORE=unknown
RESTORE_STAGE_WROTE=0
RESTORE_STAGE_AFTER=absent
RESTORE_STAGE_BITS=5
POST_DENIED=0
RESTORE_STARTED=0

write_result() {
  status="$1"
  reason="$2"
  started="$3"
  {
    echo "cleanup=$status"
    echo "reason=$reason"
    echo "fixup=$FIXUP_RC"
    echo "attempts=$ATTEMPTS_DONE"
    echo "max_attempts=$MAX_ATTEMPTS"
    echo "last_error=${LAST_ERROR:-none}"
    echo "uid=$UID_NOW"
    echo "id=$ID_OUT"
    echo "pid=$PID_NOW"
    echo "log=$LOG"
    echo "restore_before=$RESTORE_BEFORE"
    echo "restore_started=$started"
    echo "signal_policy=ignore-term-hup-int"
  } >"$RESULT_FILE" 2>/dev/null
  chmod 644 "$RESULT_FILE" 2>/dev/null
}

restore_enforce() {
  reason="$1"
  WROTE=0
  AFTER=absent
  BEFORE=$(read_enforce)
  if [ -e "$ENFORCE_NODE" ]; then
    say "[*] enforcing restore: reason=$reason before=$BEFORE"
    if echo 1 >"$ENFORCE_NODE" 2>/dev/null; then WROTE=1; else WROTE=0; fi
    AFTER=$(cat "$ENFORCE_NODE" 2>/dev/null)
    [ -n "$AFTER" ] || AFTER=unreadable
  else
    say "[*] enforcing restore: reason=$reason node=absent"
  fi
  RESTORE_STAGE_WROTE="$WROTE"
  RESTORE_STAGE_AFTER="$AFTER"
  if [ ! -e "$ENFORCE_NODE" ]; then
    RESTORE_STAGE_BITS=5
  elif [ "$WROTE" = 1 ]; then
    if [ "$AFTER" = 1 ]; then RESTORE_STAGE_BITS=0
    elif [ "$AFTER" = 0 ]; then RESTORE_STAGE_BITS=6
    else RESTORE_STAGE_BITS=1
    fi
  else
    if [ "$AFTER" = 1 ]; then RESTORE_STAGE_BITS=2
    elif [ "$AFTER" = 0 ]; then RESTORE_STAGE_BITS=4
    else RESTORE_STAGE_BITS=3
    fi
  fi
  echo "ENFORCE-RESTORE reason=$reason before=$BEFORE wrote=$WROTE readback=$AFTER"
  # Once enforcing is back, a root worker checked as kernel SID can be denied
  # writes to app files and stdout. Try the append; record a denial in bit 7.
  if [ "${ZW_TEST_DENY_POST_RESTORE:-0}" = 1 ]; then
    POST_DENIED=1
  elif echo "restore_wrote=$WROTE" >>"$RESULT_FILE" 2>/dev/null \
       && echo "restore_readback=$AFTER" >>"$RESULT_FILE" 2>/dev/null \
       && echo "restore_done=1" >>"$RESULT_FILE" 2>/dev/null; then
    POST_DENIED=0
  else
    POST_DENIED=1
  fi
  if [ "$POST_DENIED" = 0 ]; then
    say "CLEANUP-DIAG cleanup=$CAUSE_TEXT fixup=$FIXUP_RC attempts=$ATTEMPTS_DONE uid=$UID_NOW wrote=$WROTE readback=$AFTER log=$LOG"
  fi
}

finish_cleanup() {
  restore_enforce "$1"
  code=$((32 | (CLEANUP_CAUSE << 3) | RESTORE_STAGE_BITS))
  if [ "$POST_DENIED" = 1 ]; then code=$((code | 128)); fi
  exit "$code"
}

ID_OUT=$(id 2>&1)
UID_NOW=$(id -u 2>/dev/null)
[ -n "$UID_NOW" ] || UID_NOW=unknown
say "CLEANUP-START uid=$UID_NOW pid=$PID_NOW id=$ID_OUT"
write_result "running" "started" 0
if [ ! -f "$RESULT_FILE" ]; then
  CLEANUP_CAUSE=3
  CAUSE_TEXT=setup-failed
  LAST_ERROR=result_write_failed
  RESTORE_BEFORE=$(read_enforce)
  say "[!] cleanup: cannot write result file path=$RESULT_FILE"
  finish_cleanup result-write
fi

if [ "$UID_NOW" != "0" ]; then
  CLEANUP_CAUSE=2
  CAUSE_TEXT=not-root
  LAST_ERROR=not-root
  RESTORE_BEFORE=$(read_enforce)
  say "[!] cleanup: not uid 0 (uid=$UID_NOW); skipping policy repair"
  write_result "failed" "not-root" 1
  RESTORE_STARTED=1
  finish_cleanup not-root
fi

echo 0 2>/dev/null >"$CHECKREQ_NODE"
POLICY="$HOME_DIR/zw_selinux.policy"
prepare_policy() {
  LAST_ERROR=none
  cat "$POLICY_NODE" >"$POLICY" 2>/dev/null || { LAST_ERROR=policy_dump_failed; return 1; }
  HEADER=$(od -An -tx1 -N24 "$POLICY" | tr -d ' \n')
  case "$HEADER" in
    8cff7cf9080000005345204c696e7578????????????????) ;;
    *) LAST_ERROR=invalid_policy_header; log_line "[!] invalid policy header header=${HEADER:-empty}"; return 1 ;;
  esac
  CONFIG=$(od -An -tu1 -j23 -N1 "$POLICY") || { LAST_ERROR=config_read_failed; return 1; }
  [ -n "$CONFIG" ] || { LAST_ERROR=config_read_failed; return 1; }
  CONFIG=$(printf '\\0%03o' "$((CONFIG | 192))") || { LAST_ERROR=config_format_failed; return 1; }
  printf '%b' "$CONFIG" | dd of="$POLICY" bs=1 seek=23 count=1 conv=notrunc >>"$LOG" 2>&1 || { LAST_ERROR=policy_patch_failed; return 1; }
  return 0
}
mem_prep() {
  sync
  echo 3 2>/dev/null >/proc/sys/vm/drop_caches
  echo 1 2>/dev/null >/proc/sys/vm/compact_memory
}

FIXUP_OK=0
i=1
while [ "$i" -le "$MAX_ATTEMPTS" ]; do
  ATTEMPTS_DONE=$i
  LAST_ERROR=none
  write_result "running" "policy-attempt-$i" 0
  say "[*] cleanup: policy repair attempt $i/$MAX_ATTEMPTS"
  if prepare_policy; then
    mem_prep
    BEFORE=$(od -An -tu4 -j12 -N4 "$STATUS_NODE" 2>/dev/null | tr -d ' ')
    DONE_MARK="$HOME_DIR/.zw_load_done_$i"
    rm -f "$DONE_MARK" 2>/dev/null
    load_policy "$POLICY" >>"$LOG" 2>&1 &
    LPID=$!
    (
      n=0
      while [ "$n" -lt "$LOAD_TIMEOUT" ]; do
        sleep 1
        [ -e "$DONE_MARK" ] && exit 0
        n=$((n + 1))
      done
      [ -e "$DONE_MARK" ] && exit 0
      kill -9 "$LPID" 2>/dev/null
    ) &
    SPID=$!
    wait "$LPID" 2>/dev/null
    FIXUP_RC=$?
    : >"$DONE_MARK" 2>/dev/null
    wait "$SPID" 2>/dev/null
    rm -f "$DONE_MARK" 2>/dev/null
    if [ "$FIXUP_RC" -eq 0 ]; then
      AFTER=$(od -An -tu4 -j12 -N4 "$STATUS_NODE" 2>/dev/null | tr -d ' ')
      say "[*] cleanup: policy repair attempt $i load_policy rc=0 status before=${BEFORE:-unreadable} after=${AFTER:-unreadable}"
      if [ -n "$AFTER" ] && [ "$AFTER" != "$BEFORE" ]; then
        FIXUP_OK=1
        FIXUP_RC=0
        LAST_ERROR=none
        break
      fi
      FIXUP_RC=1
      LAST_ERROR=load_policy_no_status_change
      say "[!] cleanup: policy repair attempt $i load_policy returned 0 without status change"
    else
      LAST_ERROR="load_policy_rc_${FIXUP_RC}"
      LP_TAIL=$(tail -n 1 "$LOG" 2>/dev/null)
      case "$LP_TAIL" in
        "[*] cleanup: policy repair attempt "*) LP_TAIL="" ;;
      esac
      if [ -n "$LP_TAIL" ]; then
        say "[!] cleanup: policy repair attempt $i load_policy rc=$FIXUP_RC last=${LP_TAIL}"
      else
        say "[!] cleanup: policy repair attempt $i load_policy rc=$FIXUP_RC"
      fi
    fi
  else
    FIXUP_RC=1
    say "[!] cleanup: policy repair attempt $i prepare failed error=${LAST_ERROR:-unknown}"
  fi
  i=$((i+1))
  if [ "$i" -le "$MAX_ATTEMPTS" ]; then sleep "$RETRY_SLEEP"; fi
done
rm -f "$POLICY" 2>/dev/null
if [ "$FIXUP_OK" = 1 ]; then
  CLEANUP_CAUSE=0
  CAUSE_TEXT=ok
  FIXUP_RC=0
  say "[*] cleanup: policy repair done attempts=$ATTEMPTS_DONE"
else
  CLEANUP_CAUSE=1
  CAUSE_TEXT=fixup-failed
  say "[!] cleanup: policy repair failed attempts=$ATTEMPTS_DONE last_error=${LAST_ERROR:-unknown}"
fi
RESTORE_BEFORE=$(read_enforce)
write_result "$CAUSE_TEXT" "${LAST_ERROR:-none}" 1
RESTORE_STARTED=1
finish_cleanup cleanup
)SH";
    } // namespace

    void write_root_script(void) {
        const auto &cfg = config::runtime_config_snapshot();
        const std::string sidecar = cfg.root_script_path + ".conf";
        support::UniqueFd cfd(open(sidecar.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644));
        if (cfd.valid()) {
            const std::string text =
                    "HOME_DIR=" + shell_quote(cfg.home_dir) + "\n" +
                    "LOG=" + shell_quote(cfg.cleanup_log_path) + "\n" +
                    "RESULT_FILE=" + shell_quote(cfg.cleanup_result_path) + "\n";
            if (write(cfd.get(), text.data(), text.size()) !=
                static_cast<ssize_t>(text.size())) {
                pr_warning("write cleanup sidecar failed errno=%d\n", errno);
            }
        } else {
            pr_warning("open cleanup sidecar failed path=%s errno=%d\n",
                       sidecar.c_str(), errno);
        }
        support::UniqueFd sfd(open(cfg.root_script_path.c_str(),
                                   O_WRONLY | O_CREAT | O_TRUNC, 0755));
        if (!sfd.valid()) {
            pr_warning("open cleanup script failed path=%s errno=%d\n",
                       cfg.root_script_path.c_str(), errno);
            return;
        }
        const std::string script(kCleanupScript);
        if (write(sfd.get(), script.data(), script.size()) !=
            static_cast<ssize_t>(script.size())) {
            pr_warning("write cleanup script failed errno=%d\n", errno);
        }
        fchmod(sfd.get(), 0755);
        pr_info("cleanup script written path=%s bytes=%zu\n",
                cfg.root_script_path.c_str(), script.size());
    }
} // namespace ghostlock::attack
