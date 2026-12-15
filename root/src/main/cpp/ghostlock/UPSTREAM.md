# GhostLock native port provenance

- Upstream project: Haoyu-UT/sesame-root (formerly robust-ghostlock-app)
- Upstream URL: https://github.com/Haoyu-UT/sesame-root
- Upstream commit: `fb3b44648ca9bb56b7519f74124549dd53180a`
- Upstream licence: Apache License 2.0 (see `LICENSE` in this folder)
- Upstream GhostLock source project: NebuSec/CyberMeowfia, CVE-2026-43499

The upstream `src/core` files keep their original file headers and comments
except where this port removed or adapted code. The following changes were
made for ZeroWipe 3.0, 3.1 and 3.2:

1. `zw_main.cpp` replaces the upstream entry point. It reads one JSON kernel
   profile for the exact duchamp kernel and speaks a simple stage protocol on
   stdin/stdout so the app can enforce the fixed stage order and time limits.
2. `attack/cleanup.cpp` replaces the upstream root script and its root-manager
   handoff core. It keeps only the SELinux policy capability fixup and
   enforcing restore, records a verdict file and logs every repair step, and
   contains no root manager, module, mount, `/system` write, root shell or
   download code. ZeroWipe 3.1 fixes the policy header match, allows 8 policy
   repair attempts, logs the script's own lines plus who ran it and the exit
   code, reads the enforcing value back, and encodes the restore result in the
   exit code so the verdict survives the post-restore write denial documented
   by upstream. ZeroWipe 3.2 removes the 3.1 fatal signal trap and the
   timeout-helper `kill "$SPID"` TERM path: TERM/HUP/INT are ignored for the
   whole script, the load_policy limit uses a done marker instead of a TERM
   kill, and the result records the signal policy. A real kill is reported by
   the supervisor and verdict by signal name, the killed process (worker or
   supervisor) and the sender class.
3. The backend `cve_2026_43499_backend.cpp` is split into prepare, seccomp
   check, trigger (W1) and write (init_cred pin plus W2/W3) stages. The shell
   stage runs only the cleanup script; proof exists as an entry point but is
   never reached because the root shell is not started. ZeroWipe 3.1 adds
   `attack/cleanup_verdict.hpp` to parse the cleanup result and exit status and
   to build messages that name the failed step. ZeroWipe 3.2 extends it to
   name a killing signal, the killed process and its sender class, and to
   report the 80 s native SIGKILL and 90 s app SIGKILL timeout paths.
4. Diagnostic module capture, root-manager probes and timer/DirtyFrag code
   were removed from the copied tree. The ARM64 route code for the four
   upstream middleware policies is kept; the bundled duchamp profile selects
   `multicast_waiter` with the `compat` carrier.

The exact upstream commit and the pinned toolchain versions used to build
`libghostlock.so` and `libghostlock32.so` are recorded in `tools/build_root_native.sh`.
