# ZeroWipe GhostLock native port

Ported from Haoyu-UT/sesame-root commit
`fb3b44648ca9bb56b7519f74124549dd53180a` (Apache-2.0). See `UPSTREAM.md` and
`LICENSE`.

## Layout

- `zw_main.cpp` - staged runner used by the app protocol.
- `attack/cleanup.cpp` - cleanup-only SELinux policy fixup and enforcing
  restore script writer.
- `attack/ops.cpp` - profile installation, address resolution and timing.
- `session/backend/cve_2026_43499_backend.*` - W1/W2/W3 stages, templated on
  the route middleware policy.
- `route/` - the four upstream middleware policies (`select_stack`,
  `tcp_zerocopy`, `multicast_waiter`, `sigreturn`) and the compat carrier.
- `race/`, `memory/`, `kernel/`, `kernelsnitch/`, `support/`, `profile/`,
  `vrko/`, `compat/` - upstream helper units kept for the arm64-v8a stages and
  the AArch32 compat helper.
- `session/root_child_frontend*`, root-manager handoff, timer and diagnostic
  probe code are not part of this port.

## Build

Run `tools/build_root_native.sh` from the repository root with
`ANDROID_NDK_HOME` pointing at Android NDK r27c (`27.2.12479018`). The script
emits `root/src/main/jniLibs/arm64-v8a/libghostlock.so` (aarch64 PIE) and
`libghostlock32.so` (armv7 static compat helper).
