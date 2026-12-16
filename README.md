# ZeroWipe

ZeroWipe is an Android app that clears app caches and overwrites free storage
with zeros. It can also clean app data through its own tools and has an
advanced bootloader screen for one supported POCO X6 Pro 5G (duchamp) build.
It does not flash partitions and has no reboot code.

## What the app does

- Clears app caches as far as Android allows without root, root shell, ADB or
  Shizuku.
- Overwrites all free storage with zeros, then deletes the fill files. The
  number of passes is a setting.
- Shows cache sizes and extra clean-up tools in Settings.
- On the supported POCO X6 Pro 5G with the exact kernel
  `6.1.138-android14-11-g6ab8c9a86a33-ab14396278`, **Settings → Bootloader
  unlock (advanced)** has three steps:
  1. **Back up.** Verify the model and kernel, then make a read-only backup of
     `lk_a` and `lk_b` with SHA-256 records. After the backup verifies, **Copy
     path** copies the app backup path, and **Export a copy** writes copies of
     `lk_a.img` and `lk_b.img` to `Download/ZeroWipeBootloader/` without root
     (Android 10 or later, via MediaStore, with no extra permission).
  2. **Patch on the phone.** This is the main patch step. It patches the two
     verified backups on the phone: replace Xiaomi's public key modulus with
     ZeroWipe's recorded public key, apply an optional lkpatcher-style hex
     search/replace list (first match only, same length, no re-sign), and add
     the lk-unlock cert2 hash override (empty custom hex patch list). Only the
     exact recorded result SHA-256 values are accepted. It saves four image
     files (`lk_a-original.img`, `lk_b-original.img`, `lk_a-patched.img`,
     `lk_b-patched.img`) and a log in
     `Android/data/com.tripartitus.zerowipe/files/bootloader-test/`, with
     **Copy summary** and **Share files**. **Share files** sends the four
     images and the log to another app; it does not copy them to Downloads.
     Step 2 does not ask for root and never writes `lk_a` or `lk_b`. There is
     no website or upload step.
  3. **Write the patched bootloader.** This step stays hard-locked in 5.0
     (unchanged from 4.9):
     `BootloaderTest46.WRITE_ENABLED` is `false`, the Write and Restore
     buttons are disabled with the lock note, and no write or restore path is
     enabled. The app does not flash partitions and has no reboot code.
- The app only contains the public key needed for the override. It does not
  contain a private key, a ready-made patched image or a backup.
- **Powers without ADB** (v4.9): **Settings → Powers without ADB** reads the
  same root state as the Root and Bootloader screens, then asks `su -c id`
  for proof. With active root (for example a GhostLock session) it enables
  **Grant now (root)** with no ADB connection and runs the six fixed `pm grant`
  commands and the three fixed `appops set` system operations through the
  guarded root shell. Every row shows its path (root shell or ADB shell), and
  **Check again** reads the real state back from Android and never assumes
  success. With no active root, the screen keeps the ADB-only path and the
  plain note that a true system app still needs more than temporary root and a
  normal system signature. With root, the note says root lets ZeroWipe do these
  grants and system operations and lists the limits that still need a normal
  system signature: a true system app and installing apps silently.
- **Tools (v5.0, versionCode 25)** in the main menu and in Settings.
  Every changing action asks for confirmation, reads the state back from
  Android where possible, and keeps an undo path. The 4.9 root path, own ADB
  connection and optional Shizuku are one shell choice: **root first, then
  ADB, then Shizuku**. Shizuku is never required; without it the app works as
  before. There is no account and no paid dependency.
  - **App Ops and permissions:** per-app screen for 28 allowlisted app ops
    (background, clipboard, camera, microphone, sensors, location, contacts,
    messages and more) and 21 runtime permissions, with confirm, readback,
    **Reset all listed app ops to default**, and a **Fix permission** action on
    scanner permission findings. Nothing outside the allowlist is sent to the
    shell.
  - **Storage and data:** per-app APK, data and cache size with
    `StorageStatsManager`, and Wi-Fi and mobile data with
    `NetworkStatsManager`, sortable by size and data. Needs Usage access only;
    no ADB after that grant.
  - **Reversible debloater:** system apps with descriptions and safety levels
    from ZeroWipe's own small list (no UAD data bundled). Low risk apps can be
    removed for the current user (`pm uninstall --user 0`) or disabled; careful
    and unknown apps can only be disabled; core apps are blocked. Removed apps
    restore with `cmd package install-existing --user 0`. Android 17 refusals
    show a clear message and offer Disable instead.
  - **App freezer and background control:** suspend (`pm suspend --user 0`),
    disable (`pm disable-user --user 0`) and background blocking through app
    ops. Launcher, keyboards, dialer, System UI, communications apps and
    ZeroWipe's protection set are never offered for freezing. Restore is
    always available.
  - **Per-app internet block without a VPN:** Android's per-app firewall via
    `cmd connectivity` chain 3 where the phone supports it. The screen says
    the rules clear on reboot and shows a clear unsupported message where the
    phone refuses.
  - **Private DNS presets:** read and set Private DNS through shell or
    `WRITE_SECURE_SETTINGS`: AdGuard DNS, NextDNS (with optional
    configuration ID), Cloudflare, and Automatic reset, plus a custom
    hostname. The screen warns that it does not block every ad and can affect
    captive portals and VPNs.
  - **APK and split-APK backup:** copies the base APK and split APKs from
    `pm path` into ZeroWipe's own folder
    `Android/data/com.tripartitus.zerowipe/files/Backups/<package>/`, never
    the phone's Downloads folder. Falls back to a guarded shell copy for apps
    that need ADB or root.
  - **Quick Settings tiles:** clean cache (opens the normal confirm dialog),
    freeze (opens the freezer picker), firewall (opens the firewall picker)
    and Powers (opens Powers without ADB), all via `TileService`.
  - **Undo changes** in Tools lists every recorded change (suspended,
    disabled, background blocked, internet blocked, removed system app) and
    restores one app or all apps.
- **System protection** (v4.7) scans installed apps and APK files for risky
  permissions, signatures, trackers, and every URL, link, and domain found in
  them. It checks those links against three lists: bundled **CERT Polska** and
  **Scam Blocklist**, plus the optional **Phishing.Database** download in
  Settings → System protection → Threat lists.

### Threat lists and coverage limit

**Threat lists cover phishing and scam websites only. They do not identify
malware apps.** A list hit is not proof that an app is malware.

- CERT Polska and Scam Blocklist ship in the APK as gzip assets
  (`app/src/main/assets/threat_lists/*.txt.gz.bin`). The `.bin` suffix keeps
  Android's asset merger from stripping and unpacking the `.gz` asset.
- Settings → System protection → Threat lists shows each list, entry count,
  list date, bundled copy date, last update result, and a manual **Update now**
  button. Phishing.Database is optional, shows its size before download (about
  11 MB / about 3.7 MB compressed), is never downloaded automatically, and can
  be removed.
- Manual updates fetch a fixed HTTPS manifest from
  `https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/manifest.json`,
  check its Ed25519 signature with the public key embedded in the app, check
  SHA-256, enforce compressed/uncompressed/entry caps, validate every line,
  and atomically swap the whole snapshot. The previous snapshot and the
  bundled copy remain as fallbacks. No account, cookie, or API key is used.
- The private Ed25519 signing key is not in the app or the public source tree.
  `tools/build_threat_lists.py --verify` verifies the committed assets without
  a private key. The scheduled `Threat list update` workflow refreshes them
  only when the repository secret `ZW_THREAT_SIGNING_KEY` is set.
- Optional real-time protection watches new apps and APK files. When the user
  turns on ZeroWipe link check in Accessibility settings, it also checks links
  shown in supported browsers and warns with the list name and reason. Android
  does not let ZeroWipe block browser pages itself; link checking is
  best-effort.
- The bootloader Step 3 card shows the write and restore lock and stays
  disabled. This build does not enable bootloader writing or restoring.

### Bootloader warning

**A wrong bootloader write can stop the phone from booting.** A failed write
may not be repairable at home. Only the app's verified backups are accepted
for patching and only the exact recorded result hashes are accepted for a
write. The final fastboot unlock signature step is not done by this app; it
must run in the same fastboot session from another computer or a second phone
with OTG. Do not use the bootloader screen unless you accept the risk.

## Build

Requirements:

- JDK 17
- Android SDK platform `android-35`, build-tools `35.0.0`
- Android NDK `27.2.12479018` and Rust `1.100.1` with the
  `aarch64-linux-android` target for the GhostLock native payload
- Gradle 8.9 (or use the included Gradle wrapper)

Set `ANDROID_HOME` (or `sdk.dir` in `local.properties`) to your Android SDK.
Build the native payload from scratch:

```sh
ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018" ./tools/build_root_native.sh
```

Verify the committed threat-list assets (no private key needed), run the unit
tests and build the debug APK:

```sh
python3 tools/build_threat_lists.py --verify
./gradlew :root:testDebugUnitTest :shell:testDebugUnitTest \
  :app:testDebugUnitTest :app:assembleDebug --no-daemon
```

To rebuild and sign a new threat-list snapshot, pass the private Ed25519 PEM
through `--key-file` or `ZW_THREAT_SIGNING_KEY`. Never commit that key:

```sh
python3 tools/build_threat_lists.py --key-file /path/outside/repo/threat-signing.pem
python3 tools/build_threat_lists.py --verify
```

The debug APK is at `app/build/outputs/apk/debug/app-debug.apk`.

Debug builds use the local debug signing key. No keystore or private key is in
this repository. For a private build signed with your own debug key, set
`ZW_DEBUG_KEYSTORE` to a keystore path outside the source tree (and optionally
`ZW_DEBUG_STORE_PASSWORD`, `ZW_DEBUG_KEY_ALIAS`, `ZW_DEBUG_KEY_PASSWORD`).
The bootloader patch test that checks the two real verified backups is skipped
when the backup fixtures are absent, because backups are never committed to a
public repository. Set `ZW_BACKUP_DIR` to a private folder with `lk_a.img` and
`lk_b.img` to run it.

## Licence

ZeroWipe is free software: you can redistribute it and/or modify it under the
terms of the **GNU Affero General Public License, version 3 or later**
(AGPL-3.0-or-later). See [LICENSE](LICENSE). The app combines AGPL-3.0 and
GPL-3.0-or-later code; the combined work is distributed under AGPL-3.0-or-later.

Third-party credits, notices and licence links are in [NOTICE](NOTICE), the
`LICENSES/` folder and `app/src/main/assets/third_party_notices.txt`. Ported
native files keep their upstream headers and notices.

## Credits

Credit: **Cabelotus** — idea, testing and support.
Support the work: <https://buymeacoffee.com/cabelotus>

ZeroWipe uses or ports code and designs from lk-unlock (AGPL-3.0), liblk
(GPL-3.0-or-later), lkpatcher (GPL-3.0-or-later), GhostLock / sesame-root
(Apache-2.0), Kadb (Apache-2.0), Okio (Apache-2.0) and Shizuku-API
(dev.rikka.shizuku:api:13.1.5 and provider:13.1.5 from Maven Central, MIT).
Threat-list data: CERT Polska Warning List (neutral credit, no endorsement),
Scam Blocklist (MIT) and Phishing.Database (MIT, optional).
Full details are in [NOTICE](NOTICE).
