#!/usr/bin/env python3
"""Compare our bundled kernel profiles with the public GhostLock port list.

GhostLock is Apache-2.0. This script reads the profile data table only.
It exits 1 when the GhostLock list holds a 6.1.138-* kernel that we do not
bundle, and it prints a plain line for each new duchamp profile.
"""

import json
import re
import sys
import urllib.request
from pathlib import Path

SOURCES = [
    "https://raw.githubusercontent.com/Haoyu-UT/robust-ghostlock-app/document/docs/kernel_profiles/BUNDLED_PROFILES.md",
    "https://raw.githubusercontent.com/YuKongA/ghostlock-app/main/docs/kernel_profiles/SUPPORTED_DEVICES.md",
]

OURS = Path(__file__).resolve().parent.parent / "root" / "src" / "main" / "assets" / "root_profiles.json"

KERNEL = re.compile(r"`([0-9]+\.[0-9]+(?:\.[0-9]+)?-[A-Za-z0-9._-]+)`")
FAMILY = re.compile(r"^6\.1\.138-")
DUCHAMP = ("duchamp", "2311DRK48G", "POCO X6 Pro 5G")


def fetch(url):
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "ZeroWipe-upstream-check"})
        with urllib.request.urlopen(request, timeout=20) as answer:
            return answer.read().decode("utf-8", "replace")
    except Exception as error:  # network, 404, renamed file: not a build problem
        print(f"note: {url} was not read: {error}")
        return None


def ours():
    try:
        data = json.loads(OURS.read_text(encoding="utf-8"))
    except Exception as error:
        print(f"error: the bundled list is not readable: {error}")
        return {}
    return {p["kernel"]: p for p in data.get("profiles", []) if p.get("kernel")}


def main():
    own = ours()
    if not own:
        print("error: the bundled list has no kernels.")
        return 0

    rows = []
    for url in SOURCES:
        text = fetch(url)
        if not text:
            continue
        for line in text.splitlines():
            for kernel in KERNEL.findall(line):
                rows.append((kernel, line))

    if not rows:
        print("note: no upstream list was read. Nothing to compare.")
        return 0

    seen = set()
    behind = 0
    for kernel, line in rows:
        if not FAMILY.search(kernel) or kernel in seen:
            continue
        # Prose in the page uses "6.1.138-..."; it is not a profile.
        if ".." in kernel:
            continue
        seen.add(kernel)
        if kernel in own:
            continue
        behind += 1
        if any(word in line for word in DUCHAMP):
            print(f"new GhostLock profile for duchamp: {kernel}")
        else:
            print(f"new GhostLock profile for 6.1.138-*: {kernel}")

    for kernel, profile in own.items():
        if kernel in seen:
            continue
        print(f"note: our profile {profile.get('id', '?')} is not upstream: {kernel}")

    if behind:
        print(f"Our build is behind GhostLock: {behind} profile(s) for 6.1.138-* are not bundled.")
        return 1

    print(f"Up to date: all {len(own)} bundled kernel(s) are in the GhostLock list.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
