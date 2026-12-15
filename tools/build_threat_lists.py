#!/usr/bin/env python3
# ZeroWipe threat-list builder and verifier.
#
# Copyright (C) 2026 Tripartitus
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See LICENSE.
"""Fetch, validate, compress, sign and verify ZeroWipe's threat lists.

The three sources are fixed HTTPS URLs with no account and no API key.  The
signed manifest and gzip payloads are written to threat-lists/ in the public
source tree for raw.githubusercontent.com hosting.  The private Ed25519 key is
never read from or written to this repository; pass its PEM file through
--key-file or ZW_THREAT_SIGNING_KEY.

Run with --verify to check the committed assets without a private key.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "src" / "main" / "assets" / "threat_lists"
PUBLIC = ROOT / "threat-lists"

PUBLIC_KEY_HEX = "9ef8506ad5cad3ffcd3d15fc066b5d737600fe08bff33251ec568e8d9bc069a4"
KEY_ID = "zw-threat-1"
SCHEMA = 1
PAYLOAD_BASE = "https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/"
FIXED_HOSTS = {"hole.cert.pl", "raw.githubusercontent.com"}
SOURCE_HOSTS = {"hole.cert.pl", "raw.githubusercontent.com"}

LIMIT_COMPRESSED = 15 * 1024 * 1024
LIMIT_UNCOMPRESSED = 25 * 1024 * 1024
LIMIT_ENTRIES = 1_000_000

LISTS = [
    {
        "id": "cert_polska",
        "name": "CERT Polska",
        "reason": "phishing domain",
        "optional": False,
        "sourceUrl": "https://hole.cert.pl/domains/v2/domains.txt",
        "licence": "CERT Polska Warning List, NASK-PIB. Use for any purpose including commercial, without warranty. Attribution is not required.",
    },
    {
        "id": "scam_blocklist",
        "name": "Scam Blocklist",
        "reason": "scam domain",
        "optional": False,
        "sourceUrl": "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt",
        "licence": "MIT License, Copyright (c) 2019 durablenapkin",
    },
    {
        "id": "phishing_database",
        "name": "Phishing.Database",
        "reason": "phishing domain",
        "optional": True,
        "sourceUrl": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        "licence": "MIT License, Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, and contributors",
    },
]

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MAX_HOST_LEN = 253
SKIP_SUFFIXES = (
    ".local",
    ".localhost",
    ".test",
    ".invalid",
    ".example",
    ".arpa",
)
SKIP_HOSTS = {"localhost", "localhost.localdomain", "broadcasthost"}


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def normalise_host(raw: str) -> str | None:
    host = raw.strip().strip("\ufeff").strip()
    if not host:
        return None
    host = host.strip("[]").rstrip(".")
    if host.startswith("."):
        host = host[1:]
    if not host or len(host) > MAX_HOST_LEN:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    host = host.lower()
    if ":" in host or "/" in host or "@" in host or " " in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host in SKIP_HOSTS or any(host.endswith(suffix) for suffix in SKIP_SUFFIXES):
        return None
    labels = host.split(".")
    if len(labels) < 2:
        return None
    if any(not label or len(label) > 63 or not LABEL_RE.match(label) for label in labels):
        return None
    tld = labels[-1]
    if len(tld) < 2 or not tld[0].isalpha():
        return None
    if tld.startswith("xn--") and len(tld) < 6:
        return None
    return host


def is_ip(token: str) -> bool:
    token = token.strip("[]")
    if token in {"0.0.0.0", "127.0.0.1", "::1", "::"}:
        return True
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def parse_line(raw: str) -> str | None:
    line = raw.strip().removeprefix("\ufeff").strip()
    if not line:
        return None
    if line.startswith(("#", "!", "//", ";")):
        return None
    for marker in ("#", "!"):
        if marker in line:
            line = line.split(marker, 1)[0].strip()
    if not line:
        return None
    if line.startswith("||"):
        line = line[2:]
    if line.startswith("|"):
        line = line[1:]
    if line.startswith("*."):
        line = line[2:]
    if "$" in line:
        line = line.split("$", 1)[0]
    line = line.strip().rstrip("^|").strip()
    if not line:
        return None
    parts = line.split()
    if len(parts) >= 2:
        if is_ip(parts[0]):
            candidate = parts[1]
        else:
            return None
    elif len(parts) == 1:
        candidate = parts[0]
    else:
        return None
    # Strip a port from a host:port token, but never accept URL paths.
    if "/" in candidate:
        return None
    if candidate.count(":") == 1 and ":" in candidate:
        host_part, port_part = candidate.rsplit(":", 1)
        if port_part.isdigit():
            candidate = host_part
    return normalise_host(candidate)


def parse_domains(data: bytes) -> list[str]:
    text = data.decode("utf-8", errors="replace")
    found: set[str] = set()
    for raw in text.splitlines():
        domain = parse_line(raw)
        if domain is not None:
            found.add(domain)
    if not found:
        die("no valid domains parsed from input")
    return sorted(found)


def gzip_bytes(raw: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fixed_get(url: str) -> tuple[bytes, dict[str, str]]:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in SOURCE_HOSTS:
        die(f"source URL is not a fixed HTTPS source: {url}")
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ZeroWipe-threat-lists-builder/4.7",
            "Accept": "text/plain,*/*",
        },
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        final = urlparse(response.geturl())
        if final.scheme != "https" or final.hostname not in SOURCE_HOSTS:
            die(f"source redirected to a disallowed host: {response.geturl()}")
        if response.status != 200:
            die(f"HTTP {response.status} for {url}")
        data = response.read(LIMIT_UNCOMPRESSED + 1)
        if len(data) > LIMIT_UNCOMPRESSED:
            die(f"source exceeds the uncompressed size cap: {url}")
        last_modified = response.headers.get("Last-Modified")
        headers = {"Last-Modified": last_modified} if last_modified else {}
        return data, headers


def load_signing_key(args: argparse.Namespace) -> Path:
    value = args.key_file or os.environ.get("ZW_THREAT_SIGNING_KEY", "")
    if not value.strip():
        die("missing signing key: pass --key-file or set ZW_THREAT_SIGNING_KEY")
    if "-----BEGIN" in value:
        handle = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
        handle.write(value)
        handle.close()
        return Path(handle.name)
    path = Path(value).expanduser()
    if not path.is_file():
        die(f"signing key file not found: {path}")
    return path


def public_pem() -> bytes:
    der = bytes.fromhex("302a300506032b6570032100" + PUBLIC_KEY_HEX)
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n").encode("ascii")


def sign_ed25519(key_file: Path, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        msg = Path(tmp) / "payload.bin"
        sig = Path(tmp) / "signature.bin"
        msg.write_bytes(message)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(key_file),
                "-rawin",
                "-in",
                str(msg),
                "-out",
                str(sig),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            die(proc.stderr.strip() or "openssl signing failed")
        signature = sig.read_bytes()
        if len(signature) != 64:
            die("Ed25519 signature has the wrong length")
        verify_ed25519(public_pem(), message, signature)
        # Make sure the supplied private key belongs to the embedded public key.
        derived = subprocess.run(
            ["openssl", "pkey", "-in", str(key_file), "-pubout", "-outform", "DER"],
            capture_output=True,
        )
        if derived.returncode != 0:
            die("could not derive the public key from the signing key")
        if derived.stdout[-32:].hex() != PUBLIC_KEY_HEX:
            die("signing key does not match the embedded ZeroWipe threat-list public key")
        return signature


def verify_ed25519(pem: bytes, message: bytes, signature: bytes) -> None:
    if len(signature) != 64:
        die("Ed25519 signature has the wrong length")
    with tempfile.TemporaryDirectory() as tmp:
        pub = Path(tmp) / "public.pem"
        msg = Path(tmp) / "payload.bin"
        sig = Path(tmp) / "signature.bin"
        pub.write_bytes(pem)
        msg.write_bytes(message)
        sig.write_bytes(signature)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub),
                "-rawin",
                "-in",
                str(msg),
                "-sigfile",
                str(sig),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            die("Ed25519 signature verification failed")


def envelope(payload: dict, key_file: Path | None) -> dict:
    payload_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if key_file is not None:
        signature = sign_ed25519(key_file, payload_bytes)
    else:
        signature = b""
    return {
        "format": 1,
        "keyId": KEY_ID,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def payload_from_envelope(doc: dict, verify: bool = True) -> dict:
    if doc.get("format") != 1:
        die("unsupported manifest envelope format")
    if doc.get("keyId") != KEY_ID:
        die("unexpected manifest key id")
    try:
        payload_bytes = base64.b64decode(doc["payload"], validate=True)
        signature = base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        die(f"manifest encoding is invalid: {exc}")
    if not payload_bytes or len(payload_bytes) > 1_000_000:
        die("manifest payload size is outside the cap")
    if verify:
        verify_ed25519(public_pem(), payload_bytes, signature)
    try:
        return json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        die(f"manifest payload is not valid JSON: {exc}")


def build_meta(definition: dict, raw: bytes, gz: bytes, date: str, include_url: bool) -> dict:
    meta = {
        "id": definition["id"],
        "name": definition["name"],
        "reason": definition["reason"],
        "date": date,
        "sourceUrl": definition["sourceUrl"],
        "compressedBytes": len(gz),
        "uncompressedBytes": len(raw),
        "entries": raw.count(b"\n"),
        "sha256": sha256_hex(gz),
        "licence": definition["licence"],
    }
    if include_url:
        meta["url"] = PAYLOAD_BASE + definition["id"] + ".txt.gz"
    return meta


def validate_meta_shape(meta: dict, definition: dict, expect_url: bool) -> None:
    required = (
        "id",
        "name",
        "reason",
        "date",
        "sourceUrl",
        "compressedBytes",
        "uncompressedBytes",
        "entries",
        "sha256",
        "licence",
    )
    for key in required:
        if key not in meta:
            die(f"manifest list is missing {key}: {meta.get('id', '?')}")
    if meta["id"] != definition["id"]:
        die(f"unexpected list id: {meta['id']}")
    if meta["name"] != definition["name"] or meta["reason"] != definition["reason"]:
        die(f"list name or reason changed: {meta['id']}")
    if not isinstance(meta["entries"], int) or not (1 <= meta["entries"] <= LIMIT_ENTRIES):
        die(f"entry count is outside the cap: {meta['id']}")
    if not isinstance(meta["compressedBytes"], int) or meta["compressedBytes"] <= 0:
        die(f"bad compressed size: {meta['id']}")
    if not isinstance(meta["uncompressedBytes"], int) or meta["uncompressedBytes"] <= 0:
        die(f"bad uncompressed size: {meta['id']}")
    if not isinstance(meta["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", meta["sha256"]):
        die(f"bad SHA-256: {meta['id']}")
    if expect_url:
        expected = PAYLOAD_BASE + meta["id"] + ".txt.gz"
        if meta.get("url") != expected:
            die(f"payload URL is not the fixed HTTPS URL: {meta['id']}")
    elif "url" in meta:
        die(f"bundled metadata must not include a payload URL: {meta['id']}")


def write_bundled(metas: list[dict], version: int, generated_at: str, bundled_date: str) -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema": SCHEMA,
        "version": version,
        "generatedAt": generated_at,
        "bundledDate": bundled_date,
        "lists": metas,
    }
    (ASSETS / "bundled.json").write_text(
        json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def fetch_and_build(args: argparse.Namespace) -> None:
    key_file = load_signing_key(args)
    now = datetime.now(timezone.utc)
    date = args.date or now.strftime("%Y-%m-%d")
    stamp = date.replace("-", "")
    existing_version = 0
    manifest_path = PUBLIC / "manifest.json"
    if manifest_path.is_file():
        try:
            existing = payload_from_envelope(json.loads(manifest_path.read_text()), verify=False)
            existing_version = int(existing.get("version", 0))
        except SystemExit:
            existing_version = 0
    base_version = int(stamp) * 100
    version = args.version or max(base_version + 1, existing_version + 1)
    if version <= existing_version:
        die(f"new version {version} is not newer than existing {existing_version}")

    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    PUBLIC.mkdir(parents=True, exist_ok=True)
    ASSETS.mkdir(parents=True, exist_ok=True)
    metas: list[dict] = []
    bundled_metas: list[dict] = []
    for definition in LISTS:
        print(f"fetching {definition['name']}: {definition['sourceUrl']}")
        source, _headers = fixed_get(definition["sourceUrl"])
        domains = parse_domains(source)
        raw = ("\n".join(domains) + "\n").encode("ascii")
        if len(raw) > LIMIT_UNCOMPRESSED:
            die(f"uncompressed list exceeds cap: {definition['id']}")
        if len(domains) > LIMIT_ENTRIES:
            die(f"entry count exceeds cap: {definition['id']}")
        gz = gzip_bytes(raw)
        if len(gz) > LIMIT_COMPRESSED:
            die(f"compressed list exceeds cap: {definition['id']}")
        meta = build_meta(definition, raw, gz, date, include_url=True)
        validate_meta_shape(meta, definition, expect_url=True)
        metas.append(meta)
        if not definition["optional"]:
            bundled_meta = dict(meta)
            bundled_meta.pop("url", None)
            validate_meta_shape(bundled_meta, definition, expect_url=False)
            bundled_metas.append(bundled_meta)
            (ASSETS / (definition["id"] + ".txt.gz.bin")).write_bytes(gz)
        (PUBLIC / (definition["id"] + ".txt.gz")).write_bytes(gz)
        print(
            f"  {len(domains):,} entries, {len(source):,} source bytes, "
            f"{len(gz):,} gzip bytes, sha256 {meta['sha256']}"
        )

    bundled_doc = {
        "schema": SCHEMA,
        "version": version,
        "generatedAt": generated_at,
        "bundledDate": date,
        "lists": bundled_metas,
    }
    ASSETS.mkdir(parents=True, exist_ok=True)
    (ASSETS / "bundled.json").write_text(
        json.dumps(bundled_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    payload = {
        "schema": SCHEMA,
        "version": version,
        "generatedAt": generated_at,
        "lists": metas,
    }
    signed = envelope(payload, key_file)
    (PUBLIC / "manifest.json").write_text(
        json.dumps(signed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (PUBLIC / "public_key.txt").write_text(PUBLIC_KEY_HEX + "\n", encoding="utf-8")
    verify_all()
    print(f"wrote threat-list version {version} (date {date})")


def materialize_payloads() -> None:
    """Fetch and compress fixed sources without signing or touching the manifest.

    This is used to bootstrap payload files in CI from an already signed
    manifest.  Existing manifest/bundled metadata is left untouched; run
    --verify afterwards to check that the generated bytes match it.
    """
    PUBLIC.mkdir(parents=True, exist_ok=True)
    ASSETS.mkdir(parents=True, exist_ok=True)
    for definition in LISTS:
        print(f"fetching {definition['name']}: {definition['sourceUrl']}")
        source, _headers = fixed_get(definition["sourceUrl"])
        domains = parse_domains(source)
        raw = ("\n".join(domains) + "\n").encode("ascii")
        if len(raw) > LIMIT_UNCOMPRESSED:
            die(f"uncompressed list exceeds cap: {definition['id']}")
        if len(domains) > LIMIT_ENTRIES:
            die(f"entry count exceeds cap: {definition['id']}")
        gz = gzip_bytes(raw)
        if len(gz) > LIMIT_COMPRESSED:
            die(f"compressed list exceeds cap: {definition['id']}")
        (PUBLIC / (definition["id"] + ".txt.gz")).write_bytes(gz)
        if not definition["optional"]:
            (ASSETS / (definition["id"] + ".txt.gz.bin")).write_bytes(gz)
        print(
            f"  {len(domains):,} entries, {len(gz):,} gzip bytes, "
            f"sha256 {sha256_hex(gz)}"
        )


def verify_meta_payload(meta: dict, definition: dict, path: Path, expect_url: bool) -> None:
    validate_meta_shape(meta, definition, expect_url)
    if not path.is_file():
        die(f"missing payload: {path}")
    gz = path.read_bytes()
    if len(gz) > LIMIT_COMPRESSED:
        die(f"compressed payload exceeds cap: {meta['id']}")
    if len(gz) != meta["compressedBytes"]:
        die(f"compressed byte count mismatch: {meta['id']}")
    if sha256_hex(gz) != meta["sha256"]:
        die(f"SHA-256 mismatch: {meta['id']}")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gz)) as stream:
            raw = stream.read(LIMIT_UNCOMPRESSED + 1)
    except Exception as exc:
        die(f"invalid gzip payload for {meta['id']}: {exc}")
    if len(raw) > LIMIT_UNCOMPRESSED:
        die(f"uncompressed payload exceeds cap: {meta['id']}")
    if len(raw) != meta["uncompressedBytes"]:
        die(f"uncompressed byte count mismatch: {meta['id']}")
    lines = raw.decode("utf-8").splitlines()
    if len(lines) != meta["entries"]:
        die(f"entry count mismatch: {meta['id']}")
    if len(lines) > LIMIT_ENTRIES or not lines:
        die(f"entry count outside cap: {meta['id']}")
    if any(parse_line(line) is None for line in lines):
        die(f"payload contains an invalid domain line: {meta['id']}")
    if sorted(lines) != lines or len(set(lines)) != len(lines):
        die(f"payload is not sorted and unique: {meta['id']}")


def verify_all() -> None:
    defs = {item["id"]: item for item in LISTS}
    bundled_path = ASSETS / "bundled.json"
    manifest_path = PUBLIC / "manifest.json"
    if not bundled_path.is_file() or not manifest_path.is_file():
        die("missing bundled.json or manifest.json")
    bundled = json.loads(bundled_path.read_text(encoding="utf-8"))
    if bundled.get("schema") != SCHEMA:
        die("bad bundled schema")
    if int(bundled.get("version", 0)) <= 0:
        die("bad bundled version")
    bundled_ids = {meta.get("id") for meta in bundled.get("lists", [])}
    expected_bundled = {item["id"] for item in LISTS if not item["optional"]}
    if bundled_ids != expected_bundled:
        die("bundled.json must contain CERT Polska and Scam Blocklist only")
    for meta in bundled["lists"]:
        definition = defs[meta["id"]]
        verify_meta_payload(
            meta, definition, ASSETS / (meta["id"] + ".txt.gz.bin"), expect_url=False
        )
    envelope_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = payload_from_envelope(envelope_doc, verify=True)
    if payload.get("schema") != SCHEMA:
        die("bad manifest schema")
    version = int(payload.get("version", 0))
    if version < int(bundled["version"]):
        die("manifest version is older than the bundled version")
    if not isinstance(payload.get("lists"), list):
        die("manifest lists are missing")
    by_id = {meta.get("id"): meta for meta in payload["lists"]}
    for definition in LISTS:
        meta = by_id.get(definition["id"])
        if meta is None:
            die(f"manifest is missing {definition['id']}")
        verify_meta_payload(
            meta, definition, PUBLIC / (definition["id"] + ".txt.gz"), expect_url=True
        )
    public_key_file = PUBLIC / "public_key.txt"
    if public_key_file.is_file():
        if public_key_file.read_text(encoding="utf-8").strip() != PUBLIC_KEY_HEX:
            die("public_key.txt does not match the embedded public key")
    print(
        f"verified threat-list manifest version {version} and "
        f"{sum(int(m['entries']) for m in payload['lists']):,} entries"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="verify committed assets only")
    parser.add_argument(
        "--materialize-payloads",
        action="store_true",
        help="fetch and compress fixed sources without signing or editing the manifest",
    )
    parser.add_argument("--key-file", help="Ed25519 private key PEM (never commit it)")
    parser.add_argument("--date", help="list date YYYY-MM-DD (default: UTC today)")
    parser.add_argument("--version", type=int, help="manifest version (must increase)")
    args = parser.parse_args()
    if args.verify:
        verify_all()
    elif args.materialize_payloads:
        materialize_payloads()
    else:
        fetch_and_build(args)


if __name__ == "__main__":
    main()
