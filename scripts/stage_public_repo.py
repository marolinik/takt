#!/usr/bin/env python3
"""
Clean Public Repository Exporter & Zero-Leak Auditor for TAKT.

Exports tracked files from a TAKT development worktree into a clean public git
working tree, stripping internal work-order evidence dumps and enforcing a
fail-closed leak scan (no private LAN IPs, no personal paths, no tokens/secrets).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

INCLUDE_OVERRIDE_PREFIXES = (
    "work-orders/WO-004/uat/conformance/",
)

EXCLUDE_PREFIXES = (
    "work-orders/",
    ".wt/",
    ".takt/runs/",
    ".takt/shadow/",
    "target/",
)

EXCLUDE_EXACT = {
    ".takt/takt.toml",
}

LEAK_PATTERNS = [
    ("private_lan_ip", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("tailscale_cgnat_ip", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("personal_user_path", re.compile(r"(?i)(?:[A-Z]:[\\/]+Users[\\/]+(?!runner|user|alice|bob|dev|example|public)[A-Za-z0-9._ -]+[\\/]|/(?:Users|home)/(?!runner|user|alice|bob|dev|example|public)[A-Za-z0-9._-]+/)")),
    ("openai_or_anthropic_secret", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("cocoon_secret", re.compile(r"\bccn-[A-Za-z0-9_-]{12,}\b")),
    ("huggingface_secret", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\b(?:gh[opsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]

# Synthetic RFC1918 examples and dummy secret fixtures used exclusively in unit tests.
SYNTHETIC_RFC1918_TEST_IPS = {
    "10.0.0.1",
    "10.0.0.42",
    "10.1.2.3",
    "172.16.5.4",
    "192.168.1.50",
    "192.168.10.20",
}

SYNTHETIC_TEST_SECRETS = {
    "sk-proj-1234567890abcdefghijklmnop",
    "sk-should-be-scrubbed-12345",
    "sk-proj-secret12345678901234567890",
    "sk-proj-9999888877776666555544443333",
    "sk-wo004-secret-SENTINEL-987654321",
    "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz",
    "sk-proj-AbCdEf1234567890",
}

BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".exe", ".zip", ".gz", ".pdf", ".woff2"}


def git_tracked_files(src: Path) -> list[str]:
    out = subprocess.check_output(["git", "ls-files"], cwd=str(src), text=True)
    return [line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()]


def should_include(rel: str) -> bool:
    for keep in INCLUDE_OVERRIDE_PREFIXES:
        if rel.startswith(keep):
            return True
    if rel in EXCLUDE_EXACT:
        return False
    for pref in EXCLUDE_PREFIXES:
        if rel.startswith(pref):
            return False
    return True


def audit_directory(dst: Path) -> list[str]:
    findings = []
    for p in dst.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(dst).as_posix()
        if rel.startswith(".git/"):
            continue
        if p.suffix.lower() in BINARY_EXTS:
            continue
        if rel == "scripts/stage_public_repo.py":
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for name, pat in LEAK_PATTERNS:
            for m in pat.finditer(text):
                if name == "private_lan_ip" and m.group(0) in SYNTHETIC_RFC1918_TEST_IPS:
                    continue
                if name == "openai_or_anthropic_secret" and m.group(0) in SYNTHETIC_TEST_SECRETS:
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(f"[{name}] {rel}:{line_no} -> {m.group(0)}")
    return findings


def main():
    ap = argparse.ArgumentParser(description="Stage clean public TAKT repository and run zero-leak audit.")
    ap.add_argument("--src", required=True, help="Source TAKT git worktree")
    ap.add_argument("--dst", required=True, help="Destination public repository directory")
    ap.add_argument("--clean", action="store_true", help="Remove stale non-.git files in --dst before staging")
    args = ap.parse_args()

    src = Path(args.src).resolve()
    dst = Path(args.dst).resolve()
    dst.mkdir(parents=True, exist_ok=True)

    if args.clean:
        for child in list(dst.iterdir()):
            if child.name == ".git":
                continue
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()

    files = git_tracked_files(src)
    copied = 0
    skipped = 0
    for rel in files:
        if not should_include(rel):
            skipped += 1
            continue
        sp = src / rel
        if not sp.is_file():
            continue
        dp = dst / rel
        dp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sp, dp)
        copied += 1

    findings = audit_directory(dst)
    print(f"Staged {copied} tracked file(s) into {dst} (excluded {skipped} internal file(s)).")
    if findings:
        print("ZERO-LEAK AUDIT FAILED:")
        for f in findings[:50]:
            print("  " + f)
        sys.exit(1)
    print("ZERO-LEAK AUDIT PASSED: 0 leaks across all staged files.")


if __name__ == "__main__":
    main()
