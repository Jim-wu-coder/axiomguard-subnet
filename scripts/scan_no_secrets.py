#!/usr/bin/env python3
"""Zero-Secret Scanner for Working Tree & Full Git Object History.

Blocks accidental commits of Bittensor coldkeys, hotkeys, BIP39 mnemonics,
Substrate secret seeds, or .env files. Exits non-zero on ANY finding.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

BANNED_FILENAME_RE = re.compile(
    r"(^|/)(coldkey(pub\.txt)?|hotkey(pub\.txt)?|\.env(\..*)?|.*keyfile.*|.*\.mnemonic|.*\.seed|.*\.pem|.*\.key)$",
    re.IGNORECASE,
)

SECRET_JSON_KEY_RE = re.compile(
    r'"(secretPhrase|secretSeed|privateKey|secretKey|mnemonic|seed_phrase)"\s*:',
    re.IGNORECASE,
)

# 0x + 64 hex Substrate seed/private key (excluding explicit on-chain public block/tx hashes)
HEX_SEED_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")
PUBLIC_HASH_ALLOW_RE = re.compile(r"(block_hash|extrinsic_hash|tx_hash|commit_hash)", re.IGNORECASE)

# Curated high-signal BIP39 mnemonic word subset for detecting 12/24-word seed phrases
BIP39_SAMPLE = frozenset({
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken", "bronze",
    "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business", "busy",
    "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call",
    "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch", "category",
    "cattle", "caught", "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "zoo", "zone", "zero", "zebra", "young", "youth", "yellow", "year", "yard", "wrong", "write",
})

MNEMONIC_CANDIDATE_RE = re.compile(r"\b([a-z]{3,8}(?:\s+[a-z]{3,8}){11,23})\b")


def scan_text(source_label: str, content: str, *, skip_self: bool = False) -> list[dict[str, str]]:
    if skip_self:
        return []
    findings: list[dict[str, str]] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        if SECRET_JSON_KEY_RE.search(line):
            findings.append({
                "source": source_label,
                "line": str(lineno),
                "rule": "secret_json_key",
                "detail": "Detected private key / mnemonic JSON field",
            })
        if HEX_SEED_RE.search(line) and not PUBLIC_HASH_ALLOW_RE.search(line):
            findings.append({
                "source": source_label,
                "line": str(lineno),
                "rule": "hex_64_seed",
                "detail": "Detected 0x 64-hex potential Substrate seed/private key",
            })
        # Check quoted/raw 12-to-24 lowercase word sequences that look like BIP39 mnemonics
        for m in MNEMONIC_CANDIDATE_RE.finditer(line):
            words = m.group(1).split()
            if len(words) in (12, 15, 18, 21, 24):
                hits = sum(1 for w in words if w in BIP39_SAMPLE)
                if hits >= max(8, int(len(words) * 0.65)):
                    findings.append({
                        "source": source_label,
                        "line": str(lineno),
                        "rule": "bip39_mnemonic_pattern",
                        "detail": f"Detected {len(words)}-word BIP39 mnemonic-like sequence",
                    })
    return findings


def scan_repo(repo_root: Path, scan_git_history: bool) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".venv", "node_modules"}

    # 1. Scan working tree
    for path in sorted(repo_root.rglob("*")):
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.is_dir():
            continue
        rel = path.relative_to(repo_root).as_posix()
        if BANNED_FILENAME_RE.search(rel):
            findings.append({
                "source": f"worktree:{rel}",
                "line": "0",
                "rule": "banned_filename",
                "detail": f"Banned secret/wallet filename in working tree: {rel}",
            })
            continue
        is_self = rel == "scripts/scan_no_secrets.py"
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        findings.extend(scan_text(f"worktree:{rel}", text, skip_self=is_self))

    # 2. Scan full git history objects (if git repo has commits)
    if scan_git_history and (repo_root / ".git").exists():
        rev = subprocess.run(
            ["git", "rev-list", "--all", "--objects"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if rev.returncode == 0:
            for row in rev.stdout.splitlines():
                parts = row.split(maxsplit=1)
                if len(parts) < 2:
                    continue
                obj_sha, obj_path = parts[0], parts[1]
                if BANNED_FILENAME_RE.search(obj_path):
                    findings.append({
                        "source": f"git:{obj_sha[:10]}:{obj_path}",
                        "line": "0",
                        "rule": "banned_git_object_path",
                        "detail": f"Banned secret/wallet path in git history: {obj_path}",
                    })
                    continue
                if obj_path == "scripts/scan_no_secrets.py":
                    continue
                obj_type = subprocess.run(
                    ["git", "cat-file", "-t", obj_sha],
                    cwd=repo_root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if obj_type.stdout.strip() != "blob":
                    continue
                blob = subprocess.run(
                    ["git", "cat-file", "-p", obj_sha],
                    cwd=repo_root,
                    capture_output=True,
                    check=False,
                )
                try:
                    blob_text = blob.stdout.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                findings.extend(scan_text(f"git:{obj_sha[:10]}:{obj_path}", blob_text))

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan repository working tree and git history for secrets.")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--scan-git-history", action="store_true", help="Also scan all git rev-list --all --objects.")
    args = parser.parse_args()

    findings = scan_repo(args.repo.resolve(), scan_git_history=args.scan_git_history)
    result = {
        "ok": len(findings) == 0,
        "repo": str(args.repo.resolve()),
        "scan_git_history": args.scan_git_history,
        "finding_count": len(findings),
        "findings": findings,
    }
    print(json.dumps(result, indent=2))
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
