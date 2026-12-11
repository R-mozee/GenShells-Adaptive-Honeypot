#!/usr/bin/env python3
"""Draw a blinded labeling sample from a GenShells session log (round-2 version).

Usage:
  python analysis/make_labeling_sample_v2.py LOG.jsonl OUTDIR [--n 100] [--seed 42] [--exclude exclude_tokens.txt]
         [--exclude-key labeling/labeling_key.csv] [--first-seen-after EPOCH] [--candidates 40]

Same outputs and safety measures as make_labeling_sample.py (round 1):
  OUTDIR/labeling_sheet_A.csv, labeling_sheet_B.csv   one per annotator (same rows, blank label columns)
  OUTDIR/labeling_key.csv                             maps sheet id -> session ids (NEVER give to annotators)

New options for round 2 (with none of them set, the sample is identical to round 1):
  --exclude-key PATH       skip every command sequence already listed in an earlier key file, so no sequence is
                           labeled twice;
  --first-seen-after EPOCH keep only sequences whose first session started at or after this time (epoch seconds);
  --candidates N           reserve up to N rows for "rare-tactic candidates": sequences whose text contains a
                           keyword that often goes with Execution, Persistence, Defense Evasion or Impact
                           (download tools, chmod, authorized_keys, crontab, history clearing, destructive
                           commands, ...). This is only a way to make rare tactics appear in the sample. It is
                           not a label: annotators never see it, and the key file records it in a `candidate`
                           column so sampling bias can be reported.

Safety: URLs are defanged (http -> hxxp) and any cell starting with = + - @ gets a leading apostrophe, so opening
the CSV in a spreadsheet cannot follow a link or run a formula. Never run anything from the sheet. Keep OUTDIR out
of git: commands can contain credentials and URLs.
"""
import argparse
import csv
import hashlib
import json
import os
import random
import re
from collections import defaultdict

OWN_USERS = {"veeratest"}
TACTICS = "Discovery; Execution; Persistence; Defense Evasion; Impact; Harmless/Other; Shell probe (guide v2)"
CANDIDATE = re.compile(
    r"wget|curl|tftp|ftpget|chmod|authorized_keys|crontab|useradd|adduser|chpasswd|passwd|histfile|history"
    r"|/var/log|chattr|base64|rm -rf|mkfs|dd if|shutdown|reboot|nohup|\./|python|perl|\bsh\b|\bbash\b",
    re.IGNORECASE)


def signature(rec):
    """The command sequence of a session, as a tuple of stripped, non-empty strings."""
    cmds = [(c.get("normalized") or c.get("raw") or "").strip() for c in rec.get("commands", [])]
    if rec.get("channel_type") == "exec" and (rec.get("exec_command") or "").strip():
        cmds = [rec["exec_command"].strip()]
    return tuple(c for c in cmds if c)


def sig_hash(sig):
    return hashlib.sha1(repr(sig).encode()).hexdigest()[:12]


def safe(text, limit=800):
    text = re.sub(r"(?i)\bhttp(s?)://", lambda m: "hxxp" + m.group(1) + "://", text)
    if len(text) > limit:
        text = text[:limit] + " ...[+%d chars]" % (len(text) - limit)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("outdir")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--exclude", default=None, help="file with own ip_tokens, one per line")
    ap.add_argument("--exclude-key", default=None, help="earlier labeling_key.csv whose sequences are skipped")
    ap.add_argument("--first-seen-after", type=float, default=None)
    ap.add_argument("--candidates", type=int, default=0)
    args = ap.parse_args()

    own_tokens = set()
    if args.exclude and os.path.exists(args.exclude):
        with open(args.exclude) as fh:
            own_tokens = {l.strip() for l in fh if l.strip() and not l.startswith("#")}
    done = set()
    if args.exclude_key:
        with open(args.exclude_key, encoding="utf-8") as fh:
            done = {r["signature_sha1"] for r in csv.DictReader(fh)}

    groups = defaultdict(lambda: {"sessions": [], "ips": set(), "first": float("inf")})
    used = skipped_own = skipped_empty = 0
    with open(args.log, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("username") in OWN_USERS or rec.get("ip_token") in own_tokens:
                skipped_own += 1
                continue
            sig = signature(rec)
            if not sig:
                skipped_empty += 1
                continue
            used += 1
            g = groups[(rec["channel_type"], sig)]
            g["sessions"].append(rec["session_id"])
            g["ips"].add(rec["ip_token"])
            g["first"] = min(g["first"], rec.get("ts_start", float("inf")))

    n_before = len(groups)
    groups = {k: g for k, g in groups.items()
              if sig_hash(k[1]) not in done
              and (args.first_seen_after is None or g["first"] >= args.first_seen_after)}
    print("distinct sequences: %d | after exclusions: %d" % (n_before, len(groups)))

    rng = random.Random(args.seed)
    by_type = defaultdict(list)
    for (ctype, sig), g in groups.items():
        by_type[ctype].append((ctype, sig, g))

    chosen = []
    cand_hashes = set()
    if args.candidates > 0:
        cands = [x for items in by_type.values() for x in items if CANDIDATE.search(" ".join(x[1]))]
        cands.sort(key=lambda x: sig_hash(x[1]))
        rng.shuffle(cands)
        picked = cands[: min(args.candidates, args.n)]
        chosen += picked
        cand_hashes = {sig_hash(x[1]) for x in picked}
        for t in list(by_type):
            by_type[t] = [x for x in by_type[t] if sig_hash(x[1]) not in cand_hashes]
        print("rare-tactic candidates available: %d | reserved: %d" % (len(cands), len(picked)))

    types = sorted(by_type)
    rest = []
    per = max(args.n - len(chosen), 0) // max(len(types), 1)
    for t in types:
        items = sorted(by_type[t], key=lambda x: sig_hash(x[1]))
        rng.shuffle(items)
        chosen += items[:per]
        rest += items[per:]
    rng.shuffle(rest)
    chosen += rest[: max(args.n - len(chosen), 0)]   # top up if one type had too few groups
    rng.shuffle(chosen)

    os.makedirs(args.outdir, exist_ok=True)
    head = ["id", "channel_type", "n_sessions", "n_ips", "n_commands", "commands"]
    rows, key = [], []
    for i, (ctype, sig, g) in enumerate(chosen, 1):
        sid = "L%03d" % i
        rows.append([sid, ctype, len(g["sessions"]), len(g["ips"]), len(sig), safe(" \u23ce ".join(sig))])
        key.append([sid, ctype, sig_hash(sig), len(g["sessions"]), len(g["ips"]),
                    ";".join(g["sessions"]), int(sig_hash(sig) in cand_hashes)])

    for who in ("A", "B"):
        with open(os.path.join(args.outdir, "labeling_sheet_%s.csv" % who), "w",
                  newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(head + ["labels_" + who, "notes_" + who])
            for r in rows:
                w.writerow(r + ["", ""])
    with open(os.path.join(args.outdir, "labeling_key.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "channel_type", "signature_sha1", "n_sessions", "n_ips", "session_ids", "candidate"])
        w.writerows(key)

    covered = sum(len(g["sessions"]) for _, _, g in chosen)
    print("sessions used: %d | skipped own: %d | skipped zero-command: %d" % (used, skipped_own, skipped_empty))
    print("distinct sequences in the sample: %d (covering %d sessions) | candidates in the sample: %d"
          % (len(chosen), covered, sum(k[-1] for k in key)))
    for t in sorted({c[0] for c in chosen}):
        print("  %s: %d in the sample" % (t, sum(1 for c in chosen if c[0] == t)))
    print("Label each row with one or more tactics, separated by ';': " + TACTICS)


if __name__ == "__main__":
    main()
