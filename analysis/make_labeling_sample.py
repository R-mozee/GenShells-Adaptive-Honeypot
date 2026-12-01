#!/usr/bin/env python3
"""Draw a blinded labeling sample from a GenShells session log.

Usage:
  python analysis/make_labeling_sample.py LOG.jsonl OUTDIR [--n 100] [--seed 42] [--exclude exclude_tokens.txt]

Writes to OUTDIR:
  labeling_sheet_A.csv, labeling_sheet_B.csv   one per annotator (same rows, blank label columns)
  labeling_key.csv                             maps sheet id -> session ids (do NOT give to annotators)

Sessions with identical command sequences are grouped, so each distinct behaviour is labeled once and the
label is later applied to every session in its group. The sample is stratified by channel type (exec/shell)
and draws groups uniformly, so one noisy scanner cannot fill the sheet.

Safety: URLs are defanged (http -> hxxp) and any cell starting with = + - @ gets a leading apostrophe, so
opening the CSV in a spreadsheet cannot follow a link or run a formula. Never run anything from the sheet.
Keep OUTDIR out of git: commands can contain credentials and URLs.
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
TACTICS = "Discovery; Execution; Persistence; Defense Evasion; Impact; Harmless/Other"


def signature(rec):
    """The command sequence of a session, as a tuple of stripped, non-empty strings."""
    cmds = [(c.get("normalized") or c.get("raw") or "").strip() for c in rec.get("commands", [])]
    if rec.get("channel_type") == "exec" and (rec.get("exec_command") or "").strip():
        cmds = [rec["exec_command"].strip()]
    return tuple(c for c in cmds if c)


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
    args = ap.parse_args()

    own_tokens = set()
    if args.exclude and os.path.exists(args.exclude):
        with open(args.exclude) as fh:
            own_tokens = {l.strip() for l in fh if l.strip() and not l.startswith("#")}

    groups = defaultdict(lambda: {"sessions": [], "ips": set()})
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

    rng = random.Random(args.seed)
    by_type = defaultdict(list)
    for (ctype, sig), g in groups.items():
        by_type[ctype].append((ctype, sig, g))
    types = sorted(by_type)
    chosen, rest = [], []
    per = args.n // max(len(types), 1)
    for t in types:
        items = sorted(by_type[t], key=lambda x: hashlib.sha1(repr(x[1]).encode()).hexdigest())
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
        key.append([sid, ctype, hashlib.sha1(repr(sig).encode()).hexdigest()[:12],
                    len(g["sessions"]), len(g["ips"]), ";".join(g["sessions"])])

    for who in ("A", "B"):
        with open(os.path.join(args.outdir, "labeling_sheet_%s.csv" % who), "w",
                  newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(head + ["labels_" + who, "notes_" + who])
            for r in rows:
                w.writerow(r + ["", ""])
    with open(os.path.join(args.outdir, "labeling_key.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "channel_type", "signature_sha1", "n_sessions", "n_ips", "session_ids"])
        w.writerows(key)

    covered = sum(len(g["sessions"]) for _, _, g in chosen)
    print("sessions used: %d | skipped own: %d | skipped zero-command: %d" % (used, skipped_own, skipped_empty))
    print("distinct command sequences: %d | in the sample: %d (covering %d sessions)"
          % (len(groups), len(chosen), covered))
    for t in types:
        print("  %s: %d distinct sequences in the log, %d in the sample"
              % (t, len(by_type[t]), sum(1 for c in chosen if c[0] == t)))
    print("Label each row with one or more tactics, separated by ';': " + TACTICS)


if __name__ == "__main__":
    main()
