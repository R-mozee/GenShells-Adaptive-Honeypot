#!/usr/bin/env python3
"""Counts-only diagnostics for choosing the round-2 labeling sample. Prints no command text.

Usage:
  python analysis/sequence_diagnostics.py LOG.jsonl [--exclude exclude_tokens.txt]
         [--exclude-key labeling/labeling_key.csv] [--first-seen-after EPOCH]

It looks at the same set of "new" command sequences the round-2 sampler would draw from (own sessions removed,
sequences already labeled in round 1 removed, only sequences first seen after the cutoff) and prints:
  1. how many new sequences and sessions there are, by channel type;
  2. for each keyword of the rare-tactic candidate filter, how many new sequences contain it, by channel type
     (a keyword that matches almost everything cannot pick out rare tactics);
  3. how many distinct TEMPLATES remain when random-looking tokens are masked, and how much of the traffic the
     biggest templates cover (two masking rules).
"""
import argparse
import csv
import hashlib
import json
import os
import re
from collections import Counter, defaultdict

OWN_USERS = {"veeratest"}
KEYWORDS = {
    "download tools (wget curl tftp ftpget)": r"wget|curl|tftp|ftpget",
    "chmod": r"chmod",
    "authorized_keys": r"authorized_keys",
    "crontab": r"crontab",
    "user changes (useradd adduser chpasswd)": r"useradd|adduser|chpasswd",
    "passwd": r"passwd",
    "history or HISTFILE": r"histfile|history",
    "/var/log": r"/var/log",
    "chattr": r"chattr",
    "base64": r"base64",
    "rm -rf": r"rm -rf",
    "mkfs or dd if": r"mkfs|dd if",
    "shutdown or reboot": r"shutdown|reboot",
    "nohup": r"nohup",
    "path run (./)": r"\./",
    "python or perl": r"python|perl",
    "the word sh or bash": r"\bsh\b|\bbash\b",
}
MASKS = {
    "mask 1: tokens of 8+ letters/digits": [(re.compile(r"[A-Za-z0-9]{8,}"), "<R>")],
    "mask 2: mask 1 and every number": [(re.compile(r"[A-Za-z0-9]{8,}"), "<R>"), (re.compile(r"\d+"), "<N>")],
}


def signature(rec):
    cmds = [(c.get("normalized") or c.get("raw") or "").strip() for c in rec.get("commands", [])]
    if rec.get("channel_type") == "exec" and (rec.get("exec_command") or "").strip():
        cmds = [rec["exec_command"].strip()]
    return tuple(c for c in cmds if c)


def sig_hash(sig):
    return hashlib.sha1(repr(sig).encode()).hexdigest()[:12]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--exclude", default=None)
    ap.add_argument("--exclude-key", default=None)
    ap.add_argument("--first-seen-after", type=float, default=None)
    args = ap.parse_args()

    own = set()
    if args.exclude and os.path.exists(args.exclude):
        with open(args.exclude) as fh:
            own = {l.strip() for l in fh if l.strip() and not l.startswith("#")}
    done = set()
    if args.exclude_key:
        with open(args.exclude_key, encoding="utf-8") as fh:
            done = {r["signature_sha1"] for r in csv.DictReader(fh)}

    groups = defaultdict(lambda: {"n": 0, "first": float("inf")})
    with open(args.log, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("username") in OWN_USERS or rec.get("ip_token") in own:
                continue
            sig = signature(rec)
            if not sig:
                continue
            g = groups[(rec["channel_type"], sig)]
            g["n"] += 1
            g["first"] = min(g["first"], rec.get("ts_start", float("inf")))
    new = {k: g for k, g in groups.items()
           if sig_hash(k[1]) not in done and (args.first_seen_after is None or g["first"] >= args.first_seen_after)}

    chans = sorted({k[0] for k in new})
    print("== 1. new sequences ==")
    for c in chans:
        seqs = [g for k, g in new.items() if k[0] == c]
        print("  %-6s sequences: %5d | sessions they cover: %5d" % (c, len(seqs), sum(g["n"] for g in seqs)))
    total = len(new)
    print("  total sequences: %d" % total)

    print("\n== 2. keyword matches among the new sequences (count of sequences) ==")
    print("  %-42s %s %7s" % ("keyword", "".join("%8s" % c for c in chans), "% of all"))
    for name, rx in KEYWORDS.items():
        pat = re.compile(rx, re.IGNORECASE)
        hit = Counter(k[0] for k in new if pat.search(" ".join(k[1])))
        print("  %-42s %s %6.1f%%" % (name, "".join("%8d" % hit[c] for c in chans),
                                      100.0 * sum(hit.values()) / max(total, 1)))

    print("\n== 3. templates after masking random-looking tokens ==")
    for mname, rules in MASKS.items():
        tpl_seq, tpl_sess = Counter(), Counter()
        for (c, sig), g in new.items():
            t = " ; ".join(sig)
            for rx, rep in rules:
                t = rx.sub(rep, t)
            tpl_seq[(c, t)] += 1
            tpl_sess[(c, t)] += g["n"]
        tot_seq, tot_sess = sum(tpl_seq.values()), sum(tpl_sess.values())
        ranked = [n for _, n in tpl_seq.most_common()]
        print("  %s" % mname)
        print("    distinct templates: %d (from %d sequences)" % (len(tpl_seq), tot_seq))
        for top in (1, 10, 100):
            print("    top %-3d templates cover %5.1f%% of sequences and %5.1f%% of sessions" % (
                top, 100.0 * sum(ranked[:top]) / max(tot_seq, 1),
                100.0 * sum(n for _, n in tpl_sess.most_common(top)) / max(tot_sess, 1)))
        for c in chans:
            print("    %-6s distinct templates: %d" % (c, sum(1 for k in tpl_seq if k[0] == c)))


if __name__ == "__main__":
    main()
