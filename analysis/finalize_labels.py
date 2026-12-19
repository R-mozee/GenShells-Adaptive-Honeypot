#!/usr/bin/env python3
"""Build the round-1 gold labels and per-session labels.

Usage:
  python analysis/finalize_labels.py --a A.csv --b B.csv --adj disagreements.csv --key labeling_key.csv \
      --out labeling [--log sessions.jsonl] [--exclude exclude_tokens.txt]

Rules:
  * a row where annotators A and B gave the same label set keeps it ("agreed");
  * a row where they differ takes final_label from the adjudication file ("adjudicated");
    the script stops if a disagreement has no final_label;
  * every session in a row's group (via labeling_key.csv) gets that row's labels;
  * with --log, sessions with no commands at all get Harmless/Other by rule ("rule_zero_commands").

Writes OUT/gold_round1.csv and OUT/session_labels.csv. Neither contains commands or IPs.
`v2_class` is the guide-v1 label with one derived class: a shell row both annotators labeled
Harmless/Other and noted as automated becomes "Shell probe".
"""
import argparse
import csv
import json
import os
import sys
from collections import Counter

TACTICS = {"Discovery", "Execution", "Persistence", "Defense Evasion", "Impact", "Harmless/Other", "Shell probe"}
OWN_USERS = {"veeratest"}


def labels(cell):
    return frozenset(x.strip() for x in (cell or "").split(";") if x.strip())


def load(path, who):
    out = {}
    with open(path, encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            out[r["id"]] = {"labels": labels(r["labels_" + who]),
                            "notes": (r.get("notes_" + who) or "").lower(),
                            "ctype": r["channel_type"], "n": int(r["n_sessions"])}
    return out


def check(rid, labs):
    bad = labs - TACTICS
    if bad or not labs or ("Harmless/Other" in labs and len(labs) > 1) or {"Harmless/Other", "Shell probe"} <= labs:
        sys.exit("Row %s has invalid labels: %s" % (rid, sorted(labs)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--adj", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--log")
    ap.add_argument("--exclude")
    args = ap.parse_args()

    A, B = load(args.a, "A"), load(args.b, "B")
    if set(A) != set(B):
        sys.exit("The two sheets do not have the same row ids.")
    adj = {}
    with open(args.adj, encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            adj[r["id"]] = labels(r.get("final_label"))

    gold = {}
    for rid in sorted(A):
        a, b = A[rid], B[rid]
        if a["labels"] == b["labels"]:
            final, source = a["labels"], "agreed"
        else:
            final, source = adj.get(rid, frozenset()), "adjudicated"
            if not final:
                sys.exit("Row %s is a disagreement with no final_label in %s" % (rid, args.adj))
        check(rid, final)
        probe = (a["ctype"] == "shell" and final == {"Harmless/Other"}
                 and "automated" in a["notes"] and "automated" in b["notes"])
        gold[rid] = {"final": "; ".join(sorted(final)), "v2": "Shell probe" if probe else "; ".join(sorted(final)),
                     "source": source, "ctype": a["ctype"], "n": a["n"]}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gold_round1.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "channel_type", "n_sessions", "final_labels", "v2_class", "source"])
        for rid, g in gold.items():
            w.writerow([rid, g["ctype"], g["n"], g["final"], g["v2"], g["source"]])

    sess = {}
    with open(args.key, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            g = gold.get(r["id"])
            if g:
                for sid in r["session_ids"].split(";"):
                    sess[sid] = (g["final"], g["v2"], "gold_round1")
    zero = 0
    if args.log:
        own_tokens = set()
        if args.exclude and os.path.exists(args.exclude):
            with open(args.exclude) as fh:
                own_tokens = {l.strip() for l in fh if l.strip() and not l.startswith("#")}
        with open(args.log, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                if d.get("username") in OWN_USERS or d.get("ip_token") in own_tokens:
                    continue
                has = any((c.get("normalized") or c.get("raw") or "").strip() for c in d.get("commands", []))
                if not has and not (d.get("exec_command") or "").strip() and d["session_id"] not in sess:
                    sess[d["session_id"]] = ("Harmless/Other", "Harmless/Other", "rule_zero_commands")
                    zero += 1
    with open(os.path.join(args.out, "session_labels.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["session_id", "final_labels", "v2_class", "source"])
        for sid, (f, v, s) in sess.items():
            w.writerow([sid, f, v, s])

    print("rows: %d | agreed %d | adjudicated %d" % (
        len(gold), sum(1 for g in gold.values() if g["source"] == "agreed"),
        sum(1 for g in gold.values() if g["source"] == "adjudicated")))
    print("sessions labeled: %d (%d by the zero-command rule)" % (len(sess), zero))
    print("sessions by final label:", dict(Counter(f for f, _, _ in sess.values())))
    print("sessions by v2 class:   ", dict(Counter(v for _, v, _ in sess.values())))


if __name__ == "__main__":
    main()
