#!/usr/bin/env python3
"""Progress of the main capture against the pre-declared end date. Counts only: no outcome
metric is computed, so running this cannot influence the analysis.

Usage (on the VM or on a downloaded backup):
  python3 capture_progress.py LOG.jsonl [--switch 1796015663] [--min-per-arm 100]
                              [--min-days 62] [--max-days 62] [--now EPOCH]

Defaults: a fixed 62-day capture (ends 31 Jan 2027, 05:14 UTC). --min-per-arm is the exploratory
threshold: if an arm has fewer unique non-pilot IP tokens than this at the end, RQ3 is reported as
exploratory. For a sample-size stopping rule instead, set --min-days below --max-days.

Definitions:
  * main-capture session: ts_start at or after the switch time;
  * pilot-exposed IP: an IP token with any session before the switch (it saw arm B);
  * the rule counts unique IP tokens per arm that are NOT pilot-exposed.
Own sessions (username veeratest, the tokens below, and --exclude) are ignored.
"""
import argparse
import collections
import json
import time

OWN_USERS = {"veeratest"}
OWN_TOKENS = set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--switch", type=float, default=1796015663)
    ap.add_argument("--min-per-arm", type=int, default=100)
    ap.add_argument("--min-days", type=float, default=62)
    ap.add_argument("--max-days", type=float, default=62)
    ap.add_argument("--exclude", default=None)
    ap.add_argument("--now", type=float, default=None)
    args = ap.parse_args()

    own = set(OWN_TOKENS)
    if args.exclude:
        with open(args.exclude) as fh:
            own |= {l.strip() for l in fh if l.strip() and not l.startswith("#")}

    pilot_ips, main_sessions = set(), []
    with open(args.log, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            if d.get("username") in OWN_USERS or d.get("ip_token") in own:
                continue
            if d["ts_start"] < args.switch:
                pilot_ips.add(d["ip_token"])
            else:
                main_sessions.append((d["arm"], d["ip_token"]))

    sessions = collections.Counter(a for a, _ in main_sessions)
    ips_all = collections.defaultdict(set)
    ips_new = collections.defaultdict(set)
    for arm, tok in main_sessions:
        ips_all[arm].add(tok)
        if tok not in pilot_ips:
            ips_new[arm].add(tok)

    now = args.now if args.now is not None else time.time()
    days = (now - args.switch) / 86400.0
    arms = ["A", "B", "C"]
    print("days since the switch: %.1f (min %.0f, cap %.0f)" % (days, args.min_days, args.max_days))
    print("%-4s %9s %12s %20s" % ("arm", "sessions", "unique IPs", "unique non-pilot IPs"))
    for a in arms:
        print("%-4s %9d %12d %20d" % (a, sessions[a], len(ips_all[a]), len(ips_new[a])))
    smallest = min(len(ips_new[a]) for a in arms)
    print("smallest arm (non-pilot IPs): %d of %d needed" % (smallest, args.min_per_arm))
    if days >= args.max_days:
        print("END DATE REACHED: the capture ends now.")
        if smallest < args.min_per_arm:
            print("An arm is below %d non-pilot IPs: report RQ3 as exploratory and underpowered." % args.min_per_arm)
    elif days >= args.min_days and smallest >= args.min_per_arm:
        print("STOP CONDITION MET: minimum days elapsed and every arm has enough IPs.")
    else:
        print("KEEP RUNNING.")


if __name__ == "__main__":
    main()
