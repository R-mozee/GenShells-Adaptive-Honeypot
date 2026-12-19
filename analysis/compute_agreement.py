#!/usr/bin/env python3
"""Inter-annotator agreement for the GenShells labeling sheets.

Usage:
  python analysis/compute_agreement.py SHEET_A.csv SHEET_B.csv [DISAGREEMENTS.csv] [--col-a labels_A] [--col-b labels_B]

Use --col-a / --col-b to compare any two label columns (for example a third rater's labels_C). Both files need the
columns `id`, `n_sessions` and the chosen label column. The label set includes `Shell probe` (guide v2).

Prints, per tactic: how many rows each annotator gave it, percent agreement, and Cohen's kappa for
present/absent. Also prints the exact-match rate of the whole label set (plain, and weighted by n_sessions),
and writes the ids where the label sets differ (labels only, no commands) for the adjudicator.

Kappa is unreliable for a tactic that is rare or very common (the "kappa paradox": agreement can be high
while kappa is low). Tactics with fewer than 5 rows from either annotator are marked with * and left out of
the average. Always read percent agreement next to kappa.
"""
import argparse
import csv
import sys

TACTICS = ["Discovery", "Execution", "Persistence", "Defense Evasion", "Impact", "Harmless/Other", "Shell probe"]
MIN_SUPPORT = 5


def load(path, col):
    out = {}
    with open(path, encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            labs = frozenset(x.strip() for x in r[col].split(";") if x.strip())
            out[r["id"]] = (labs, int(r.get("n_sessions") or 1))
    return out


def kappa(a, b):
    n = len(a)
    n11 = sum(1 for x, y in zip(a, b) if x and y)
    n10 = sum(1 for x, y in zip(a, b) if x and not y)
    n01 = sum(1 for x, y in zip(a, b) if y and not x)
    n00 = n - n11 - n10 - n01
    po = (n11 + n00) / n
    pa, pb = (n11 + n10) / n, (n11 + n01) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    k = None if pe >= 1 else (po - pe) / (1 - pe)
    return k, po, n11 + n10, n11 + n01


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sheet_a")
    ap.add_argument("sheet_b")
    ap.add_argument("out", nargs="?", default=None)
    ap.add_argument("--col-a", default="labels_A")
    ap.add_argument("--col-b", default="labels_B")
    args = ap.parse_args()
    a_path, b_path, out_path = args.sheet_a, args.sheet_b, args.out
    A, B = load(a_path, args.col_a), load(b_path, args.col_b)
    if set(A) != set(B):
        sys.exit("The two sheets do not have the same row ids.")
    ids = sorted(A)
    for who, d in ((args.col_a, A), (args.col_b, B)):
        bad = {x for labs, _ in d.values() for x in labs if x not in TACTICS}
        blank = [i for i in ids if not d[i][0]]
        if bad or blank:
            print("%s: invalid labels %s, unlabeled rows %d" % (who, sorted(bad), len(blank)))

    print("%-18s %6s %6s %10s %8s" % ("tactic", "rows A", "rows B", "agreement", "kappa"))
    ks = []
    for t in TACTICS:
        k, po, na, nb = kappa([t in A[i][0] for i in ids], [t in B[i][0] for i in ids])
        low = min(na, nb) < MIN_SUPPORT and max(na, nb) < MIN_SUPPORT
        flag = "*" if (na < MIN_SUPPORT or nb < MIN_SUPPORT) else ""
        print("%-18s %6d %6d %9.1f%% %8s" % (t, na, nb, po * 100, ("n/a" if k is None else "%.2f" % k) + flag))
        if k is not None and max(na, nb) >= MIN_SUPPORT:
            ks.append(k)
    if ks:
        print("average kappa over %d tactic(s) with support: %.2f" % (len(ks), sum(ks) / len(ks)))

    same = [i for i in ids if A[i][0] == B[i][0]]
    w_all = sum(A[i][1] for i in ids)
    w_same = sum(A[i][1] for i in same)
    print("exact label-set match: %d of %d rows (%.1f%%)" % (len(same), len(ids), 100 * len(same) / len(ids)))
    print("exact match weighted by n_sessions: %.1f%%" % (100 * w_same / w_all))

    diff = [i for i in ids if A[i][0] != B[i][0]]
    if out_path:
        with open(out_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "n_sessions", "labels_A", "labels_B", "final_label"])
            for i in diff:
                w.writerow([i, A[i][1], "; ".join(sorted(A[i][0])), "; ".join(sorted(B[i][0])), ""])
        print("disagreements: %d rows written to %s" % (len(diff), out_path))
    else:
        print("disagreements: %d rows" % len(diff))
    print("* = fewer than %d rows from at least one annotator, kappa is unreliable." % MIN_SUPPORT)


if __name__ == "__main__":
    main()
