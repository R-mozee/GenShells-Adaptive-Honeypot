#!/usr/bin/env python3
"""External evaluation for RQ2 (early intent) on SSH-Shell-Attacks.

Protocol, fixed before the first run:
  * data: ssh_attacks.parquet (233,035 sessions); train = sessions before 2020-01-01, test = 2020 sessions,
    evaluated once. The dataset has no IP column, so a split by IP is impossible (a stated limitation).
  * input: the first k commands of a session (commands are separated by ';'), k = 1, 2, 3, 5 or "full".
    Runs of 4 or more capital letters (random tokens in botnet scripts) are masked as <R>.
  * labels: the dataset's own labels (machine-generated, so "silver"). Harmless and Other are merged into
    Harmless/Other. A class is scored only if it has at least 100 positive sessions in both train and test.
  * methods: (1) majority: predict each class by its training prevalence; (2) lookup: majority vote over
    training sessions with the same first-k string, falling back to (1) for an unseen string;
    (3) logreg: TF-IDF (word 1-2 grams) + one logistic regression per class, C=1.0, balanced class weights.
    No hyperparameter is tuned on the test set.
  * scores: F1 of the positive class for each scored class; macro-F1 over scored classes; macro-F1 without
    Discovery (which is in about 99.6% of sessions and inflates the average); and macro-F1 over the rare
    classes only (test prevalence below 50%). The last column was ADDED AFTER the first run on k=1 and k=2,
    because Persistence is also in about 98.6% of the 2020 sessions; report it as an addition.

Confidence intervals (--boot B): 95% percentile intervals from a day-block bootstrap of the test set
(whole days are resampled with replacement, because sessions from one day come from the same bursts).
With --boot the CSV gets two more columns (f1_lo, f1_hi) and rows for MACRO and MACRO-RARE, so write it to a
new file, not to the one from the runs without --boot.

Usage:
  python ml/external_eval.py PATH/ssh_attacks.parquet --k 1 2 3 5 full [--sample N] [--boot 1000]
                             [--out models/rq2_external.csv]
"""
import argparse
import csv
import os
import re
import time

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score

MASK = re.compile(r"\b[A-Z]{4,}\b")
MERGE = {"Harmless": "Harmless/Other", "Other": "Harmless/Other"}
MIN_SUPPORT = 100
MAX_CHARS = 3000


def prefix(text, k):
    cmds = [c.strip() for c in text.split(";") if c.strip()]
    cmds = cmds if k == "full" else cmds[: int(k)]
    return MASK.sub("<R>", " ; ".join(cmds))[:MAX_CHARS]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("parquet")
    ap.add_argument("--k", nargs="+", default=["1", "2", "3", "5", "full"])
    ap.add_argument("--sample", type=int, default=0, help="random subsample for a quick test")
    ap.add_argument("--out", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--boot", type=int, default=0, help="bootstrap resamples for 95%% CIs (0 = off)")
    args = ap.parse_args()

    df = pd.read_parquet(args.parquet)
    if args.sample:
        df = df.sample(args.sample, random_state=args.seed).reset_index(drop=True)
    ts = pd.to_datetime(df.first_timestamp, utc=True)
    train = (ts < pd.Timestamp("2020-01-01", tz="UTC")).to_numpy()
    sets = df.Set_Fingerprint.map(lambda x: {MERGE.get(l, l) for l in x})
    classes = sorted({l for s in sets for l in s})
    Y = {c: sets.map(lambda s, c=c: c in s).to_numpy().astype(int) for c in classes}
    scored = [c for c in classes if Y[c][train].sum() >= MIN_SUPPORT and Y[c][~train].sum() >= MIN_SUPPORT]
    print("train sessions: %d | test sessions: %d" % (train.sum(), (~train).sum()))
    print("classes scored:", scored)
    print("classes skipped (support below %d in train or test): %s" % (
        MIN_SUPPORT, {c: (int(Y[c][train].sum()), int(Y[c][~train].sum())) for c in classes if c not in scored}))
    print("test support:", {c: int(Y[c][~train].sum()) for c in scored})
    nday, boot_idx, dcode = 0, None, None
    if args.boot:
        day = ts[~train].dt.strftime("%Y-%m-%d").to_numpy()
        _, dcode = np.unique(day, return_inverse=True)
        nday = int(dcode.max()) + 1
        boot_idx = np.random.default_rng(args.seed).integers(0, nday, size=(args.boot, nday))
        print("bootstrap: %d resamples over %d test days" % (args.boot, nday))

    def day_counts(y, p):
        return (np.bincount(dcode, weights=(y & p), minlength=nday),
                np.bincount(dcode, weights=((1 - y) & p), minlength=nday),
                np.bincount(dcode, weights=(y & (1 - p)), minlength=nday))

    def f1_boot(counts):
        tp, fp, fn = (a[boot_idx].sum(axis=1) for a in counts)
        d = 2 * tp + fp + fn
        return np.where(d > 0, 2 * tp / np.maximum(d, 1), 0.0)

    rows = []
    for k in args.k:
        t0 = time.time()
        X = df.full_session.map(lambda t: prefix(t, k))
        Xtr, Xte = X[train], X[~train]
        preds = {"majority": {}, "lookup": {}, "logreg": {}}
        seen = Xte.isin(set(Xtr)).mean()
        for c in scored:
            ytr, yte = Y[c][train], Y[c][~train]
            prev = ytr.mean()
            preds["majority"][c] = np.full(len(yte), int(prev >= 0.5))
            vote = pd.Series(ytr, index=Xtr.index).groupby(Xtr.values).mean()
            mapped = Xte.map(vote)
            preds["lookup"][c] = np.where(mapped.isna(), int(prev >= 0.5), (mapped >= 0.5).astype(float)).astype(int)
        vec = TfidfVectorizer(token_pattern=r"[A-Za-z0-9_./=<>-]+", ngram_range=(1, 2), min_df=5,
                              max_features=50000, sublinear_tf=True)
        Atr = vec.fit_transform(Xtr)
        Ate = vec.transform(Xte)
        for c in scored:
            ytr = Y[c][train]
            if ytr.min() == ytr.max():
                preds["logreg"][c] = np.full(Ate.shape[0], int(ytr[0]))
                continue
            clf = LogisticRegression(C=1.0, class_weight="balanced", solver="liblinear", max_iter=200)
            clf.fit(Atr, ytr)
            preds["logreg"][c] = clf.predict(Ate)
        print("\nk=%s | share of test sessions whose first-k string was seen in training: %.1f%% | %.0fs"
              % (k, 100 * seen, time.time() - t0))
        rare = [c for c in scored if Y[c][~train].mean() < 0.5]
        print("%-9s" % "method" + "".join("%18s" % c for c in scored)
              + "%10s %12s %12s" % ("macro", "macro-noDisc", "macro-rare"))
        for m in ("majority", "lookup", "logreg"):
            f1s = {c: f1_score(Y[c][~train], preds[m][c], zero_division=0) for c in scored}
            macro = float(np.mean(list(f1s.values())))
            nod = [v for c, v in f1s.items() if c != "Discovery"]
            macro_nd = float(np.mean(nod)) if nod else float("nan")
            rv = [v for c, v in f1s.items() if c in rare]
            macro_rare = float(np.mean(rv)) if rv else float("nan")
            print("%-9s" % m + "".join("%18.3f" % f1s[c] for c in scored)
                  + "%10.3f %12.3f %12.3f" % (macro, macro_nd, macro_rare))
            if args.boot:
                fb = {c: f1_boot(day_counts(Y[c][~train], preds[m][c])) for c in scored}
                mb = np.mean([fb[c] for c in scored], axis=0)
                rb = np.mean([fb[c] for c in scored if c in rare], axis=0) if rare else np.zeros(args.boot)
                ci = lambda a: tuple(np.percentile(a, [2.5, 97.5]))
                if m == "logreg":
                    print("  95% CI (day-block bootstrap), logreg: " + "; ".join(
                        "%s [%.3f, %.3f]" % ((c,) + ci(fb[c])) for c in scored if c in rare)
                        + "; macro-rare [%.3f, %.3f]" % ci(rb))
                for c in scored:
                    rows.append([k, m, c, int(Y[c][~train].sum()), round(f1s[c], 4)] + [round(v, 4) for v in ci(fb[c])])
                rows.append([k, m, "MACRO", "", round(macro, 4)] + [round(v, 4) for v in ci(mb)])
                rows.append([k, m, "MACRO-RARE", "", round(macro_rare, 4)] + [round(v, 4) for v in ci(rb)])
            else:
                for c in scored:
                    rows.append([k, m, c, int(Y[c][~train].sum()), round(f1s[c], 4)])
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        new = not os.path.exists(args.out)
        with open(args.out, "a", newline="") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["k", "method", "class", "test_support", "f1"] + (["f1_lo", "f1_hi"] if args.boot else []))
            w.writerows(rows)
        print("\nappended %d rows to %s" % (len(rows), args.out))


if __name__ == "__main__":
    main()
