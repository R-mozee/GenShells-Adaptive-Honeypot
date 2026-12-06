#!/usr/bin/env python3
"""Transfer check for RQ2: train on SSH-Shell-Attacks, predict this project's gold-labeled sessions.

Usage:
  python ml/transfer_check.py PARQUET LOG.jsonl labeling/session_labels.csv [--k 1 2 full] [--min-pos 100]

What it does (and does not do):
  * trains the same model as external_eval.py (TF-IDF + one logistic regression per class, C=1.0, balanced
    class weights) on ALL SSH-Shell-Attacks sessions, with Harmless and Other merged;
  * predicts the sessions in session_labels.csv that came from the round-1 gold rows (source gold_round1;
    sessions with no commands are skipped);
  * prints precision, recall and F1 for each class with at least --min-pos gold positives, once weighted by
    session and once per DISTINCT command sequence (a handful of scripts cover most sessions, so the
    per-sequence view is the honest one); for the other classes it prints only the gold count and how often
    the model predicts them;
  * prints, for each kind of gold session, the share predicted as each class.
Prints counts and rates only: no command text and no session id.

The gold labels follow this project's labeling guide v1; the training labels follow the dataset's own
(machine-generated) scheme, so some disagreement is a difference in definitions, not an error.
"""
import argparse
import csv
import json
import re
from collections import defaultdict

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

MASK = re.compile(r"\b[A-Z]{4,}\b")
MERGE = {"Harmless": "Harmless/Other", "Other": "Harmless/Other"}
MAX_CHARS = 3000
TRAIN_MIN = 100


def prefix(text, k):
    cmds = [c.strip() for c in text.split(";") if c.strip()]
    cmds = cmds if k == "full" else cmds[: int(k)]
    return MASK.sub("<R>", " ; ".join(cmds))[:MAX_CHARS]


def labelset(cell):
    return frozenset(x.strip() for x in (cell or "").split(";") if x.strip())


def prf(y, p):
    tp = int(((y == 1) & (p == 1)).sum())
    fp = int(((y == 0) & (p == 1)).sum())
    fn = int(((y == 1) & (p == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    return prec, rec, f1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("parquet")
    ap.add_argument("log")
    ap.add_argument("labels")
    ap.add_argument("--k", nargs="+", default=["1", "2", "full"])
    ap.add_argument("--min-pos", type=int, default=100)
    args = ap.parse_args()

    gold = {}
    with open(args.labels, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["source"] == "gold_round1":
                gold[r["session_id"]] = (labelset(r["final_labels"]), r["v2_class"])
    texts = {}
    with open(args.log, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            if d["session_id"] not in gold:
                continue
            cmds = [(c.get("normalized") or c.get("raw") or "").strip() for c in d.get("commands", [])]
            if d.get("channel_type") == "exec" and (d.get("exec_command") or "").strip():
                cmds = [d["exec_command"].strip()]
            cmds = [c for c in cmds if c]
            if cmds:
                texts[d["session_id"]] = " ; ".join(cmds)
    sids = sorted(texts)
    print("gold sessions in the labels file: %d | found in the log with commands: %d" % (len(gold), len(sids)))
    if not sids:
        raise SystemExit("No gold session was found in the log: use the backup the labels were built from.")
    first_of = {}
    for s in sids:
        first_of.setdefault(texts[s], s)
    seq_sids = list(first_of.values())
    print("distinct command sequences among them: %d" % len(seq_sids))

    df = pd.read_parquet(args.parquet)
    sets = df.Set_Fingerprint.map(lambda x: {MERGE.get(l, l) for l in x})
    classes = sorted({l for s in sets for l in s})
    Ytr = {c: sets.map(lambda s, c=c: c in s).to_numpy().astype(int) for c in classes}
    classes = [c for c in classes if Ytr[c].sum() >= TRAIN_MIN]
    print("classes the model is trained on:", classes)
    gold_y = {c: np.array([int(c in gold[s][0]) for s in sids]) for c in classes}
    seq_idx = [sids.index(s) for s in seq_sids]
    kinds = sorted({gold[s][1] for s in sids})

    for k in args.k:
        vec = TfidfVectorizer(token_pattern=r"[A-Za-z0-9_./=<>-]+", ngram_range=(1, 2), min_df=5,
                              max_features=50000, sublinear_tf=True)
        A = vec.fit_transform(df.full_session.map(lambda t: prefix(t, k)))
        G = vec.transform([prefix(texts[s], k) for s in sids])
        pred = {}
        for c in classes:
            clf = LogisticRegression(C=1.0, class_weight="balanced", solver="liblinear", max_iter=200)
            clf.fit(A, Ytr[c])
            pred[c] = clf.predict(G)
        print("\n=== k=%s ===" % k)
        print("%-17s %8s %7s | %6s %6s %6s | %6s %6s %6s | %s" % (
            "class", "gold n", "seq n", "prec", "rec", "F1", "prec", "rec", "F1", "majority F1"))
        print("%-17s %8s %7s | %-20s | %-20s |" % ("", "", "", "by session", "by distinct sequence"))
        for c in classes:
            ns, nq = int(gold_y[c].sum()), int(gold_y[c][seq_idx].sum())
            if ns >= args.min_pos:
                a = prf(gold_y[c], pred[c])
                b = prf(gold_y[c][seq_idx], pred[c][seq_idx])
                maj = np.full(len(sids), int(Ytr[c].mean() >= 0.5))
                print("%-17s %8d %7d | %6.3f %6.3f %6.3f | %6.3f %6.3f %6.3f | %.3f" % (
                    (c, ns, nq) + a + b + (prf(gold_y[c], maj)[2],)))
            else:
                print("%-17s %8d %7d | not scored (fewer than %d gold sessions); model predicts it for %.1f%% "
                      "of sessions" % (c, ns, nq, args.min_pos, 100 * pred[c].mean()))
        print("\nshare of sessions predicted as each class, by kind of gold session (by session):")
        print("%-18s %7s " % ("gold kind", "n") + "".join("%17s" % c for c in classes))
        for kd in kinds:
            idx = [i for i, s in enumerate(sids) if gold[s][1] == kd]
            print("%-18s %7d " % (kd, len(idx)) + "".join("%16.0f%%" % (100 * pred[c][idx].mean()) for c in classes))


if __name__ == "__main__":
    main()
