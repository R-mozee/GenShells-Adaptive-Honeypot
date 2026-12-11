#!/usr/bin/env python3
"""Publication figures for the GenShells paper: vector PDF (for LaTeX) and PNG (for checking).

Usage:
  python analysis/make_figures.py [--rq2 models/rq2_external_ci.csv] [--outdir figures]

Writes:
  figures/fig_rq1.pdf|png   RQ1: fidelity, character-break rate and latency of the three local models
  figures/fig_rq2.pdf|png   RQ2: macro-F1 by number of commands, with 95% day-block bootstrap intervals

Inputs:
  * RQ1 values are the ones in Table 1 of the paper (models/rq1_summary.csv); they are typed below so the
    script does not depend on that file's column names. Change them here if Table 1 changes.
  * RQ2 values are read from the CSV written by `ml/external_eval.py --boot 1000` (the logistic-regression
    rows MACRO and MACRO-RARE, and the majority baseline rows).
No title is drawn on the figures: put the caption in the paper.
"""
import argparse
import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({
    "pdf.fonttype": 42, "ps.fonttype": 42, "font.size": 8, "axes.titlesize": 8.5, "axes.labelsize": 8,
    "xtick.labelsize": 7.5, "ytick.labelsize": 7.5, "axes.spines.top": False, "axes.spines.right": False,
})
ACCENT, GREY, REF = "#1f6fd1", "#8c8c84", "#555555"

# Table 1 (value, low, high). Fidelity and break rate in %, latency in ms (median and interquartile range).
RQ1 = {
    "Qwen2.5-3B": {"fidelity": (100, 86.7, 100), "breaks": (0, 0, 4.9), "latency": (3394, 1376, 6374)},
    "Phi-3": {"fidelity": (80, 60.9, 91.1), "breaks": (18.7, 11.5, 28.9), "latency": (5290, 3004, 8475)},
    "TinyLlama (1.1B)": {"fidelity": (16, 6.4, 34.7), "breaks": (68, 56.8, 77.5), "latency": (3007, 1780, 7383)},
}


def save(fig, outdir, name):
    os.makedirs(outdir, exist_ok=True)
    fig.savefig(os.path.join(outdir, name + ".pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(outdir, name + ".png"), dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("wrote %s/%s.pdf and .png" % (outdir, name))


def fig_rq1(outdir):
    panels = [("fidelity", "Fidelity (%)\nhigher is better", (-5, 108), "%"),
              ("breaks", "Character breaks (%)\nlower is better", (-5, 108), "%"),
              ("latency", "Median latency (s)\nlower is better", (0, 9.5), "s")]
    models = list(RQ1)
    fig, axes = plt.subplots(1, 3, figsize=(7.0, 2.3), sharey=True, gridspec_kw={"wspace": 0.12})
    for ax, (key, title, xlim, unit) in zip(axes, panels):
        ax_lo, ax_hi = xlim
        for i, m in enumerate(models):
            v, lo, hi = RQ1[m][key]
            if key == "latency":
                v, lo, hi = v / 1000, lo / 1000, hi / 1000
            c = ACCENT if i == 0 else GREY
            ax.hlines(i, lo, hi, color=c, lw=1.6)
            ax.plot([v], [i], "o", color=c, ms=4.5)
            label = ("%.1f s" % v) if unit == "s" else ("%g%%" % v)
            share = (v - ax_lo) / (ax_hi - ax_lo)
            ha, dx = ("left", 3) if share < 0.12 else (("right", -3) if share > 0.9 else ("center", 0))
            ax.annotate(label, (v, i), textcoords="offset points", xytext=(dx, 5), ha=ha, fontsize=7)
        ax.set_xlim(*xlim)
        if unit == "%":
            ax.set_xticks([0, 25, 50, 75, 100])
        ax.set_ylim(len(models) - 0.5, -0.5)
        ax.set_title(title, loc="left")
        ax.grid(axis="x", color="#e6e6e6", lw=0.6)
        ax.set_axisbelow(True)
    axes[0].set_yticks(range(len(models)))
    axes[0].set_yticklabels(models)
    save(fig, outdir, "fig_rq1")


def read_rq2(path):
    out = {}
    with open(path, encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        if "f1_lo" not in (rd.fieldnames or []):
            raise SystemExit("%s has no f1_lo/f1_hi columns: rerun ml/external_eval.py with --boot 1000." % path)
        for r in rd:
            if r["class"] in ("MACRO", "MACRO-RARE"):
                out[(r["k"], r["method"], r["class"])] = (float(r["f1"]), float(r["f1_lo"]), float(r["f1_hi"]))
    return out


def fig_rq2(path, outdir):
    d = read_rq2(path)
    ks = ["1", "2", "3", "5", "full"]
    labels = ["1", "2", "3", "5", "Full"]
    panels = [("MACRO", "All five tactics", ["Discovery and Persistence score about 0.99"]),
              ("MACRO-RARE", "Rare tactics only", ["Defense Evasion, Execution, Harmless/Other"])]
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.7), sharey=True)
    for ax, (cls, title, note) in zip(axes, panels):
        vals = [d[(k, "logreg", cls)] for k in ks]
        x = list(range(len(ks)))
        c = ACCENT if cls == "MACRO-RARE" else GREY
        ax.plot(x, [v[0] for v in vals], "-", color=c, lw=1.1)
        for xi, (v, lo, hi) in zip(x, vals):
            ax.vlines(xi, lo, hi, color=c, lw=1.6)
            ax.plot([xi], [v], "o", color=c, ms=4.5)
        for xi in (0, 1, 4):
            v, lo, hi = vals[xi]
            ax.annotate("%.3f" % v, (xi, hi), textcoords="offset points", xytext=(0, 4), ha="center", fontsize=7)
        base = d.get(("1", "majority", cls))
        edge = ax.get_yaxis_transform()   # x in axes fraction, y in data units
        if base is not None:
            ax.axhline(base[0], color=REF, lw=0.8, ls="--")
            ax.text(0.99, base[0] + 0.008, "always predicting the majority: %.2f" % base[0], transform=edge,
                    ha="right", va="bottom", fontsize=6.5, color=REF)
        if cls == "MACRO":
            ax.axhline(0.60, color=REF, lw=0.8, ls=":")
            ax.text(0.99, 0.60 - 0.008, "H2 threshold 0.60", transform=edge, ha="right", va="top",
                    fontsize=6.5, color=REF)
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_xlabel("Commands used (first k, or the full session)")
        ax.set_title(title + "\n" + note[0], loc="left", fontsize=7.5)
        ax.set_ylim(0, 0.72)
        ax.set_xlim(-0.5, len(ks) - 0.5)
        ax.grid(axis="y", color="#e6e6e6", lw=0.6)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("Macro-F1 (95% interval)")
    save(fig, outdir, "fig_rq2")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rq2", default="models/rq2_external_ci.csv")
    ap.add_argument("--outdir", default="figures")
    args = ap.parse_args()
    fig_rq1(args.outdir)
    if os.path.exists(args.rq2):
        fig_rq2(args.rq2, args.outdir)
    else:
        print("skipped RQ2: %s not found (run ml/external_eval.py --boot 1000 --out %s)" % (args.rq2, args.rq2))


if __name__ == "__main__":
    main()
