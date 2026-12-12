"""Generate publication-grade A/B evaluation figure for env-preflight on Env-Arena-500."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def plot_ab(summary_json: str, out_png: str) -> None:
    data = json.loads(Path(summary_json).read_text(encoding="utf-8"))
    ov = data["overall"]
    by_layer = data["by_layer"]
    by_domain = data["by_domain"]

    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
        "axes.edgecolor": "#cbd5e1",
        "axes.linewidth": 0.8,
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.8), gridspec_kw={"width_ratios": [1.0, 1.25]})
    fig.patch.set_facecolor("white")

    # Panel A: Overall + E1-E4 Target Pass@1 & P(T|B)
    groups = ["Overall", "E1\n(FS/Shell)", "E2\n(Runtime)", "E3\n(Perms)", "E4\n(Rlimits)"]
    keys = [None, "E1", "E2", "E3", "E4"]
    bare_tgt = [ov["b_tgt"]] + [by_layer[k]["b_tgt"] for k in keys[1:]]
    pf_tgt = [ov["t_tgt"]] + [by_layer[k]["t_tgt"] for k in keys[1:]]
    bare_surv = [ov["b_surv"]] + [by_layer[k]["b_surv"] for k in keys[1:]]
    pf_surv = [ov["t_surv"]] + [by_layer[k]["t_surv"] for k in keys[1:]]

    x = np.arange(len(groups))
    w = 0.38
    b1 = ax1.bar(x - w / 2, bare_tgt, width=w, color="#94a3b8", edgecolor="#475569", linewidth=0.7, label="Bare Agent (Target Pass@1)")
    b2 = ax1.bar(x + w / 2, pf_tgt, width=w, color="#0f766e", edgecolor="#134e4a", linewidth=0.7, label="+ env-preflight MCP+Skill (Target Pass@1)")

    # Overlay P(T|B) survival markers
    ax1.scatter(x - w / 2, bare_surv, color="#1e293b", edgecolor="white", linewidth=0.7, marker="o", s=44, zorder=6, label="Bare Survival P(T|B)")
    ax1.scatter(x + w / 2, pf_surv, color="#f59e0b", edgecolor="#78350f", linewidth=0.8, marker="D", s=50, zorder=7, label="+ env-preflight Survival P(T|B)")

    for i, (bv, pv, bs, ps) in enumerate(zip(bare_tgt, pf_tgt, bare_surv, pf_surv)):
        if bv >= 16:
            ax1.text(x[i] - w / 2, bv / 2, f"{bv:.1f}%", ha="center", va="center", fontsize=7.4, color="#0f172a", fontweight="bold", zorder=5)
        else:
            ax1.text(x[i] - w / 2, max(bv, bs) + 3.2, f"{bv:.1f}%", ha="center", va="bottom", fontsize=7.4, color="#334155", fontweight="bold", zorder=5)
        delta = pv - bv
        sign = "+" if delta >= 0 else ""
        ax1.text(x[i] + w / 2, pv * 0.52, f"{pv:.1f}%\n{sign}{delta:.1f}pp", ha="center", va="center", fontsize=7.2, color="white", fontweight="bold", zorder=5)
        ax1.text(x[i] + w / 2, ps + 3.0, f"{ps:.0f}%", ha="center", va="bottom", fontsize=7.6, color="#b45309", fontweight="bold", zorder=8)

    ax1.set_xticks(x)
    ax1.set_xticklabels(groups, fontsize=9.5)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Pass Rate / Survival Rate (%)", fontsize=10, fontweight="bold", color="#1e293b")
    ax1.set_title(
        f"A. Target Pass@1 & Survival P(T|B) by OS Layer\n(n={ov['n']}/{ov['tot']} Stratified Env-Arena Pairs · DeepSeek V4.1 Flash)",
        fontsize=10.5,
        fontweight="bold",
        color="#0f172a",
        pad=34,
    )
    ax1.grid(axis="y", linestyle="--", alpha=0.35, color="#94a3b8")
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.005), ncol=2, fontsize=7.6, frameon=True, facecolor="white", edgecolor="#e2e8f0")

    # Panel B: 15 Orthogonal Domains Dumbbell Chart (Bare -> +env-preflight Target Pass@1)
    dom_items = sorted(by_domain.items(), key=lambda kv: (kv[1]["t_tgt"] - kv[1]["b_tgt"], kv[1]["t_tgt"]))
    dom_names = [k for k, _ in dom_items]
    dom_bare = [v["b_tgt"] for _, v in dom_items]
    dom_pf = [v["t_tgt"] for _, v in dom_items]
    y = np.arange(len(dom_names))

    for i, (bv, pv) in enumerate(zip(dom_bare, dom_pf)):
        col = "#0f766e" if pv >= bv else "#dc2626"
        ax2.plot([bv, pv], [y[i], y[i]], color=col, linewidth=2.4, alpha=0.85, zorder=2)

    ax2.scatter(dom_bare, y, color="#94a3b8", edgecolor="#475569", s=58, zorder=4, label="Bare Agent")
    ax2.scatter(dom_pf, y, color="#0f766e", edgecolor="#134e4a", s=68, zorder=5, label="+ env-preflight")

    for i, (bv, pv) in enumerate(zip(dom_bare, dom_pf)):
        d = pv - bv
        sign = "+" if d >= 0 else ""
        right_x = max(bv, pv)
        ax2.text(min(right_x + 2.5, 103), y[i], f"{sign}{d:.0f} pp", va="center", ha="left", fontsize=8.2,
                 fontweight="bold", color="#0f766e" if d > 0 else ("#64748b" if d == 0 else "#dc2626"))

    ax2.set_yticks(y)
    ax2.set_yticklabels(dom_names, fontsize=8.8)
    ax2.set_xlim(-4, 118)
    ax2.set_xlabel("Target Pass@1 (%)", fontsize=10, fontweight="bold", color="#1e293b")
    ax2.set_title("B. Per-Domain Target Pass@1 Lift Across All 15 Domains", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
    ax2.grid(axis="x", linestyle="--", alpha=0.35, color="#94a3b8")
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="lower right", fontsize=8.5, frameon=True, facecolor="white", edgecolor="#e2e8f0")

    fig.tight_layout(pad=1.6)
    out_path = Path(out_png)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Saved A/B chart -> {out_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary-json", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    plot_ab(args.summary_json, args.out)
