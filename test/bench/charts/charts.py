"""Renders the nginx vs proxelo-proxy comparison charts for the README.

Usage: python3 charts.py <output dir>
Reads saturated.tsv (one line per run: scenario, nginx|proxelo, sc.sh result)
and soak-nginx.tsv / soak-proxelo.tsv (per-minute soak rows) next to it.
"""
import csv
import os
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
NG, PX = "#009639", "#e8590c"
plt.rcParams.update({
    "font.family": "Helvetica",
    "font.size": 10,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.titleweight": "bold",
    "axes.titlesize": 12,
    "figure.dpi": 150,
})

SCEN = [
    ("S1", "Static 1 KiB, keep-alive"),
    ("S2", "Static 1 MiB"),
    ("S3", "Proxy 1 KiB"),
    ("S4", "TLS 1 KiB, keep-alive"),
    ("S5", "TLS handshake per request"),
    ("S6", "HTTP/2 1 KiB"),
    ("S7", "gzip 64 KiB"),
    ("S8", "Static 1 KiB + access log"),
    ("S9", "New connection per request"),
    ("S10", "Proxy 1 MiB"),
    ("S11", "Static 1 KiB, 4096 connections"),
    ("S12", "Proxy 64 KiB"),
    ("S13", "Static 64 KiB"),
]


def field(row, key):
    for p in row.split():
        if p.startswith(key + "="):
            return float(p.split("=")[1].rstrip("ms%"))
    return None


def load_full(path):
    rps, usr, p99 = defaultdict(list), defaultdict(list), defaultdict(list)
    for line in open(path):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        s, who, r = parts
        rps[s, who].append(float(r.split()[0]))
        usr[s, who].append(field(r, "us/req"))
        if field(r, "p99") is not None:
            p99[s, who].append(field(r, "p99"))
    med = lambda d: {k: statistics.median(v) for k, v in d.items()}
    return med(rps), med(usr), med(p99)


def scenarios(rps):
    present = [s for s, _ in SCEN if (s, "nginx") in rps and (s, "proxelo") in rps]
    return [(s, n) for s, n in SCEN if s in present]


def throughput(rps, usr):
    sc = scenarios(rps)
    rel = [rps[s, "proxelo"] / rps[s, "nginx"] * 100 for s, _ in sc]
    cpu = [usr[s, "nginx"] / usr[s, "proxelo"] * 100 for s, _ in sc]
    labels = [f"{s}  {n}" for s, n in sc]
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(sc) + 1.6))
    y = range(len(sc))[::-1]
    h = 0.38
    ax.barh([i + h / 2 for i in y], rel, h, color=PX, label="Throughput (req/s)")
    ax.barh([i - h / 2 for i in y], cpu, h, color=PX, alpha=0.45,
            label="CPU efficiency (requests per CPU second)")
    for i, a, b in zip(y, rel, cpu):
        ax.text(a + 1, i + h / 2, f"{a:.0f}%", va="center", fontsize=8.5)
        ax.text(b + 1, i - h / 2, f"{b:.0f}%", va="center", fontsize=8.5, color="#555")
    ax.axvline(100, color=NG, lw=2)
    ax.text(100, len(sc) - 0.35, " nginx = 100%", color=NG, fontsize=9, fontweight="bold")
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels)
    ax.set_xlim(0, max(max(rel), max(cpu), 100) * 1.15)
    ax.set_xlabel("proxelo-proxy relative to nginx 1.31 (higher is better)")
    ax.set_title("Saturated load: proxelo-proxy vs nginx")
    ax.legend(loc="lower right", frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(f"{OUT}/bench-throughput.png")


def soak():
    def rows(path):
        return list(csv.DictReader(open(path), delimiter="\t"))
    ng, px = rows(f"{HERE}/soak-nginx.tsv"), rows(f"{HERE}/soak-proxelo.tsv")

    def cpu_per_req(rs):
        reqs = sum(int(r["static_req"]) + int(r["proxy_req"]) + int(r["churn_req"]) + int(r["h2_req"]) for r in rs)
        return int(rs[-1]["cpu_usec"]) / reqs

    def med(rs, k):
        return statistics.median(int(r[k]) for r in rs) / 1000

    def worst(rs, k):
        return max(int(r[k]) for r in rs) / 1000

    def mem(rs):
        return statistics.median(int(r["mem_bytes"]) for r in rs) / 2**20

    panels = [
        ("Static p99, median minute", "ms", med(ng, "static_p99"), med(px, "static_p99")),
        ("Proxy p99, median minute", "ms", med(ng, "proxy_p99"), med(px, "proxy_p99")),
        ("Worst minute p99", "s", max(worst(ng, "static_p99"), worst(ng, "proxy_p99")) / 1000,
         max(worst(px, "static_p99"), worst(px, "proxy_p99")) / 1000),
        ("CPU per request", "µs", cpu_per_req(ng), cpu_per_req(px)),
        ("Memory, median", "MiB", mem(ng), mem(px)),
    ]
    fig, axes = plt.subplots(1, len(panels), figsize=(12, 3.0))
    for ax, (title, unit, a, b) in zip(axes, panels):
        bars = ax.bar(["nginx", "proxelo"], [a, b], color=[NG, PX], width=0.6)
        for bar, v in zip(bars, (a, b)):
            ax.text(bar.get_x() + bar.get_width() / 2, v, f"{v:.1f} {unit}" if v < 100 else f"{v:.0f} {unit}",
                    ha="center", va="bottom", fontsize=9)
        ax.set_title(title, fontsize=10)
        ax.set_yticks([])
        ax.spines["left"].set_visible(False)
        ax.set_ylim(0, max(a, b) * 1.22)
    fig.suptitle("60-minute soak: static, proxy, HTTP/2 and connection churn at once; 0 errors and 0 restarts on both"
                 " (lower is better)", fontsize=10.5)
    fig.tight_layout()
    fig.savefig(f"{OUT}/bench-soak.png")
    return cpu_per_req(ng), cpu_per_req(px)


if __name__ == "__main__":
    rps, usr, p99 = load_full(f"{HERE}/saturated.tsv")
    throughput(rps, usr)
    print("soak us/req nginx %.2f proxelo %.2f" % soak())
    for s, n in scenarios(rps):
        print(f"{s}\t{n}\t{rps[s, 'nginx']:.0f}\t{rps[s, 'proxelo']:.0f}\t"
              f"{rps[s, 'proxelo'] / rps[s, 'nginx'] * 100:.0f}%\t{usr[s, 'nginx']:.2f}\t{usr[s, 'proxelo']:.2f}\t"
              f"{p99.get((s, 'nginx'), 0):.2f}\t{p99.get((s, 'proxelo'), 0):.2f}")
