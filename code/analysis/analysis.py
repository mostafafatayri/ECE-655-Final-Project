"""Produce T1-T4 and F1-F4 from parsed E1-E5 CSVs; never invent experimental data."""

import argparse
import json
import os
from pathlib import Path
import re
import tempfile

os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "eece655-matplotlib"))
os.environ.setdefault("XDG_CACHE_HOME", str(Path(tempfile.gettempdir()) / "eece655-cache"))
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

plt.rcParams.update(
    {
        "font.size": 8,
        "axes.labelsize": 8,
        "legend.fontsize": 6,
        "xtick.labelsize": 7,
        "ytick.labelsize": 7,
        "pdf.fonttype": 42,
    }
)
COLORS = {"arpwatch": "#426c99", "snort": "#bf653e", "scapy": "#398374", "scapy_confirmed": "#80649b"}


def wilson(k, n, z=1.96):
    if n < 0 or k < 0 or k > n:
        raise ValueError("Need 0 <= k <= n")
    if n == 0:
        return np.nan, np.nan
    p, denominator = k / n, 1 + z * z / n
    center = (p + z * z / (2 * n)) / denominator
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, center - half), min(1.0, center + half)


def mean_ci(x, conf=0.95):
    if not 0 < conf < 1:
        raise ValueError("Confidence must be between 0 and 1")
    values = np.asarray(x, dtype=float)
    values = values[np.isfinite(values)]
    if not len(values):
        return np.nan, np.nan, np.nan
    mean = float(values.mean())
    if len(values) < 2:
        return mean, np.nan, np.nan
    half = float(stats.sem(values) * stats.t.ppf((1 + conf) / 2, len(values) - 1))
    return mean, mean - half, mean + half


def _valid(df):
    return df[df.status == "ok"] if "status" in df else df


def _keys(df, fields):
    return [field for field in fields if field in df]


def proportion_table(df, groups, outcome):
    rows = []
    for key, all_rows in df.groupby(groups, dropna=False, sort=True):
        key = key if isinstance(key, tuple) else (key,)
        valid = _valid(all_rows).dropna(subset=[outcome])
        if not valid[outcome].isin([0, 1, True, False]).all():
            raise ValueError(f"{outcome} must be binary")
        n, k = len(valid), int(valid[outcome].sum())
        lo, hi = wilson(k, n)
        rows.append(
            dict(
                zip(groups, key),
                n=n,
                k=k,
                excluded=len(all_rows) - n,
                rate=k / n if n else np.nan,
                lo=lo,
                hi=hi,
            )
        )
    return pd.DataFrame(rows)


def detection_table(df):
    return proportion_table(df, _keys(df, ["config", "variant", "tool"]), "detected")


def latency_table(df):
    rows = []
    groups = _keys(df, ["config", "variant", "tool"])
    for key, all_rows in df.groupby(groups, dropna=False, sort=True):
        valid = _valid(all_rows)
        values = valid.loc[valid.detected == 1, "latency_ms"].dropna().astype(float)
        if (values < 0).any():
            raise ValueError("Negative latency: check clocks and T0")
        rows.append(
            dict(
                zip(groups, key if isinstance(key, tuple) else (key,)),
                n_detected=len(values),
                median_ms=values.median() if len(values) else np.nan,
                p95_ms=values.quantile(0.95) if len(values) else np.nan,
            )
        )
    return pd.DataFrame(rows)


def false_alarm_table(df):
    groups = _keys(df, ["config", "event", "tool"])
    table = proportion_table(df, groups, "false_alarm")
    means = _valid(df).groupby(groups, dropna=False).alerts.mean().reset_index(name="mean_alerts_per_event")
    return table.merge(means, on=groups, how="left")


def static_arp_table(df):
    groups = _keys(df, ["config", "variant"])
    table = proportion_table(df, groups, "attack_success")
    rows = []
    for key, g in _valid(df).groupby(groups, dropna=False):
        values = g.neighbour_changed.dropna()
        values = values.map({True: 1, False: 0, "True": 1, "False": 0, "true": 1, "false": 0})
        if values.isna().any():
            raise ValueError("neighbour_changed must be boolean or missing")
        rows.append(
            dict(
                zip(groups, key if isinstance(key, tuple) else (key,)),
                neighbour_observed=len(values),
                neighbour_changed=int(values.sum()),
            )
        )
    return table.merge(pd.DataFrame(rows), on=groups)


def mean_table(df, groups, metrics):
    rows = []
    for key, g in _valid(df).groupby(groups, dropna=False, sort=True):
        row = dict(zip(groups, key if isinstance(key, tuple) else (key,)))
        for metric in metrics:
            values = g[metric].dropna().astype(float)
            mean, lo, hi = mean_ci(values)
            row.update(
                {f"{metric}_n": len(values), f"{metric}_mean": mean, f"{metric}_lo": lo, f"{metric}_hi": hi}
            )
        rows.append(row)
    return pd.DataFrame(rows)


def overhead_table(df):
    groups = ["traffic", "tool", "rate"]
    table = mean_table(df, groups, ["cpu_percent", "rss_mb", "processed_loss", "kernel_dropped"])
    success = proportion_table(
        df.rename(columns={"rate": "offered_rate"}), ["traffic", "tool", "offered_rate"], "detected"
    )
    return table, success


def service_table(df):
    table = mean_table(df, ["condition"], ["throughput_mbps", "rtt_ms", "ping_loss_percent"])
    baseline = table[table.condition == "baseline"]
    for metric in ("throughput_mbps", "rtt_ms"):
        value = baseline.iloc[0][metric + "_mean"] if len(baseline) else np.nan
        table[metric + "_change_percent"] = (
            (table[metric + "_mean"] - value) / value * 100 if value else np.nan
        )
    return table


def _save(fig, path, synthetic=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if synthetic:
        fig.text(
            0.5,
            0.012,
            "SYNTHETIC - pipeline demonstration only",
            ha="center",
            va="bottom",
            fontsize=6,
            color="#a12c2c",
        )
    fig.tight_layout(rect=(0, 0.04 if synthetic else 0, 1, 1))
    fig.savefig(path)
    fig.savefig(path.with_suffix(".png"), dpi=180)
    plt.close(fig)


def _filename(value):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(value))


def plot_detection(g, path="fig_detection.pdf", synthetic=False):
    variants, tools = sorted(g.variant.unique()), sorted(g.tool.unique())
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    width = 0.8 / max(1, len(tools))
    for j, tool in enumerate(tools):
        s = g[g.tool == tool].set_index("variant").reindex(variants)
        positions = np.arange(len(variants)) + j * width
        ax.bar(
            positions,
            s.rate,
            width,
            label=tool,
            capsize=2,
            color=COLORS.get(tool),
            yerr=np.maximum(0, np.array([s.rate - s.lo, s.hi - s.rate])),
        )
    ax.set_xticks(np.arange(len(variants)) + width * (len(tools) - 1) / 2, variants)
    ax.set_ylabel("Detection rate (Wilson 95% CI)")
    ax.set_ylim(0, 1.05)
    ax.legend(ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1), frameon=False)
    _save(fig, path, synthetic)


def plot_latency(df, path="fig_latency.pdf", synthetic=False):
    valid = _valid(df)
    valid = valid[(valid.detected == 1) & valid.latency_ms.notna()]
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    tools = sorted(df.tool.unique())
    present = [tool for tool in tools if len(valid[valid.tool == tool])]
    if present:
        ax.boxplot(
            [valid[valid.tool == tool].latency_ms.to_numpy() for tool in present],
            tick_labels=present,
            showfliers=True,
        )
    else:
        ax.text(0.5, 0.5, "No detected trials", ha="center", transform=ax.transAxes)
    ax.tick_params(axis="x", labelrotation=20)
    ax.set_ylabel("Detection latency (ms)")
    ax.set_title("Detected trials only", fontsize=8)
    _save(fig, path, synthetic)


def plot_overhead(table, path, synthetic=False):
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    for tool, g in table.groupby("tool"):
        g = g.sort_values("rate")
        ax.errorbar(
            g.rate,
            g.cpu_percent_mean,
            yerr=np.maximum(
                0, np.array([g.cpu_percent_mean - g.cpu_percent_lo, g.cpu_percent_hi - g.cpu_percent_mean])
            ),
            marker="o",
            capsize=2,
            label=tool,
            color=COLORS.get(tool),
        )
    ax.set_xscale("log")
    ax.set_xlabel("Offered ARP rate (packets/s)")
    ax.set_ylabel("Process CPU% (95% t CI)")
    ax.legend(frameon=False)
    _save(fig, path, synthetic)


def plot_service(table, path, synthetic=False):
    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.3))
    order = [v for v in ("baseline", "attack", "forwarding_disabled") if v in set(table.condition)]
    order += sorted(set(table.condition) - set(order))
    t = table.set_index("condition").loc[order]
    for ax, metric, label in zip(axes, ["throughput_mbps", "rtt_ms"], ["Throughput (Mbit/s)", "RTT (ms)"]):
        mean = t[metric + "_mean"]
        ax.bar(
            np.arange(len(t)),
            mean,
            color=["#466582", "#c5764a", "#998a9f"][: len(t)],
            yerr=np.maximum(0, np.array([mean - t[metric + "_lo"], t[metric + "_hi"] - mean])),
            capsize=3,
        )
        ax.set_xticks(np.arange(len(t)), [v.replace("forwarding_disabled", "no forwarding") for v in order])
        ax.set_ylabel(label)
        ax.set_xlim(-0.6, len(t) - 0.4)
        for j, value in enumerate(mean):
            if pd.isna(value):
                ax.text(j, 0.03, "unavailable", ha="center", fontsize=6, transform=ax.get_xaxis_transform())
    _save(fig, path, synthetic)


def analyze(input_dir, output_dir=None):
    root = Path(input_dir)
    out = Path(output_dir) if output_dir else root / "results"
    out.mkdir(parents=True, exist_ok=True)
    quality_path = root / "data_quality.json"
    quality = json.loads(quality_path.read_text()) if quality_path.is_file() else {}
    synthetic = quality.get("synthetic", False)
    produced = []

    def save(table, name):
        table.to_csv(out / name, index=False)
        produced.append(name)

    if (root / "trials.csv").is_file():
        df = pd.read_csv(root / "trials.csv")
        detection, latency = detection_table(df), latency_table(df)
        save(detection, "T1_detection.csv")
        save(latency, "T2_latency.csv")
        keys = _keys(df, ["config", "variant", "tool"])
        save(detection.merge(latency, on=keys), "T1_T2_combined.csv")
        for config, group in detection.groupby("config"):
            plot_detection(group, out / f"F1_detection_{_filename(config)}.pdf", synthetic)
        for (config, variant), group in df.groupby(["config", "variant"]):
            plot_latency(group, out / f"F2_latency_{_filename(config)}_{_filename(variant)}.pdf", synthetic)
    if (root / "e2.csv").is_file():
        save(false_alarm_table(pd.read_csv(root / "e2.csv")), "T3_false_alarms.csv")
    if (root / "e3.csv").is_file():
        save(static_arp_table(pd.read_csv(root / "e3.csv")), "T4_static_arp.csv")
    if (root / "e4.csv").is_file():
        df = pd.read_csv(root / "e4.csv")
        groups = ["traffic", "tool", "rate"]
        overhead = mean_table(df, groups, ["cpu_percent", "rss_mb", "processed_loss", "kernel_dropped"])
        # Rename offered rate before proportions, which also have a column named rate.
        detection = proportion_table(
            df.rename(columns={"rate": "offered_rate"}), ["traffic", "tool", "offered_rate"], "detected"
        )
        save(overhead, "E4_overhead.csv")
        save(detection, "E4_detection.csv")
        for traffic, group in overhead.groupby("traffic"):
            plot_overhead(group, out / f"F3_cpu_{_filename(traffic)}.pdf", synthetic)
    if (root / "e5.csv").is_file():
        table = service_table(pd.read_csv(root / "e5.csv"))
        save(table, "E5_service.csv")
        plot_service(table, out / "F4_service.pdf", synthetic)
    if (root / "restoration.csv").is_file():
        df = pd.read_csv(root / "restoration.csv")
        groups = ["config", "variant", "timing_origin"]
        table = proportion_table(df, groups, "restored")
        times = mean_table(df[df.restored == 1], groups, ["restored_ms"])
        if not times.empty:
            table = table.merge(times, on=groups, how="left")
        save(table, "restoration_summary.csv")
    notes = [
        "# Analysis notes",
        "",
        "SYNTHETIC INTEGRATION DEMO; NOT EXPERIMENTAL RESULTS."
        if synthetic
        else "Results derived from supplied measurements; inspect data_quality.json before reporting.",
        "",
        "- Proportions: Wilson 95% intervals. Missing files and invalid trials are excluded and counted.",
        "- Latency: median and 95th percentile; detected trials only. P95 uses linear interpolation.",
        "- CPU/memory: average samples within each repetition, then t interval across repetitions.",
        "- scapy = all R1-R5 heuristic alerts; scapy_confirmed = R1/R2 with verified=true only.",
        "- A false probe result means one responder, not proof of safety. No reply is inconclusive.",
        "- arpwatch new-station messages and detector lifecycle events are not alarms.",
        "- Overlapping confidence intervals are not a formal hypothesis test.",
        "- Empty latency or RTT means unavailable, never zero. No forwarding may have 100% ping loss.",
        "- Inspect sample counts; E1 targets 30 trials/cell; E4 and E5 target 10 repetitions/cell.",
        "- Scapy processed-loss is relative to sent replay ARP only; kernel drops are tcpdump-specific.",
    ]
    (out / "NOTES.md").write_text("\n".join(notes) + "\n")
    (out / "manifest.json").write_text(
        json.dumps(dict(synthetic=synthetic, tables=produced), indent=2) + "\n"
    )
    return produced


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input_dir")
    ap.add_argument("--out")
    a = ap.parse_args()
    print("tables:", ", ".join(analyze(a.input_dir, a.out)))
