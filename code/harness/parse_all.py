"""(Mostafa fatayri)
Instead of manually parsing every folder, this script reads index.csv, identifies each trial
experiment, and calls the appropriate parser. It produces tables such as trials.csv, 
e2.csv, e3.csv, e4.csv and e5.csv. It also creates data_quality.json, 
listing missing files or invalid measurements.
"""

import argparse
import csv
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
from arp_config import load_config
from harness.parse import parse_trial
from harness.e_parsers import (
    count_alerts,
    e3_attack_success,
    neighbour_changed,
    iperf_mbps,
    ping_stats,
    ping_loss,
    read_e4,
)

# (Mostafa fatayri) on AI assistance: ChatGPT/Codex generated the batch parser, experiment routing, CSV export and data-quality reporting.
def parse_all(raw, out, *, settings=None, include_confirmed=False, strict=False):
    root, out = Path(raw).resolve(), Path(out).resolve()
    if root == out or root in out.parents:
        raise ValueError("Derived output must be outside the raw trial directory")
    settings = settings or load_config()
    out.mkdir(parents=True, exist_ok=True)
    tables = {name: [] for name in ("trials", "e2", "e3", "e4", "e5", "restoration")}
    issues, seen = [], set()
    with open(root / "index.csv", newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if not {"trial_id", "variant", "config", "epoch"} <= set(reader.fieldnames or []):
            raise ValueError(
                "index.csv needs header trial_id,variant,config,epoch; optional experiment column"
            )
        for item in reader:
            tid = item["trial_id"]
            directory = (root / tid).resolve()
            if directory.parent != root or tid in seen:
                raise ValueError(f"Unsafe or duplicate trial_id: {tid!r}")
            seen.add(tid)
            experiment = item.get("experiment") or tid.split("-")[0]
            if experiment not in {"E1", "E2", "E3", "E4", "E5"}:
                raise ValueError(f"Unknown experiment for {tid}; set experiment column")
            meta_path = directory / "meta.json"
            meta = json.loads(meta_path.read_text()) if meta_path.is_file() else {}
            base = dict(trial_id=tid, variant=item["variant"], config=item["config"])
            try:
                restore_path = directory / "restore.json"
                if restore_path.is_file():
                    restore = json.loads(restore_path.read_text())
                    if not isinstance(restore["restored"], bool):
                        raise ValueError("restore.json restored must be boolean")
                    duration = restore.get("restored_ms")
                    if restore["restored"] and (duration is None or float(duration) < 0):
                        raise ValueError("Successful restore needs a nonnegative restored_ms")
                    tables["restoration"].append(
                        dict(
                            **base,
                            restored=int(restore["restored"]),
                            restored_ms=duration if restore["restored"] else None,
                            timing_origin=restore.get("timing_origin", "unspecified"),
                            status="ok",
                        )
                    )
                if experiment == "E1":
                    rows = parse_trial(
                        directory,
                        item["variant"],
                        item["config"],
                        lab_config=settings,
                        include_confirmed=include_confirmed,
                    )
                    tables["trials"].extend(rows)
                    issues.extend(
                        dict(trial_id=tid, message=r["tool"] + ": " + r["status"])
                        for r in rows
                        if r["status"] != "ok"
                    )
                elif experiment == "E2":
                    counts = count_alerts(
                        directory,
                        snort_pattern=settings.get("snort_pattern"),
                        include_confirmed=include_confirmed,
                    )
                    for tool, count in counts.items():
                        tables["e2"].append(
                            dict(
                                **base,
                                event=meta.get("event", item["variant"]),
                                tool=tool,
                                alerts=count,
                                false_alarm=int(count > 0) if count is not None else None,
                                status="ok" if count is not None else "missing_log",
                            )
                        )
                        if count is None:
                            issues.append(dict(trial_id=tid, message=f"{tool}: missing_log"))
                elif experiment == "E3":
                    neigh_path = directory / "neigh.txt"
                    changed = (
                        neighbour_changed(neigh_path, settings["gateway_ip"], settings["gateway_mac"])
                        if neigh_path.is_file()
                        else None
                    )
                    tables["e3"].append(
                        dict(
                            **base,
                            attack_success=int(e3_attack_success(directory)),
                            neighbour_changed=changed,
                            status="ok",
                        )
                    )
                    if changed is None:
                        issues.append(dict(trial_id=tid, message="neigh.txt has no gateway lladdr evidence"))
                elif experiment == "E4":
                    tables["e4"].append(read_e4(directory, meta, include_confirmed))
                else:
                    loss, rtt, throughput = None, None, None
                    try:
                        loss = ping_loss(directory / "ping.txt")
                        if loss != 100:
                            rtt = ping_stats(directory / "ping.txt")[1]
                    except (ValueError, OSError) as error:
                        issues.append(dict(trial_id=tid, message=str(error)))
                    try:
                        throughput = iperf_mbps(directory / "iperf.json")
                    except (ValueError, OSError) as error:
                        issues.append(dict(trial_id=tid, message=str(error)))
                    tables["e5"].append(
                        dict(
                            **base,
                            condition=meta.get("condition", item["config"]),
                            throughput_mbps=throughput,
                            rtt_ms=rtt,
                            ping_loss_percent=loss,
                            status="ok",
                        )
                    )
            except (OSError, ValueError, KeyError, TypeError) as error:
                issues.append(dict(trial_id=tid, message=str(error)))
    for name, rows in tables.items():
        path = out / f"{name}.csv"
        if rows:
            pd.DataFrame(rows).to_csv(path, index=False)
        elif path.exists():
            path.unlink()  # remove a stale derived table from a previous parse
    quality = dict(
        source=str(root),
        synthetic=bool((root / "SYNTHETIC_DATA.json").is_file()),
        trial_folders=len(seen),
        rows={k: len(v) for k, v in tables.items()},
        issues=issues,
        config=settings,
        raw_unchanged=True,
    )
    (out / "data_quality.json").write_text(json.dumps(quality, indent=2) + "\n")
    if strict and issues:
        raise ValueError(f"{len(issues)} data-quality issue(s); see {out / 'data_quality.json'}")
    return quality


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("raw")
    ap.add_argument("--out", default="analysis/real")
    ap.add_argument("--lab-config")
    ap.add_argument("--include-confirmed", action="store_true")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args()
    if not (Path(a.raw) / "SYNTHETIC_DATA.json").is_file():
        if not a.lab_config or load_config(a.lab_config).get("synthetic", True):
            ap.error("Real trials require --lab-config with verified real addresses and synthetic=false")
    try:
        q = parse_all(
            a.raw,
            a.out,
            settings=load_config(a.lab_config),
            include_confirmed=a.include_confirmed,
            strict=a.strict,
        )
    except (ValueError, OSError) as e:
        ap.exit(2, f"parse_all: {e}\n")
    print(json.dumps({"rows": q["rows"], "issues": len(q["issues"]), "synthetic": q["synthetic"]}))
