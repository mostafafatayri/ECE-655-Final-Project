"""Poll the victim from the monitor. Measures alert-to-restoration when --since is supplied."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from arp_config import ipv4, mac_address


# (Mostafa fatayri) on AI assistance: ChatGPT/Codex generated log following, timing-origin selection, partial-line handling and timeout cleanup.
def wait_for_mitigation(path, origin="first_alert", timeout=120):
    """Follow a fresh per-trial log, then return the selected monitor epoch."""
    deadline, first_alert, stream = time.monotonic() + timeout, None, None
    try:
        while time.monotonic() < deadline:
            if stream is None and Path(path).is_file():
                stream = open(path)
            if stream is not None:
                position = stream.tell()
                line = stream.readline()
                if line and line.endswith("\n"):
                    event = json.loads(line)
                    if str(event.get("rule", "")).startswith(("R1_", "R2_", "R3_", "R4_", "R5_")):
                        first_alert = (
                            min(first_alert, event["ts"]) if first_alert is not None else event["ts"]
                        )
                    if event.get("rule") == "MITIGATION_STARTED":
                        if origin == "first_alert" and first_alert is None:
                            raise ValueError("No alert preceding mitigation in this log")
                        return first_alert if origin == "first_alert" else event["ts"]
                    continue
                stream.seek(position)
            time.sleep(0.05)
    finally:
        if stream:
            stream.close()
    raise TimeoutError("Timed out waiting for MITIGATION_STARTED")


def measure(
    real_mac,
    gateway="10.10.10.1",
    victim="lab@10.10.10.10",
    iface="enp0s3",
    since=None,
    timeout=30.0,
    interval=0.1, 
    runner=subprocess.run,
    origin="supplied_event",
):
    gateway, real_mac = ipv4(gateway), mac_address(real_mac)
    if not re.fullmatch(r"[a-zA-Z0-9_.@-]+", victim) or victim.startswith("-"):
        raise ValueError("Invalid SSH target")
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]+", iface) or iface.startswith("-"):
        raise ValueError("Invalid interface")
    if timeout <= 0 or interval <= 0:
        raise ValueError("Timeout and interval must be positive")
    started = time.time() if since is None else float(since)
    if started > time.time():
        raise ValueError("--since cannot be in the future")
    deadline = time.monotonic() + timeout
    # SSH multiplexing is deliberately omitted: no shared predictable control socket is created.
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=5",
        victim,
        f"ip -j neigh show to {gateway} dev {iface}",
    ]
    attempts = 0
    while time.monotonic() < deadline:
        result = runner(
            command, capture_output=True, text=True, timeout=min(6, max(0.01, deadline - time.monotonic()))
        )
        attempts += 1
        if result.returncode:
            raise RuntimeError(f"SSH/neighbour query failed: {result.stderr.strip()}")
        entries = json.loads(result.stdout)
        if any(e.get("dst") == gateway and e.get("lladdr", "").lower() == real_mac for e in entries):
            end = time.time()
            return dict(
                restored=True,
                start_ts=started,
                restored_ts=end,
                restored_ms=round((end - started) * 1000, 1),
                attempts=attempts,
                poll_interval_ms=interval * 1000,
                timing_origin=origin if since is not None else "poll_start",
            )
        time.sleep(min(interval, max(0, deadline - time.monotonic())))
    return dict(
        restored=False,
        start_ts=started,
        restored_ms=None,
        attempts=attempts,
        poll_interval_ms=interval * 1000,
        timing_origin=origin if since is not None else "poll_start",
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("real_mac")
    ap.add_argument("--gateway", default="10.10.10.1")
    ap.add_argument("--victim", default="lab@10.10.10.10")
    ap.add_argument("--iface", default="enp0s3")
    timing = ap.add_mutually_exclusive_group()
    timing.add_argument(
        "--since", type=float, help="first-alert epoch (or mitigation-start epoch; label accordingly)"
    )
    timing.add_argument("--events", help="watch a fresh Scapy JSONL and start polling at MITIGATION_STARTED")
    ap.add_argument("--event-timeout", type=float, default=120)
    ap.add_argument(
        "--origin", choices=["first_alert", "mitigation_started", "supplied_event"], default="supplied_event"
    )
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        if a.events:
            if a.origin == "supplied_event":
                a.origin = "first_alert"
            a.since = wait_for_mitigation(a.events, a.origin, a.event_timeout)
        result = measure(
            a.real_mac, a.gateway, a.victim, a.iface, a.since, a.timeout, a.interval, origin=a.origin
        )
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as e:
        ap.exit(2, f"restore measurement failed: {e}\n")
    text = json.dumps(result, indent=2) + "\n"
    print(text, end="")
    if a.out:
        Path(a.out).write_text(text)
    raise SystemExit(0 if result["restored"] else 1)
