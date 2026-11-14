"""
Mostafa fatayri was here
Here is the real detectors
"""

import argparse
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scapy.all import ARP, Ether, PcapReader, sniff, srp
from arp_config import ipv4, mac_address

GATEWAY_IP = "10.10.10.1"
BASELINE_SEC = 30.0
BURST_N, BURST_WIN = 20, 2.0
REQ_TTL, ALERT_COOLDOWN = 5.0, 1.0
RULES = {"R1_mac_changed", "R2_gateway_second_mac", "R3_mac_multi_ip", "R4_unsolicited", "R5_burst"}


class Detector:
    # (Mostafa fatayri)  on AI assistance : I used ChatGPT to generate the detector state, settings validation, locks and probe worker.
    # Purpose: The detector needs separate state for baseline mappings, requests, reply rates and pending probes.
    def __init__(
        self,
        out,
        live=False,
        iface=None,
        *,
        gateway_ip=GATEWAY_IP,
        baseline_sec=BASELINE_SEC,
        burst_n=BURST_N,
        burst_win=BURST_WIN,
        req_ttl=REQ_TTL,
        cooldown=ALERT_COOLDOWN,
        use_probe=True,
        probe_timeout=1.0,
    ):
        self.out, self.live, self.iface = out, live, iface
        self.gateway_ip = ipv4(gateway_ip)
        for value in (baseline_sec, burst_win, req_ttl, cooldown, probe_timeout):
            if not math.isfinite(value) or value < 0:
                raise ValueError("Timing settings must be finite and nonnegative")
        if burst_n < 1 or probe_timeout <= 0 or burst_win <= 0:
            raise ValueError("Burst count/window and probe timeout must be positive")
        self.baseline_sec, self.burst_n, self.burst_win = baseline_sec, burst_n, burst_win
        self.req_ttl, self.cooldown = req_ttl, cooldown
        self.use_probe, self.probe_timeout = use_probe, probe_timeout
        self.table, self.mac_ips, self.claimed = {}, defaultdict(set), defaultdict(set)
        self.reqs, self.last_alert, self.replies = {}, {}, deque()
        self.t0, self.last_ts = None, None
        self.frozen, self.was_learning, self.learning_complete = False, True, False
        self.save_path, self._saved = None, False
        self.n_pkts, self.invalid_packets, self.alert_count = 0, 0, 0
        self.mitigate_cmd, self.mitigated, self.mitigation_process = None, False, None
        self._lock = threading.RLock()
        self._pending, self._probe_cache = set(), {}
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="arp-probe") if live else None
        self.probe_queue_limit, self.probes_deferred = 32, 0
        self._closed = False

    def load_baseline(self, path):
        with open(path) as stream:
            data = json.load(stream)
        if "gateway_ip" in data and data["gateway_ip"] != self.gateway_ip:
            raise ValueError("Baseline gateway differs from --gateway-ip")
        self.table = {ipv4(ip): mac_address(mac) for ip, mac in data["table"].items()}
        if not self.table:
            raise ValueError("Baseline is empty")
        # Rebuild the inverse instead of trusting inconsistent mac_ips from another file.
        self.mac_ips = defaultdict(set)
        for ip, mac in self.table.items():
            self.mac_ips[mac].add(ip)
        self.frozen, self.learning_complete, self.was_learning = True, True, False

    # (Mostafa fatayri)  on AI assistance : I used ChatGPT to generate baseline export and the temporary-file replacement step.
    # Purpose: A reusable baseline should only be saved after the learning window has completed.
    def save_baseline(self):
        if not self.save_path:
            return
        if not self.learning_complete:
            raise ValueError("Capture ended before the clean learning window completed; baseline not saved")
        path = Path(self.save_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "gateway_ip": self.gateway_ip,
            "table": self.table,
            "mac_ips": {m: sorted(ips) for m, ips in self.mac_ips.items()},
        }
        temp = path.with_name(path.name + ".tmp")
        temp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        temp.replace(path)
        self._saved = True

    def _learn(self, ip, mac):
        if ip not in self.table:
            self.table[ip] = mac
            self.mac_ips[mac].add(ip)

    def _write(self, event):
        with self._lock:
            self.out.write(json.dumps(event, allow_nan=False) + "\n")
            self.out.flush()

    def _reserve(self, ts, rule, ip, mac):
        key = (rule, ip, mac)
        with self._lock:
            previous = self.last_alert.get(key)
            if previous is not None and ts - previous < self.cooldown:
                return False
            self.last_alert[key] = ts
        return True

    # (Mostafa fatayri)  on AI assistance : I used ChatGPT/Codex to generate structured alerts, live timestamps and the mitigation launch/error handling.
    # Purpose: The log needs consistent fields, and automatic mitigation must require a verified gateway conflict.
    def alert(self, ts, rule, ip, mac, verified=None, *, reserved=False, probe_error=None):
        if not reserved and not self._reserve(ts, rule, ip, mac):
            return
        # Live latency uses emission time, so time spent verifying is not hidden.
        emitted = time.time() if self.live else ts
        event = dict(
            ts=emitted,
            observed_ts=ts,
            rule=rule,
            ip=ip,
            mac=mac,
            expected=self.table.get(ip),
            verified=verified,
            kind="alert",
            clock="wall" if self.live else "pcap",
        )
        if probe_error:
            event["probe_error"] = probe_error
        with self._lock:
            self.alert_count += 1
            self._write(event)
            if (
                self.mitigate_cmd
                and not self.mitigated
                and rule == "R2_gateway_second_mac"
                and verified is True
            ):
                try:
                    proc = subprocess.Popen([str(self.mitigate_cmd), ip, self.table[ip]])
                except OSError as error:
                    self._write(dict(ts=emitted, kind="event", rule="MITIGATION_FAILED", error=str(error)))
                else:
                    self.mitigation_process, self.mitigated = proc, True
                    self._write(
                        dict(
                            ts=time.time() if self.live else ts,
                            kind="event",
                            rule="MITIGATION_STARTED",
                            ip=ip,
                            mac=self.table[ip],
                            pid=proc.pid,
                        )
                    )

    # Mostafa fatayri)  on AI assistance :  I used ChatGPT to finilize  the Scapy ARP query and distinct-responder checks.
    # Purpose: Live verification must distinguish multiple responders, one responder and no usable result.
    def probe(self, ip):
        """True: >=2 responders; False: exactly 1; None: no response/offline.

        A single responder is not proof of a legitimate change. Never overwrite the baseline.
        """
        if not self.live or not self.use_probe:
            return None
        answers, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            iface=self.iface,
            timeout=self.probe_timeout,
            multi=True,
            verbose=0,
        )
        responders = set()
        for _, packet in answers:
            if ARP in packet and packet[ARP].op == 2 and packet[ARP].psrc == ip:
                try:
                    responders.add(mac_address(packet[ARP].hwsrc))
                except ValueError:
                    continue
        return len(responders) >= 2 if responders else None

    #(Mostafa fatayri)  on AI assistance :  I used ChatGPT to help me in investigating the issue that i faced when i was developong this function. 
    def _verify_and_alert(self, ts, rule, ip, mac):
        key = (rule, ip, mac)
        error = None
        try:
            cached = self._probe_cache.get(ip)
            if cached and time.monotonic() - cached[0] < self.cooldown:
                verified, error = cached[1:]
            else:
                try:
                    verified = self.probe(ip)
                except Exception as exc:
                    verified, error = None, str(exc)
                self._probe_cache[ip] = (time.monotonic(), verified, error)
            self.alert(ts, rule, ip, mac, verified, reserved=True, probe_error=error)
        finally:
            with self._lock:
                self._pending.discard(key)

    def _changed(self, ts, rule, ip, mac):
        key = (rule, ip, mac)
        if key in self._pending or not self._reserve(ts, rule, ip, mac):
            return
        if self.live and self.use_probe:
            if len(self._pending) >= self.probe_queue_limit:
                self.probes_deferred += 1
                self.alert(ts, rule, ip, mac, reserved=True, probe_error="probe queue full")
                return
            with self._lock:
                self._pending.add(key)
            self._pool.submit(self._verify_and_alert, ts, rule, ip, mac)
        else:
            # Allows the guide's offline patched-probe mitigation test, without real network traffic.
            self.alert(ts, rule, ip, mac, self.probe(ip), reserved=True)

    def handle(self, pkt):
        if ARP not in pkt:
            return
        self.n_pkts += 1
        a = pkt[ARP]
        if a.op not in (1, 2) or a.ptype != 0x0800 or a.hwtype != 1 or a.plen != 4 or a.hwlen != 6:
            self.invalid_packets += 1
            return
        ts = time.time() if self.live else float(pkt.time)
        if not math.isfinite(ts) or (not self.live and self.last_ts is not None and ts < self.last_ts):
            raise ValueError("ARP capture timestamps must be finite and nondecreasing")
        self.last_ts = ts
        if self.t0 is None:
            self.t0 = ts
        learning = not self.frozen and ts - self.t0 < self.baseline_sec
        if not learning:
            self.learning_complete = True
            if self.was_learning and self.save_path:
                self.save_baseline()
        self.was_learning = learning
        try:
            ip, mac = ipv4(a.psrc), mac_address(a.hwsrc)
        except ValueError:
            self.invalid_packets += 1
            return
        # 0.0.0.0 is an address-conflict-detection probe, never an ownership claim.
        if ip == "0.0.0.0":
            return
        self.reqs = {key: sent for key, sent in self.reqs.items() if ts - sent <= self.req_ttl}
        if a.op == 1:
            self.reqs[(ip, a.pdst, mac)] = ts
            if learning:
                self._learn(ip, mac)
            return

        self.replies.append(ts)
        while self.replies and ts - self.replies[0] > self.burst_win:
            self.replies.popleft()
        if not learning and len(self.replies) > self.burst_n:
            self.alert(ts, "R5_burst", ip, mac)
        if learning or ip not in self.table:
            self._learn(ip, mac)
            return
        if self.table[ip] != mac:
            rule = "R2_gateway_second_mac" if ip == self.gateway_ip else "R1_mac_changed"
            self._changed(ts, rule, ip, mac)
        self.claimed[mac].add(ip)
        if len(self.claimed[mac] - self.mac_ips[mac]) >= 2:
            self.alert(ts, "R3_mac_multi_ip", ip, mac)
        sent = self.reqs.get((a.pdst, ip, a.hwdst.lower()))
        if sent is None or ts - sent > self.req_ttl:
            self.alert(ts, "R4_unsolicited", ip, mac)
        # Bound stale cool-down entries without changing the per-trial R3 claim history.
        if self.n_pkts % 10000 == 0:
            self.last_alert = {k: t for k, t in self.last_alert.items() if ts - t <= self.cooldown}


    def stats(self):
        return dict(
            arp_packets_processed=self.n_pkts,
            invalid_arp_packets=self.invalid_packets,
            alerts=self.alert_count,
            probes_deferred=self.probes_deferred,
            baseline_entries=len(self.table),
            learning_complete=self.learning_complete,
        )

    # (Mostafa fatayri)  on AI assistance : I used ChatGPT to generate shutdown, pending-probe draining and helper-exit reporting.
    # Purpose: The run must finish outstanding work and report mitigation status before the output file is closed.
    def close(self):
        if self._closed:
            return
        if self._pool:
            self._pool.shutdown(wait=True)
        if self.mitigation_process:
            try:
                status = self.mitigation_process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                status = None
            self._write(
                dict(
                    ts=time.time() if self.live else self.last_ts,
                    kind="event",
                    rule="MITIGATION_COMPLETED" if status == 0 else "MITIGATION_FAILED",
                    returncode=status,
                )
            )
        if self.save_path and not self._saved:
            self.save_baseline()
        self._closed = True

# (Mostafa fatayri)  on AI assistance : chatgpt assisted in finishing teh fucntion in the correct way .
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["live", "offline"])
    ap.add_argument("target", help="interface (live) or pcap (offline)")
    ap.add_argument("--out", default="alerts_scapy.jsonl", help="JSONL path, or - for stdout")
    ap.add_argument("--baseline")
    ap.add_argument("--save-baseline")
    ap.add_argument("--gateway-ip", default=GATEWAY_IP)
    ap.add_argument("--baseline-sec", type=float, default=BASELINE_SEC)
    ap.add_argument("--req-ttl", type=float, default=REQ_TTL)
    ap.add_argument("--burst-n", type=int, default=BURST_N)
    ap.add_argument("--burst-win", type=float, default=BURST_WIN)
    ap.add_argument("--cooldown", type=float, default=ALERT_COOLDOWN)
    ap.add_argument("--probe-timeout", type=float, default=1.0)
    ap.add_argument("--no-probe", action="store_true")
    ap.add_argument("--mitigate", help="executable called with <gateway_ip> <real_gateway_mac>")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--stats-file", help="write machine-readable stats JSON on exit")
    ap.add_argument("--duration", type=float, help="live capture timeout in seconds")
    args = ap.parse_args(argv)
    if args.mode == "live" and hasattr(os, "geteuid") and os.geteuid() != 0:
        ap.error("Live capture needs root on the isolated lab monitor; offline mode needs no root")
    if args.mitigate and (args.mode != "live" or args.no_probe):
        ap.error("--mitigate needs live mode with active probing")
    if args.duration is not None and args.duration <= 0:
        ap.error("--duration must be positive")
    out = sys.stdout if args.out == "-" else open(args.out, "w")
    d = None

    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        d = Detector(
            out,
            live=args.mode == "live",
            iface=args.target if args.mode == "live" else None,
            gateway_ip=args.gateway_ip,
            baseline_sec=args.baseline_sec,
            req_ttl=args.req_ttl,
            burst_n=args.burst_n,
            burst_win=args.burst_win,
            cooldown=args.cooldown,
            use_probe=not args.no_probe,
            probe_timeout=args.probe_timeout,
        )
        if args.baseline:
            d.load_baseline(args.baseline)
        d.save_path, d.mitigate_cmd = args.save_baseline, args.mitigate
        try:
            if args.mode == "live":
                sniff(iface=args.target, filter="arp", prn=d.handle, store=False, timeout=args.duration)
            else:
                with PcapReader(args.target) as packets:
                    for packet in packets:
                        d.handle(packet)
        except KeyboardInterrupt:
            pass
        finally:
            d.close()
        if args.stats:
            print("arp_packets_processed", d.n_pkts, file=sys.stderr)
        if args.stats_file:
            Path(args.stats_file).write_text(json.dumps(d.stats(), indent=2) + "\n")
    except (OSError, ValueError, KeyError) as error:
        print(f"detector: {error}", file=sys.stderr)
        return 2
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
