import io
import json
import shutil

import pytest
from scapy.all import Ether, IP, PcapReader

from detector.detector import Detector
from detector.make_test_pcaps import (
    ATT_MAC,
    GW_IP,
    GW_MAC,
    VIC_IP,
    VIC_MAC,
    clean,
    is_at,
    scenarios,
    who_has,
    write_scenarios,
)


def events(out):
    return [json.loads(line) for line in out.getvalue().splitlines()]


def run(packets, **kwargs):
    out = io.StringIO()
    d = Detector(out, **kwargs)
    for packet in packets:
        # Scapy fills computed lengths when a constructed packet is serialized.
        rebuilt = Ether(bytes(packet))
        rebuilt.time = packet.time
        d.handle(rebuilt)
    d.close()
    return d, events(out)


@pytest.fixture(scope="module")
def pcaps(tmp_path_factory):
    out = tmp_path_factory.mktemp("pcaps")
    write_scenarios(out)
    return out


def run_pcap(path):
    out = io.StringIO()
    d = Detector(out)
    with PcapReader(str(path)) as packets:
        for packet in packets:
            d.handle(packet)
    d.close()
    return events(out)


def rules(events):
    return {event["rule"] for event in events}


def test_clean_traffic_raises_nothing(pcaps):
    assert run_pcap(pcaps / "clean.pcap") == []


def test_two_way_attack_several_rules(pcaps):
    assert {"R1_mac_changed", "R2_gateway_second_mac", "R3_mac_multi_ip", "R4_unsolicited"} <= rules(
        run_pcap(pcaps / "attack_two_way.pcap")
    )


def test_gratuitous_gateway_and_unsolicited(pcaps):
    assert rules(run_pcap(pcaps / "attack_gratuitous.pcap")) == {"R2_gateway_second_mac", "R4_unsolicited"}


def test_low_rate_first_forged_packet(pcaps):
    assert min(event["ts"] for event in run_pcap(pcaps / "attack_low_rate.pcap")) == 60.0


def test_burst_raises_r5(pcaps):
    assert "R5_burst" in rules(run_pcap(pcaps / "burst.pcap"))


def test_legitimate_mac_change_is_known_r1_false_positive(pcaps):
    assert rules(run_pcap(pcaps / "benign_mac_change.pcap")) == {"R1_mac_changed"}


def test_aliases_in_baseline_do_not_trigger_r3():
    packets = [
        who_has(0, VIC_MAC, VIC_IP, GW_IP),
        who_has(1, VIC_MAC, "10.10.10.11", GW_IP),
        who_has(40, GW_MAC, GW_IP, VIC_IP),
        is_at(40.1, VIC_MAC, VIC_IP, GW_MAC, GW_IP),
        who_has(41, GW_MAC, GW_IP, "10.10.10.11"),
        is_at(41.1, VIC_MAC, "10.10.10.11", GW_MAC, GW_IP),
    ]
    _, result = run(packets)
    assert "R3_mac_multi_ip" not in rules(result)


def test_cooldown_suppresses_repeats_but_exact_boundary_emits():
    packets = clean() + [is_at(t, ATT_MAC, GW_IP, VIC_MAC, VIC_IP) for t in (60, 60.5, 61)]
    _, result = run(packets)
    assert [e["ts"] for e in result if e["rule"] == "R2_gateway_second_mac"] == [60, 61]


def test_one_way_does_not_trigger_r3():
    _, result = run(scenarios()["attack_gratuitous"])
    assert "R3_mac_multi_ip" not in rules(result)


def test_suspicious_mapping_never_overwrites_table_or_inverse():
    d, _ = run(clean() + [is_at(60, ATT_MAC, GW_IP, VIC_MAC, VIC_IP)])
    assert d.table[GW_IP] == GW_MAC
    assert GW_IP not in d.mac_ips[ATT_MAC]


def test_conflict_during_learning_cannot_corrupt_inverse():
    d, _ = run([who_has(0, GW_MAC, GW_IP, VIC_IP), who_has(1, ATT_MAC, GW_IP, VIC_IP)])
    assert d.table[GW_IP] == GW_MAC
    assert GW_IP not in d.mac_ips[ATT_MAC]


def test_baseline_roundtrip_and_loaded_detection(tmp_path):
    out, baseline = io.StringIO(), tmp_path / "clean.json"
    d = Detector(out)
    d.save_path = baseline
    for p in clean():
        q = Ether(bytes(p))
        q.time = p.time
        d.handle(q)
    d.close()
    restored = Detector(io.StringIO())
    restored.load_baseline(baseline)
    restored.handle(is_at(0, ATT_MAC, GW_IP, VIC_MAC, VIC_IP))
    # Constructed ARP lengths default to None, so use the on-disk representation.
    p = is_at(0, ATT_MAC, GW_IP, VIC_MAC, VIC_IP)
    q = Ether(bytes(p))
    q.time = 0
    restored.handle(q)
    assert restored.alert_count >= 1
    assert restored.table == d.table


def test_short_capture_does_not_save_trusted_baseline(tmp_path):
    d = Detector(io.StringIO())
    d.save_path = tmp_path / "baseline.json"
    q = Ether(bytes(who_has(0, VIC_MAC, VIC_IP, GW_IP)))
    q.time = 0
    d.handle(q)
    with pytest.raises(ValueError, match="learning window"):
        d.close()
    assert not d.save_path.exists()


def test_offline_probe_never_sends(monkeypatch):
    monkeypatch.setattr("detector.detector.srp", lambda *a, **k: pytest.fail("offline sent traffic"))
    assert Detector(io.StringIO()).probe(GW_IP) is None


@pytest.mark.parametrize("responders,expected", [(0, None), (1, False), (2, True)])
def test_live_probe_tristate_and_filters_unrelated(monkeypatch, responders, expected):
    answers = [(None, is_at(0, mac, GW_IP, VIC_MAC, VIC_IP)) for mac in (GW_MAC, ATT_MAC)[:responders]]
    answers.append((None, is_at(0, ATT_MAC, VIC_IP, GW_MAC, GW_IP)))
    monkeypatch.setattr("detector.detector.srp", lambda *a, **k: (answers, []))
    d = Detector(io.StringIO(), live=True, iface="dummy")
    assert d.probe(GW_IP) is expected
    d.close()


def test_offline_mocked_mitigation_hook():
    out = io.StringIO()
    d = Detector(out)
    d.probe = lambda ip: True
    d.mitigate_cmd = shutil.which("true")
    for p in scenarios()["attack_two_way"]:
        q = Ether(bytes(p))
        q.time = p.time
        d.handle(q)
    d.close()
    assert d.mitigated
    assert sum(e["rule"] == "MITIGATION_STARTED" for e in events(out)) == 1
    assert any(e["rule"] == "MITIGATION_COMPLETED" for e in events(out))


@pytest.mark.parametrize("verdict", [False, None])
def test_inconclusive_or_single_probe_cannot_mitigate(verdict):
    d = Detector(io.StringIO())
    d.mitigate_cmd = "/bin/true"
    d.table[GW_IP] = GW_MAC
    d.alert(60, "R2_gateway_second_mac", GW_IP, ATT_MAC, verdict)
    assert not d.mitigated


def test_async_probe_does_not_block_packet_handling():
    import threading

    gate = threading.Event()
    out = io.StringIO()
    d = Detector(out, live=True, baseline_sec=0)
    d.table = {GW_IP: GW_MAC}

    def delayed(_ip):
        gate.wait(timeout=2)
        return True

    d.probe = delayed
    packet = Ether(bytes(is_at(0, ATT_MAC, GW_IP, VIC_MAC, VIC_IP)))
    d.handle(packet)
    assert not gate.is_set()
    # R4 is emitted while R2 is waiting for probe completion.
    assert "R4_unsolicited" in rules(events(out))
    gate.set()
    d.close()
    r2 = next(e for e in events(out) if e["rule"] == "R2_gateway_second_mac")
    assert r2["verified"] is True and r2["ts"] >= r2["observed_ts"]


def test_probe_exception_keeps_unverified_alert():
    out = io.StringIO()
    d = Detector(out, live=True, baseline_sec=0)
    d.table = {GW_IP: GW_MAC}

    def failing(_ip):
        raise PermissionError("mock failure")

    d.probe = failing
    d.handle(Ether(bytes(is_at(0, ATT_MAC, GW_IP, VIC_MAC, VIC_IP))))
    d.close()
    alert = next(e for e in events(out) if e["rule"] == "R2_gateway_second_mac")
    assert alert["verified"] is None and "mock failure" in alert["probe_error"]


def test_backward_pcap_clock_is_rejected():
    with pytest.raises(ValueError, match="timestamps"):
        run([who_has(10, VIC_MAC, VIC_IP, GW_IP), who_has(9, VIC_MAC, VIC_IP, GW_IP)])


def test_non_arp_and_zero_sender_are_not_baseline():
    p = Ether() / IP()
    p.time = 0
    d, result = run([p, who_has(1, VIC_MAC, "0.0.0.0", GW_IP)])
    assert d.n_pkts == 1 and not d.table and not result


def test_r5_more_than_twenty_not_twenty():
    for n, expected in ((20, False), (21, True)):
        _, result = run(clean() + [is_at(60 + i * 0.001, ATT_MAC, GW_IP, VIC_MAC, VIC_IP) for i in range(n)])
        assert ("R5_burst" in rules(result)) is expected


def test_r4_request_must_match_recipient_mac():
    packets = clean() + [who_has(60, VIC_MAC, VIC_IP, GW_IP), is_at(60.1, GW_MAC, GW_IP, ATT_MAC, VIC_IP)]
    _, result = run(packets)
    assert "R4_unsolicited" in rules(result)
