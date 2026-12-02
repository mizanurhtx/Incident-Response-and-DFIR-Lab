"""Tests for tools/timeline_builder.py."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import timeline_builder

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TIMELINE_CSV = """timestamp_utc,host,user,event,scenario
2026-11-30T09:05:44Z,cloud,j.doe,Attacker sign-in from 203.0.113.45,01-phishing-credential-compromise
2026-11-30T08:02:11Z,WKSTN-014,j.doe,Phishing email delivered,01-phishing-credential-compromise
2026-11-30T10:32:05Z,WKSTN-027,a.smith,Downloaded Invoice-Update.exe,02-malware-windows-endpoint
"""

WINDOWS_JSONL = """{"timestamp": "2026-11-30T08:14:37Z", "host": "WKSTN-014", "event_id": 4688, "event": "ProcessCreate", "user": "j.doe", "process": "chrome.exe", "note": "synthetic; Scenario 01 phishing click"}
{"timestamp": "2026-11-30T10:39:12Z", "host": "WKSTN-027", "event_id": 1, "event": "ProcessCreate", "user": "a.smith", "process": "Invoice-Update.exe", "note": "synthetic; Scenario 02"}
"""

NETWORK_CSV = """timestamp_utc,host,user,process,source_ip,destination_ip,destination_domain,destination_port,protocol,bytes_out,bytes_in,direction,note
2026-11-30T08:14:37Z,WKSTN-014,j.doe,chrome.exe,10.0.5.11,203.0.113.45,mail-evil-example.com,443,TCP,2400,15200,outbound,synthetic; Scenario 01 phishing click
"""


def make_evidence(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "timeline.csv").write_text(TIMELINE_CSV)
    (evidence / "windows-events.jsonl").write_text(WINDOWS_JSONL)
    (evidence / "network-connections.csv").write_text(NETWORK_CSV)
    return str(evidence)


def test_entries_sorted_chronologically(tmp_path):
    entries = timeline_builder.load_all(make_evidence(tmp_path), dns_file=None)
    times = [e["time"] for e in entries]
    assert times == sorted(times)
    assert entries[0]["event"] == "Phishing email delivered"
    assert len(entries) == 6  # 3 timeline + 2 windows + 1 network


def test_scenario_filter_by_number(tmp_path):
    entries = timeline_builder.load_all(make_evidence(tmp_path), dns_file=None)
    scenario_01 = timeline_builder.filter_scenario(entries, "01")
    assert len(scenario_01) == 4  # 2 timeline + 1 windows + 1 network
    assert all(e["scenario"].startswith("01-") for e in scenario_01)


def test_scenario_filter_by_slug(tmp_path):
    entries = timeline_builder.load_all(make_evidence(tmp_path), dns_file=None)
    filtered = timeline_builder.filter_scenario(
        entries, "02-malware-windows-endpoint"
    )
    assert len(filtered) == 2
    assert filtered[0]["event"].startswith("Downloaded Invoice-Update.exe")


def test_markdown_output_has_table(tmp_path):
    entries = timeline_builder.load_all(make_evidence(tmp_path), dns_file=None)
    out = timeline_builder.render_markdown(entries)
    lines = out.splitlines()
    assert lines[0].startswith("| Time (UTC) |")
    assert lines[1].startswith("|---")
    assert len(lines) == 8  # header + separator + 6 rows


def test_real_evidence_loads_and_counts():
    entries = timeline_builder.load_all()
    assert len(entries) == 102  # 43 timeline + 20 windows + 13 auth + 12 network + 6 files + 8 dns
    assert entries[0]["time"].strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-11-30T08:02:11Z"
    assert entries[-1]["time"].strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-11-30T20:30:00Z"
    sources = {e["source"] for e in entries}
    assert sources == {
        "timeline.csv", "windows-events.jsonl", "auth-events.jsonl",
        "network-connections.csv", "file-metadata.csv", "dns-queries.csv",
    }


def test_real_evidence_scenario_filter():
    entries = timeline_builder.load_all()
    scenario_01 = timeline_builder.filter_scenario(entries, "01")
    assert len(scenario_01) == 13  # 6 timeline + 2 windows + 3 auth + 1 network + 1 dns
    assert all(e["scenario"] == "01-phishing-credential-compromise"
               for e in scenario_01)
