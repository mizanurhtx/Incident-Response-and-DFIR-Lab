#!/usr/bin/env python3
"""Merge the DFIR lab evidence files into one chronological timeline.

Reads every evidence file (timeline.csv, windows-events.jsonl,
auth-events.jsonl, network-connections.csv, file-metadata.csv, plus
datasets/dns-queries.csv), normalises each row to a timestamp, host, user,
event and scenario, and prints them sorted by time. Each line cites the
file it came from, so the same moment seen in two sources shows up twice —
that is expected; the sources corroborate each other.

Usage:
    python3 tools/timeline_builder.py [--scenario 01] [--markdown]

    --scenario 01   only events from Scenario 01 (accepts "01" or the
                    full slug, e.g. 01-phishing-credential-compromise)
    --markdown      print a Markdown table instead of plain text
"""
import argparse
import csv
import html
import json
import os
import re
import sys
from datetime import datetime, timezone

SCENARIO_RE = re.compile(r"[Ss]cenario\s+(\d{2})")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE_DIR = os.path.join(REPO_ROOT, "evidence")
DNS_FILE = os.path.join(REPO_ROOT, "datasets", "dns-queries.csv")


def parse_time(value):
    """Parse an ISO-8601 UTC timestamp; return None when it does not parse."""
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is not None:
            return stamp.astimezone(timezone.utc)
        return None
    except (ValueError, AttributeError, OverflowError, TypeError):
        return None


def scenario_from_note(note, slug_by_number):
    """Map a note like 'synthetic; Scenario 03 ...' to its scenario slug."""
    match = SCENARIO_RE.search(str(note or ""))
    if not match:
        return ""
    return slug_by_number.get(match.group(1), match.group(1))


def read_timeline_csv(path, slug_by_number):
    """timeline.csv is the master timeline; it also defines the slugs."""
    entries = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        for row in reader:
            stamp = parse_time(row.get("timestamp_utc", ""))
            if stamp is None:
                raise ValueError(f"{path}:{reader.line_num}: expected timestamp with UTC offset")
            slug = row.get("scenario") or ""
            if slug:
                slug_by_number[slug.split("-")[0]] = slug
            entries.append({
                "time": stamp,
                "source": "timeline.csv",
                "host": row.get("host", ""),
                "user": row.get("user", ""),
                "event": row.get("event", ""),
                "scenario": slug,
            })
    return entries


def read_jsonl(path, source, slug_by_number):
    """windows-events.jsonl and auth-events.jsonl."""
    entries = []
    with open(path, encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_num}: invalid JSON") from exc
            if not isinstance(event, dict):
                raise ValueError(f"{path}:{line_num}: expected a JSON object")
            stamp = parse_time(event.get("timestamp", ""))
            if stamp is None:
                raise ValueError(f"{path}:{line_num}: expected timestamp with UTC offset")
            detail = event.get("process") or event.get("file") \
                or event.get("service_name") or event.get("task_name") \
                or event.get("resource") or ""
            text = event.get("event", "")
            if event.get("event_id") is not None:
                text = f"{text} (Event ID {event['event_id']})"
            if detail:
                text = f"{text}: {detail}"
            if event.get("source_ip"):
                text = f"{text} [{event['source_ip']}]"
            if event.get("result"):
                text = f"{text} — {event['result']}"
            entries.append({
                "time": stamp,
                "source": source,
                "host": event.get("host", "cloud"),
                "user": event.get("user", ""),
                "event": text,
                "scenario": scenario_from_note(event.get("note", ""), slug_by_number),
            })
    return entries


def read_network_csv(path, slug_by_number):
    entries = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        for row in reader:
            stamp = parse_time(row.get("timestamp_utc", ""))
            if stamp is None:
                raise ValueError(f"{path}:{reader.line_num}: expected timestamp with UTC offset")
            entries.append({
                "time": stamp,
                "source": "network-connections.csv",
                "host": row.get("host", ""),
                "user": row.get("user", ""),
                "event": (
                    f"{row.get('process', '')} to {row.get('destination_domain', '')} "
                    f"({row.get('destination_ip', '')}:{row.get('destination_port', '')}), "
                    f"{row.get('bytes_out', '')} bytes out"
                ),
                "scenario": scenario_from_note(row.get("note", ""), slug_by_number),
            })
    return entries


def read_file_metadata_csv(path, slug_by_number):
    entries = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        for row in reader:
            stamp = parse_time(row.get("created_utc", ""))
            if stamp is None:
                raise ValueError(f"{path}:{reader.line_num}: expected timestamp with UTC offset")
            entries.append({
                "time": stamp,
                "source": "file-metadata.csv",
                "host": row.get("host", ""),
                "user": row.get("owner", ""),
                "event": f"File created: {row.get('file_path', '')} "
                         f"({row.get('size_bytes', '')} bytes)",
                "scenario": scenario_from_note(row.get("note", ""), slug_by_number),
            })
    return entries


def read_dns_csv(path, slug_by_number):
    entries = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        for row in reader:
            stamp = parse_time(row.get("timestamp_utc", ""))
            if stamp is None:
                raise ValueError(f"{path}:{reader.line_num}: expected timestamp with UTC offset")
            entries.append({
                "time": stamp,
                "source": os.path.basename(path),
                "host": row.get("host", ""),
                "user": row.get("user", ""),
                "event": (
                    f"DNS {row.get('query_name', '')} ({row.get('query_type', '')}) "
                    f"-> {row.get('response_ip', '')} [{row.get('response_code', '')}]"
                ),
                "scenario": scenario_from_note(row.get("note", ""), slug_by_number),
            })
    return entries


_AUTO = object()


def load_all(evidence_dir=EVIDENCE_DIR, dns_file=_AUTO):
    """Load every evidence file and return entries sorted by time."""
    if dns_file is _AUTO:
        dns_file = DNS_FILE if os.path.abspath(evidence_dir) == EVIDENCE_DIR else None
    if dns_file and not os.path.isfile(dns_file):
        raise ValueError(f"DNS file not found: {dns_file}")
    slug_by_number = {}
    entries = []
    master = os.path.join(evidence_dir, "timeline.csv")
    if os.path.isfile(master):
        # Read the master timeline first: it defines the scenario slugs.
        entries += read_timeline_csv(master, slug_by_number)
    for name in ("windows-events.jsonl", "auth-events.jsonl"):
        path = os.path.join(evidence_dir, name)
        if os.path.isfile(path):
            entries += read_jsonl(path, name, slug_by_number)
    for name, reader in (("network-connections.csv", read_network_csv),
                         ("file-metadata.csv", read_file_metadata_csv)):
        path = os.path.join(evidence_dir, name)
        if os.path.isfile(path):
            entries += reader(path, slug_by_number)
    if dns_file and os.path.isfile(dns_file):
        entries += read_dns_csv(dns_file, slug_by_number)
    entries.sort(key=lambda e: e["time"])
    return entries


def filter_scenario(entries, scenario):
    """Keep entries for one scenario; accepts '01' or the full slug."""
    if not scenario:
        return entries
    return [e for e in entries
            if e["scenario"] == scenario or e["scenario"].startswith(scenario + "-")]


def render_text(entries):
    lines = []
    for e in entries:
        stamp = e["time"].isoformat().replace("+00:00", "Z")
        lines.append(
            f"{stamp} | {e['host']} | {e['user']} | [{e['source']}] {e['event']}"
        )
    return "\n".join(lines)


def table_cell(value):
    text = " ".join(str(value or "").splitlines())
    return html.escape(text, quote=False).replace("\\", "\\\\").replace("|", "\\|")


def render_markdown(entries):
    lines = [
        "| Time (UTC) | Host | User | Source | Event | Scenario |",
        "|---|---|---|---|---|---|",
    ]
    for e in entries:
        stamp = e["time"].isoformat().replace("+00:00", "Z")
        cells = (stamp, e["host"], e["user"], e["source"], e["event"], e["scenario"])
        lines.append("| " + " | ".join(map(table_cell, cells)) + " |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build a sorted timeline from the DFIR evidence files."
    )
    parser.add_argument(
        "evidence_dir", nargs="?", default=EVIDENCE_DIR,
        help="evidence directory (default: evidence/)",
    )
    parser.add_argument(
        "--scenario", default=None,
        help="only events from one scenario, e.g. 01 or "
             "01-phishing-credential-compromise",
    )
    parser.add_argument(
        "--markdown", action="store_true",
        help="print a Markdown table instead of plain text",
    )
    parser.add_argument("--dns-file", default=_AUTO, help="include a specific DNS CSV")
    args = parser.parse_args(argv)
    try:
        entries = load_all(args.evidence_dir, args.dns_file)
    except (ValueError, OSError, csv.Error) as exc:
        print(f"evidence error: {exc}", file=sys.stderr)
        return 2
    entries = filter_scenario(entries, args.scenario)
    if not entries:
        print("no events found", file=sys.stderr)
        return 1
    print(render_markdown(entries) if args.markdown else render_text(entries))
    print(f"\n{len(entries)} events", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
