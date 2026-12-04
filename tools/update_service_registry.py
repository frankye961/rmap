#!/usr/bin/env python3
"""Convert a downloaded IANA CSV into the offline port-hint snapshot; no network calls."""

import argparse
import csv
import datetime
import hashlib
import io
import re
from pathlib import Path

SOURCE_URL = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"


def convert(source):
    entries = {}
    for row in csv.DictReader(io.StringIO(source)):
        name = row.get("Service Name", "")
        ports = row.get("Port Number", "")
        transport = row.get("Transport Protocol", "")
        if transport not in ("tcp", "udp") or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            continue
        if not re.fullmatch(r"\d+(?:-\d+)?", ports):
            continue
        bounds = [int(value) for value in ports.split("-")]
        if not 1 <= bounds[0] <= bounds[-1] <= 65535:
            continue
        entries.setdefault((ports, name), set()).add(transport)
    if not entries:
        raise ValueError("No valid TCP/UDP associations found; snapshot was not changed")
    return [f"{ports}\t{','.join(sorted(protocols))}\t{name}"
            for (ports, name), protocols in sorted(entries.items(), key=lambda item: (int(item[0][0].split('-')[0]), item[0][1]))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="Previously downloaded official IANA CSV")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "data/registered-services.tsv")
    args = parser.parse_args()
    data = args.csv.read_bytes()
    rows = convert(data.decode("utf-8-sig"))
    header = ("# Registered/default associations are unconfirmed port hints.\n"
              f"# Source: {SOURCE_URL}\n# Imported: {datetime.date.today().isoformat()}\n"
              f"# Source CSV SHA-256: {hashlib.sha256(data).hexdigest()}\n")
    args.output.write_text(header + "\n".join(rows) + "\n")
    print(f"Wrote {len(rows)} association rows to {args.output}")


if __name__ == "__main__":
    main()
