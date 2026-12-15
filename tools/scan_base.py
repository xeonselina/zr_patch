"""Reproduce container observations. Never scan opaque input as MAIN."""

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patch import read_directory, stock_input
from patches.zr_package.package import OUTER_SIZE, envelope_facts, sha
from tools.check_facts import ROOT, load_json, validate, verify_input

ZERO_RUN = re.compile(rb"\x00{65536,}")
VERSION = re.compile(rb"(?<![0-9.])(?:C[ :]*|Ver\.? *)?2\.00(?![0-9.])|(?<!\d)02\.00\.[0-9A-Za-z]{2}(?!\w)")
IDENTITY = re.compile(rb"(?<!\w)(?:NIKON ZR|ZR__0200(?:\.bin)?|eg\d{4}_0200\w{0,2}(?:\.bi)?)(?!\w)", re.I)
TAIL_BYTES = 4096


def partition_regions(raw, inventory):
    """Check reported geometry against the container, not the module plaintext."""
    target = inventory["target"]
    if target["sha256"] != sha(raw) or target["size_bytes"] != len(raw):
        raise ValueError("partition inventory belongs to another input")
    sections = inventory["sections"]
    if len(sections) != inventory["section_count"] or len(sections) != 5:
        raise ValueError("unexpected partition count")
    expected = OUTER_SIZE + inventory["header_length"]
    regions = []
    for index, section in enumerate(sections):
        start, size = section["file_offset"], section["size"]
        end = start + size
        if (section["index"] != index or start != expected or start % 16
                or start != OUTER_SIZE + section["payload_offset"] or size <= 0 or end > len(raw)):
            raise ValueError(f"inconsistent partition {index}")
        regions.append({
            "id": f"sec{index}", "address_space": "container_file",
            "address": hex(start), "size_bytes": size, "status": "hypothesis",
            "anchor_bytes_sha256": sha(memoryview(raw)[start:end]),
            "evidence": [{"command": "python tools/scan_base.py --check"}],
        })
        expected = (end + 15) & ~15
    if expected + 16 != len(raw):
        raise ValueError("unexpected partition tail")
    return regions


def scan_main(payload):
    """Report file observations only. No execution or free-space inference."""
    def observation(kind, match, status):
        return {
            "id": f"{kind}_{match.start():x}", "address_space": "main_file",
            "address": hex(match.start()), "size_bytes": match.end() - match.start(),
            "status": status,
            "anchor_bytes_sha256": sha(payload[match.start():match.end()]),
            "evidence": [{"command": "python tools/scan_base.py --check"}],
        }

    padding = [observation("zero_run", m, "hypothesis") for m in ZERO_RUN.finditer(payload)]
    symbols = [observation("version_literal", m, "static_verified") for m in VERSION.finditer(payload)]
    for m in IDENTITY.finditer(payload, max(0, len(payload) - TAIL_BYTES)):
        symbols.append(observation("tail_literal", m, "static_verified"))
    return padding, symbols


def generate(raw, digest=None, *, require_main=False):
    layout = envelope_facts(raw)
    if digest is None and not layout["plaintext_directory_header_visible"]:
        if require_main:
            raise ValueError("MAIN unavailable: stock body has no visible plaintext directory")
        layout["directory"] = None
        common = {"schema_version": 1, "scan_status": "blocked_no_verified_main", "main_sha256": None}
        padding, symbols = [], []
    else:
        directory = read_directory(raw, digest)
        layout["directory"] = directory.report()
        layout["directory"]["source"] = "external_plaintext" if digest else "stock_body"
        common = {"schema_version": 1, "scan_status": "completed",
                  "main_sha256": layout["directory"]["main_payload_sha256"]}
        padding, symbols = scan_main(directory.main[:-2])
    return {
        "memory-map.json": layout,
        "caves.json": {**common, "caves": padding},
        "symbols.json": {**common, "symbols": symbols},
    }


def verify_exports(root, directory):
    stock = root / ".local/stock"
    if stock.parent.is_symlink() or stock.is_symlink():
        raise ValueError("refusing symlinked stock directory")
    full = directory["main_module_sha256"]
    size = next(m["size_bytes"] for m in directory["modules"] if m["sha256"] == full)
    verify_input(stock / "MAIN.bi", {"size_bytes": size, "sha256": full})
    verify_input(stock / "MAIN.bin", {"size_bytes": size - 2, "sha256": directory["main_payload_sha256"]})


def sync(generated, write):
    facts = ROOT / "facts"
    current = {p.name: load_json(p) for p in facts.iterdir() if p.suffix.lower() == ".json"}
    validate(current | generated, load_json(ROOT / "schemas/facts.schema.json"))
    changes = [name for name, data in generated.items() if current.get(name) != data]
    if changes and not write:
        raise ValueError(f"generated facts differ: {', '.join(changes)}")
    # Do not discard existing manual evidence or downgrade a completed scan.
    for name in changes:
        old = current.get(name, {})
        for field in ("regions", "caves", "symbols"):
            if any(record not in generated[name][field] for record in old.get(field, [])):
                raise ValueError(f"{name}: refusing to overwrite existing evidence")
        if old.get("scan_status") == "completed" and generated[name]["scan_status"] != "completed":
            raise ValueError("refusing to downgrade a completed scan")
    for name in changes:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=facts, delete=False) as stream:
            json.dump(generated[name], stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        Path(stream.name).replace(facts / name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="only update generated JSON")
    mode.add_argument("--check", action="store_true", help="compare generated observations with facts")
    parser.add_argument("--require-main", action="store_true", help="also require both verified exports")
    parser.add_argument("--decoded-body-sha256", help="digest of independently supplied body.dec")
    args = parser.parse_args(argv)
    try:
        digest = args.decoded_body_sha256
        if args.check and digest is None:
            directory = load_json(ROOT / "facts/memory-map.json").get("directory")
            if directory and directory["source"] == "external_plaintext":
                digest = directory["body_sha256"]
        raw = stock_input()
        generated = generate(raw, digest, require_main=args.require_main)
        inventory = load_json(ROOT / "facts/zr200-directory.json")
        generated["memory-map.json"]["regions"].extend(partition_regions(raw, inventory))
        if args.require_main:
            verify_exports(ROOT, generated["memory-map.json"]["directory"])
        sync(generated, args.write)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("Container facts verified; MAIN scan:", generated["symbols.json"]["scan_status"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
