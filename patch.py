"""Inspect stock input; never produce a firmware update package."""

import argparse
import json
import sys

from patches.zr_package.package import (
    OUTER_SIZE, body_view, envelope_facts, extract_main, parse_plaintext, read_verified,
)
from tools.check_facts import ROOT, load_json


def stock_input():
    meta = load_json(ROOT / "facts/input.json")
    fields = load_json(ROOT / "schemas/facts.schema.json")["properties"]["input.json"]["properties"]
    for key in ("filename", "model", "version", "size_bytes", "sha256"):
        if meta.get(key) != fields[key]["const"]:
            raise ValueError(f"stock {key} differs from pinned profile")
    return read_verified(ROOT / meta["filename"], meta["size_bytes"], meta["sha256"])


def read_directory(raw, decoded_sha256=None):
    body = body_view(raw)
    if decoded_sha256 is not None:
        # External plaintext is an independent input, NOT proof of derivation.
        path = ROOT / ".local/stock/body.dec"
        if path.parent.is_symlink() or path.parent.parent.is_symlink():
            raise ValueError("refusing symlinked stock directory")
        body = read_verified(path, len(raw) - OUTER_SIZE, decoded_sha256)
    return parse_plaintext(body)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check-envelope", action="store_true", help="check outer layout only")
    action.add_argument("--check", action="store_true", help="require all module and body CRCs")
    action.add_argument("--extract-main", action="store_true", help="check and export MAIN.bi / MAIN.bin")
    parser.add_argument("--decoded-body-sha256", help="explicitly use .local/stock/body.dec with this digest")
    args = parser.parse_args(argv)
    if args.check_envelope and args.decoded_body_sha256 is not None:
        parser.error("envelope check accepts only the original container")
    try:
        raw = stock_input()
        if args.check_envelope:
            report = envelope_facts(raw)
        else:
            directory = read_directory(raw, args.decoded_body_sha256)
            report = directory.report()
            report["source"] = "external_plaintext" if args.decoded_body_sha256 else "stock_body"
            if args.extract_main:
                extract_main(ROOT, directory)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
