"""Independent evidence checks use synthetic code and archive fragments."""

import struct

import numpy as np
import pytest
from jsonschema import ValidationError

from tools.check_facts import ROOT, load_json, validate, validate_evidence
from tools.zr200_evidence import EVIDENCE_FILE, audit_cpio, audit_main, raw_bl_counts
from tools.zr200_stage_b import scan_window


def test_raw_bl_sign_extension_and_mask():
    # Forward and backward calls meet at word 1. A non-link branch is not a BL.
    words = np.array([0x94000001, 0x14000000, 0x97ffffff, 0x97fffffe], dtype="<u4")
    assert raw_bl_counts(words, np.array([True, True, True, False])) == {1: 2}


def test_duplicate_anchor_outside_seed_list_and_disputed_copy():
    frame = struct.pack("<4I", 0xd10083ff, *([0xd503201f] * 3))
    data = struct.pack("<4I", 0x94000004, 0x94000003, 0xd503201f, 0xd503201f) + frame * 2
    labels = np.full(len(data), 2, np.uint8)
    sec2, symbols = scan_window(data, labels, 0, len(data))
    report = {"sec2": sec2, "symbols": symbols}
    stats = audit_main(data, labels, data, report)
    assert stats["bl_targets"] == stats["exact_count_targets"] == stats["stack_setup_targets"] == 1
    assert stats["unique_aligned_targets"] == stats["all_three_targets"] == 0
    conflict = data[:-1] + bytes([data[-1] ^ 1])
    stats = audit_main(data, labels, conflict, report)
    assert stats["prefix_label2_conflicts"] == stats["prefix_lsb_conflicts"] == 1
    assert stats["all_three_targets"] == 1
    labels[0] = 1
    with pytest.raises(ValueError, match="BL encodings"):
        audit_main(data, labels, data, report)
    labels[16] = 1
    with pytest.raises(ValueError, match="disputed"):
        audit_main(data, labels, data, report)


def test_independent_string_check_rejects_unknown_delimiter():
    data = b"\0example\0"
    labels = np.full(len(data), 2, np.uint8)
    sec2, symbols = scan_window(data, labels, 0, len(data))
    report = {"sec2": sec2, "symbols": symbols}
    assert audit_main(data, labels, data, report)["checked_anchors"] == 1
    labels[-1] = 0
    with pytest.raises(ValueError, match="boundaries"):
        audit_main(data, labels, data, report)


def test_detached_run_requires_aligned_adjacent_records_and_zero_padding():
    fields = [0] * 13
    fields[6], fields[11] = 1, 2
    entry = b"070701" + b"".join(b"%08x" % field for field in fields) + b"x\0A\0\0\0"
    bad = entry[:-1] + b"!"
    prefix = entry + bad
    data = prefix + b"junk" + entry * 2 + b"junk" + entry
    stats = audit_cpio(data, len(prefix))
    assert stats["strict_entries"] == 1 and stats["strict_end_exclusive"] == len(entry)
    assert stats["detached_runs"] == [
        {"start": len(prefix) + 4, "end_exclusive": 4 * len(entry) + 4, "entries": 2}
    ]
    assert not audit_cpio(prefix + b"x" + entry * 2, len(prefix))["detached_runs"]
    assert not audit_cpio(prefix + entry + entry[:-1], len(prefix))["detached_runs"]


@pytest.fixture
def docs():
    return {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}


def test_reject_unknown_audit_fields(docs):
    docs[EVIDENCE_FILE]["main"]["verified"] = True
    with pytest.raises(ValidationError):
        validate(docs, load_json(ROOT / "schemas/facts.schema.json"))


@pytest.mark.parametrize("section,key,value", [
    ("main", "all_three_targets", 10**8),
    ("main", "raw_bl_encodings", 0),
    ("main", "prefix_lsb_conflicts", 10**8),
    ("cpio", "detached_runs", [{"start": 0, "end_exclusive": 480, "entries": 2}]),
    ("layout", "offset_in_sector", 2048),
])
def test_inconsistent_aggregate_evidence(docs, section, key, value):
    validate_evidence(docs)
    docs[EVIDENCE_FILE][section][key] = value
    with pytest.raises(ValueError, match="inconsistent"):
        validate_evidence(docs)


def test_audit_pinned_to_seed_contents(docs):
    docs["zr200-symbols-seed.json"]["symbols"].reverse()
    with pytest.raises(ValueError, match="snapshot"):
        validate_evidence(docs)
