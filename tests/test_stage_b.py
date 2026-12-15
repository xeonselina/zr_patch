"""Synthetic buffers only; no private samples needed."""

import hashlib
import struct

import numpy as np
import pytest
from jsonschema import ValidationError

from tools.check_facts import ROOT, load_json, validate, validate_snapshots, validate_stage_b
from tools.scan_base import partition_regions
from tools.zr200_stage_b import REPORT, check_layout, newc_prefix, scan_window


def test_strings_need_observed_delimiters_and_content():
    data = b"\0Ver. 2.00\0"
    labels = np.full(len(data), 2, np.uint8)
    stats, symbols = scan_window(data, labels, 64, 80)
    assert stats["label2_zero_bytes"] == 2
    assert stats["label2_nonzero_bytes"] == len(data) - 2
    assert stats["tail_bytes"] == 16 - len(data)
    assert len(symbols) == 1
    assert symbols[0]["id"] == "version_41"
    assert symbols[0]["anchor_bytes_sha256"] == hashlib.sha256(data[1:-1]).hexdigest()
    for index in (0, 2, -1):
        partial = labels.copy()
        partial[index] = 1
        assert not scan_window(data, partial, 64, 80)[1]
    labels[-1] = 0
    assert not scan_window(data, labels, 64, 80)[1]


@pytest.mark.parametrize("labels", [
    np.full(3, 2, np.uint8), np.full((2, 2), 2, np.uint8), np.full(4, 2, np.uint16),
    np.full(4, 3, np.uint8), np.zeros(4, np.uint8),
])
def test_reject_inconsistent_window(labels):
    with pytest.raises(ValueError):
        scan_window(b"abcd", labels, 0, 4)


def test_full_words_only_and_no_bridging_missing_bytes():
    # Two synthetic BLs target the fifth word. The remaining words are NOPs.
    data = struct.pack("<8I", 0x94000004, 0x94000003, *([0xd503201f] * 6))
    labels = np.full(len(data), 2, np.uint8)
    stats, symbols = scan_window(data, labels, 256, 288)
    assert stats["linear_decode_bytes"] == 32
    assert [s["id"] for s in symbols] == ["bl_2_110"]
    conflicting = data[:14] + b"\x00"
    stats, symbols = scan_window(data, labels, 256, 288, conflicting)
    assert stats["prefix_disagreements"] == stats["label2_disagreements"] == 1
    assert not symbols and stats["linear_decode_bytes"] == 0
    assert np.all(labels == 2)
    labels[15] = 1
    stats, symbols = scan_window(data, labels, 256, 288)
    assert stats["linear_decode_bytes"] == 0
    assert not symbols
    with pytest.raises(ValueError):
        scan_window(data, labels, 256, 287)


def test_cpio_distinguishes_trailer_truncation_and_unparsed_tail():
    def entry(name, data):
        fields = [0] * 13
        fields[6], fields[11] = len(data), len(name) + 1
        header = b"070701" + b"".join(b"%08x" % field for field in fields) + name + b"\0"
        return header + bytes(-len(header) % 4) + data + bytes(-len(data) % 4)

    first = entry(b"test", b"abc")
    assert newc_prefix(first + entry(b"TRAILER!!!", b"")) == {
        "complete_entries": 1, "parsed_bytes": len(first) + 124, "unparsed_bytes": 0,
        "trailer_seen": True, "truncated_entry": False,
    }
    assert newc_prefix(first[:-2])["truncated_entry"]
    assert newc_prefix(first + b"unknown")["unparsed_bytes"] == 7
    assert not newc_prefix(first)["trailer_seen"]
    with pytest.raises(ValueError):
        newc_prefix(first[:6] + b"?" + first[7:])


def test_sector_arithmetic_does_not_validate_anchor():
    sections = [{"name": name, "start_sector": i, "sector_count": 1, "byte_size": 100}
                for i, name in enumerate(("kernel", "rootfs", "dtb1", "dtb2"), 1)]
    linux = {"file_offset": 1234, "size": 5 * 2048 + 2}
    assert check_layout(linux, sections, 1234 + 4095)["gzip_minus_rootfs"] == -1
    sections[1]["start_sector"] = 3
    with pytest.raises(ValueError, match="sector"):
        check_layout(linux, sections, 1234 + 4095)


@pytest.fixture
def docs():
    return {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}


def test_partition_geometry_and_identity(docs):
    directory = docs["zr200-directory.json"]
    raw = bytes(912)
    directory["target"].update(size_bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    for i, row in enumerate(directory["sections"]):
        row.update(file_offset=816 + 16 * i, payload_offset=208 + 16 * i, size=6)
    assert all(r["status"] == "hypothesis" for r in partition_regions(raw, directory))
    with pytest.raises(ValueError, match="another input"):
        partition_regions(raw + b"x", directory)
    directory["sections"][2]["size"] = 17
    with pytest.raises(ValueError, match="partition"):
        partition_regions(raw, directory)


def test_legacy_snapshots_are_sealed(docs):
    schema = load_json(ROOT / "schemas/facts.schema.json")
    validate_snapshots(docs, schema)
    docs["zr200-directory.json"]["sections"][0]["size"] += 1
    with pytest.raises(ValueError, match="snapshot changed"):
        validate_snapshots(docs, schema)


@pytest.mark.parametrize("change", [
    {"status": "static_verified"}, {"address_space": "main_file"}, {"bytes": "literal"},
])
def test_partial_observations_cannot_be_promoted(docs, change):
    docs[REPORT]["symbols"][0].update(change)
    with pytest.raises(ValidationError):
        validate(docs, load_json(ROOT / "schemas/facts.schema.json"))


def test_report_cross_checks(docs):
    validate_stage_b(docs)
    report = docs[REPORT]
    for obj, field in [(report["sec2"], "label2_zero_bytes"), (report["sec4"], "gzip_minus_rootfs"),
                       (report["sec4"]["dev_cpio"], "parsed_bytes")]:
        obj[field] += 1
        with pytest.raises(ValueError):
            validate_stage_b(docs)
        obj[field] -= 1
    report["symbols"][0]["address"] = "0x0"
    with pytest.raises(ValueError, match="outside measured"):
        validate_stage_b(docs)
