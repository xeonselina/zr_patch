"""No dtc, firmware or external checkout required for these tests."""

import struct

import pytest
from jsonschema import ValidationError

from patches.zr_package.package import sha
from tools.check_facts import ROOT, load_json, validate, validate_dtb_reference
from tools.zr200_dtb_reference import REPORT, compare_section, compile_tree, fdt_size


def fdt(cpu=0):
    # An empty root, reservation terminator and no strings.
    header = struct.pack(">10I", 0xd00dfeed, 72, 56, 72, 40, 17, 16, cpu, 0, 16)
    return header + bytes(16) + struct.pack(">4I", 1, 0, 2, 9)


def fixture():
    section = bytearray(5 * 2048 + 2)
    section[:4] = b"NISI"
    struct.pack_into("<I", section, 16, 4)
    section[20:26] = b"020000"
    for i in range(4):
        struct.pack_into("<4I", section, 32 + i * 16, i + 1, 1, 72, 0)
    ref = {"slots": [], "builds": {}}
    for i in range(2):
        offset = (3 + i) * 2048
        section[offset:offset + 72] = fdt(i)
        name = f"tree{i}"
        ref["slots"].append({"id": name, "size_match": name, "start_sector": 3 + i,
                             "sector_count": 1, "byte_size": 72})
        ref["builds"][name] = {"both": {"sha256": sha(fdt(i))}}
    return section, ref


def test_external_section_must_match_geometry_and_content_separately():
    section, ref = fixture()
    assert all(r["geometry_match"] and r["content_match"] for r in compare_section(section, ref))
    section[3 * 2048:3 * 2048 + 72] = fdt(42)
    ref["slots"][1]["start_sector"] += 1
    first, second = compare_section(section, ref)
    assert first["geometry_match"] and not first["content_match"]
    assert not second["geometry_match"] and second["content_match"]


@pytest.mark.parametrize("field,value", [
    (0, 0), (4, 80), (8, 40), (12, 64), (16, 0), (20, 16),
    (32, 80), (36, 15), (40, 1), (56, 2), (68, 1),
])
def test_reject_inconsistent_fdt_header_or_blocks(field, value):
    buf = bytearray(fdt())
    struct.pack_into(">I", buf, field, value)
    with pytest.raises(ValueError, match="FDT"):
        fdt_size(buf)


@pytest.mark.parametrize("offset,value", [(0, 0), (16, 3), (20, 0), (64, 2), (68, 0), (72, 2049), (80, 5)])
def test_wrong_version_overlap_and_out_of_bounds(offset, value):
    section, ref = fixture()
    struct.pack_into("<I", section, offset, value)
    with pytest.raises(ValueError, match="NISI"):
        compare_section(section, ref)


def test_disallow_dtc_file_inputs():
    with pytest.raises(ValueError, match="external"):
        compile_tree(b'/include/ "other.dts"', "both")


@pytest.fixture
def docs():
    return {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}


def test_public_build_must_not_promote_firmware(docs):
    docs[REPORT]["slots"][0]["status"] = "static_verified"
    with pytest.raises(ValidationError):
        validate(docs, load_json(ROOT / "schemas/facts.schema.json"))


def test_hypothesis_and_source_controls(docs):
    validate_dtb_reference(docs)
    ref = docs[REPORT]
    ref["slots"][1]["start_sector"] -= 1
    with pytest.raises(ValueError, match="slot"):
        validate_dtb_reference(docs)
    ref["community_c111_build"]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="cross-version"):
        validate_dtb_reference(docs)
    ref["hypothesis_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="input mismatch"):
        validate_dtb_reference(docs)
