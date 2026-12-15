"""Synthetic tests for XOR consensus, 2-2 tie exclusion, 64KB disasm, and CRC-16/XMODEM."""

import binascii
import itertools
import struct

import numpy as np
import pytest
from jsonschema import ValidationError

from patches.zr_package.package import CRC16_SPEC, verify_module_crc16
from tools.check_facts import (
    ROOT, load_json, validate, validate_crc16_spec, validate_mainos_errata,
)
from tools.zr200_adjudicate import adjudicate_block
from tools.zr200_errata_and_crc import CRC_REPORT, ERRATA_REPORT, disasm_first_64kb
from tools.zr200_mainos_full import (
    LABEL_AMBIGUOUS, LABEL_CONFIRMED, LABEL_PROVISIONAL, LABEL_UNKNOWN,
    consensus_recover,
)
from tools.zr200_stage_b import scan_window


def test_consensus_and_adjudicate_agree_on_all_vote_patterns():
    # Positions: 0=oracle mismatch, 1=4-0, 2=3-1, 3=2-1-1, 4=2-2 tie, 5=1-1-1-1.
    ks = np.array([0xAA, 0x5A, 0xC3, 0x7E, 0x11, 0x99], dtype=np.uint8)
    zr_pt = np.array([0x10, 0x20, 0x30, 0x40, 0x50, 0x60], dtype=np.uint8)
    ref8 = np.array([0x01, 0x37, 0x85, 0xF2, 0x44, 0x22], dtype=np.uint8)
    ref9 = np.array([0x02, 0x37, 0x85, 0xF2, 0x44, 0x22], dtype=np.uint8)
    peer_pts = [
        np.array([0x01, 0x37, 0x85, 0xF2, 0x44, 0x10], dtype=np.uint8),
        np.array([0x01, 0x37, 0x85, 0xF2, 0x44, 0x20], dtype=np.uint8),
        np.array([0x01, 0x37, 0x85, 0x11, 0x99, 0x30], dtype=np.uint8),
        np.array([0x01, 0x37, 0xEE, 0x22, 0x99, 0x40], dtype=np.uint8),
    ]
    c_zr = np.bitwise_xor(zr_pt, ks)
    c_peers = [np.bitwise_xor(p, ks) for p in peer_pts]

    dec_v, conf_v = consensus_recover(c_zr, c_peers, ref8, ref9)
    dec_s, conf_s = adjudicate_block(bytes(c_zr), [bytes(p) for p in c_peers], bytes(ref8), bytes(ref9))

    assert list(conf_v) == [
        LABEL_UNKNOWN, LABEL_CONFIRMED, LABEL_CONFIRMED,
        LABEL_PROVISIONAL, LABEL_AMBIGUOUS, LABEL_UNKNOWN,
    ]
    assert list(dec_v) == [0, 0x20, 0x30, 0x40, 0, 0]
    assert dec_s == dec_v.tobytes()
    assert conf_s == conf_v.tobytes()


def test_xor_regression_vs_buggy_subtraction():
    # Regression for v1 bug: ((top_val - ref) % 256) != (top_val ^ ref) when ref != 0.
    ks = np.array([0x05], dtype=np.uint8)
    ref = np.array([0x37], dtype=np.uint8)
    zr_pt = np.array([0xAB], dtype=np.uint8)
    c_peer = np.bitwise_xor(ref, ks)
    c_zr = np.bitwise_xor(zr_pt, ks)

    dec, conf = consensus_recover(c_zr, [c_peer] * 4, ref, ref)
    assert conf[0] == LABEL_CONFIRMED and dec[0] == 0xAB
    buggy_ks = np.uint8((int(c_peer[0]) - int(ref[0])) % 256)
    buggy_dec = np.uint8(int(c_zr[0]) ^ int(buggy_ks))
    assert buggy_dec != dec[0]
    assert (int(buggy_dec) & 1) == (int(dec[0]) & 1)


def test_all_24_peer_permutations_are_invariant():
    ks = np.array([0x12, 0x34, 0x56, 0x78], dtype=np.uint8)
    zr_pt = np.array([0xAA, 0xBB, 0xCC, 0xDD], dtype=np.uint8)
    ref = np.array([0x0F, 0xF0, 0x55, 0xA5], dtype=np.uint8)
    # 0=3-1, 1=2-1-1, 2=2-2 tie, 3=1-1-1-1
    base_peers = [
        np.bitwise_xor(np.array([0x0F, 0xF0, 0x55, 0x01], dtype=np.uint8), ks),
        np.bitwise_xor(np.array([0x0F, 0xF0, 0x55, 0x02], dtype=np.uint8), ks),
        np.bitwise_xor(np.array([0x0F, 0x11, 0xEE, 0x03], dtype=np.uint8), ks),
        np.bitwise_xor(np.array([0x99, 0x22, 0xEE, 0x04], dtype=np.uint8), ks),
    ]
    c_zr = np.bitwise_xor(zr_pt, ks)
    ref_dec, ref_conf = consensus_recover(c_zr, base_peers, ref, ref)
    assert ref_conf[2] == LABEL_AMBIGUOUS and ref_dec[2] == 0

    for order in itertools.permutations(range(4)):
        ordered = [base_peers[i] for i in order]
        dec_v, conf_v = consensus_recover(c_zr, ordered, ref, ref)
        dec_s, conf_s = adjudicate_block(bytes(c_zr), [bytes(p) for p in ordered], bytes(ref), bytes(ref))
        assert np.array_equal(dec_v, ref_dec)
        assert np.array_equal(conf_v, ref_conf)
        assert dec_s == ref_dec.tobytes()
        assert conf_s == ref_conf.tobytes()


def test_ambiguous_ties_excluded_from_seeds_and_boot_prefix():
    data = bytearray(struct.pack("<8I", 0x94000004, 0x94000003, *([0xD503201F] * 6)))
    conf = np.full(len(data), LABEL_CONFIRMED, dtype=np.uint8)
    conf[15] = LABEL_AMBIGUOUS
    data[15] = 0
    mapped = np.where(conf == LABEL_AMBIGUOUS, np.uint8(0), conf)
    stats, symbols = scan_window(bytes(data), mapped, 0, len(data))
    assert stats["linear_decode_bytes"] == 0 and not symbols

    # 64 KiB boot window: first 2 words valid NOP, word 2 has an ambiguous byte -> stop at 0x8.
    buf = bytearray(65536)
    struct.pack_into("<2I", buf, 0, 0xD503201F, 0xD503201F)
    struct.pack_into("<I", buf, 8, 0x00001021)  # udf #0x1021
    c64 = np.full(65536, LABEL_CONFIRMED, dtype=np.uint8)
    c64[11] = LABEL_AMBIGUOUS
    res = disasm_first_64kb(bytes(buf), c64)
    assert res["contiguous_valid_from_zero_insns"] == 2
    assert res["contiguous_confirmed_valid_from_zero_insns"] == 2
    assert res["first_stop_offset"] == "0x8"
    assert res["byte_label_counts"]["ambiguous"] == 1


def test_verify_module_crc16_vectors_and_corruption():
    assert CRC16_SPEC["polynomial"] == "0x1021" and CRC16_SPEC["initial_value"] == "0x0000"
    payload = b"123456789"
    mod = payload + struct.pack(">H", binascii.crc_hqx(payload, 0))
    res = verify_module_crc16(mod)
    assert res == {
        "size_bytes": 11,
        "payload_bytes": 9,
        "stored_crc16": "31c3",
        "computed_crc16": "31c3",
        "valid": True,
    }
    bad = bytearray(mod)
    bad[4] ^= 0x01
    assert not verify_module_crc16(bad)["valid"]
    with pytest.raises(ValueError, match="short"):
        verify_module_crc16(b"\x00\x00")


@pytest.fixture
def docs():
    return {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}


def test_errata_and_crc_schema_and_cross_checks(docs):
    schema = load_json(ROOT / "schemas/facts.schema.json")
    validate(docs, schema)

    err = docs[ERRATA_REPORT]
    err["adjudication_4mb"]["nontie_mismatches_full_v2_vs_prefix_4mb"] = 1
    with pytest.raises(ValueError, match="adjudication"):
        validate_mainos_errata(docs)
    err["adjudication_4mb"]["nontie_mismatches_full_v2_vs_prefix_4mb"] = 0

    err["full_window_v2"]["nontie_lsb_diffs_vs_deprecated_full"] = 1
    with pytest.raises(ValueError, match="coverage"):
        validate_mainos_errata(docs)
    err["full_window_v2"]["nontie_lsb_diffs_vs_deprecated_full"] = 0

    crc = docs[CRC_REPORT]
    crc["zr200_section_readiness"][0]["crc16_status"] = "valid"
    with pytest.raises(ValueError, match="readiness"):
        validate_crc16_spec(docs)
    crc["zr200_section_readiness"][0]["crc16_status"] = "not_run_incomplete_section"

    err["unexpected_field"] = True
    with pytest.raises(ValidationError):
        validate(docs, schema)
