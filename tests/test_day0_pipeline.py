"""Synthetic tests for modern 16B-aligned containers, Day-0 AES-CTR unpack, and ChkLib facts."""

import binascii
import hashlib
import struct

import pytest
from jsonschema import ValidationError

from patches.zr_package.package import (
    OUTER_SIZE, parse_plaintext, sha, zr_tail,
)
from tools.check_facts import ROOT, load_json, validate, validate_chklib_analysis
from tools.zr200_day0_unpack import (
    export_body, load_material, solve_suffix_from_seed, unpack_and_verify, zr_aes_ctr,
)


def aligned16_body(modules):
    header = 48 + 32 * len(modules)
    out = bytearray(b" " * 32 + struct.pack(">4I", len(modules), header, 0, 0) + bytes(header - 48))
    expected_sections = []
    for idx, (name, payload) in enumerate(modules):
        offset = (len(out) + 15) & ~15
        out += bytes(offset - len(out))
        crc = binascii.crc_hqx(payload, 0).to_bytes(2, "big")
        out += payload + crc
        size = len(payload) + 2
        struct.pack_into(">16s4I", out, 48 + idx * 32, name, offset, size, 0, 0)
        expected_sections.append({"name": name.decode("ascii"), "payload_offset": offset, "size": size})
    out += bytes((-len(out)) % 16)
    out += binascii.crc_hqx(out, 0).to_bytes(2, "big") + bytes(14)
    return bytes(out), expected_sections


def synthetic_package(modules, material, seed, mul=0x260, a=17, b=42):
    plain_body, expected = aligned16_body(modules)
    acc, step = b, (a * mul) & 0xFFFFFFFF
    suffix = bytearray(8)
    for i in range(8):
        acc = (acc + step) & 0xFFFFFFFF
        suffix[i] = seed[i] ^ (acc & 0xFF)
        step = (step + a) & 0xFFFFFFFF
    suffix = bytes(suffix)

    hdr = bytearray(OUTER_SIZE)
    hdr[0:0x20] = bytes(range(32))
    hdr[0x220:0x240] = hdr[0:0x20][::-1]
    digest = hashlib.sha1(plain_body + suffix).digest()
    hdr[0x240:0x254] = digest
    hdr[0x254:0x260] = zr_tail(digest)
    raw = bytes(hdr) + zr_aes_ctr(plain_body, material)
    return raw, plain_body, expected, suffix


def test_aligned16_plaintext_parser_and_padding_rejection():
    body, _ = aligned16_body([
        (b"ex2210_010100.b", b"mcu12"),
        (b"eg2210_0200i0.b", b"main-payload-bytes"),
    ])
    parsed = parse_plaintext(body, layout="aligned16")
    assert len(parsed.modules) == 2
    assert parsed.modules[0]["body_offset"] == 112  # 48 + 2*32
    assert parsed.modules[1]["body_offset"] == 128  # aligned up from 112 + 7 = 119
    assert parse_plaintext(body, layout="auto").report() == parsed.report()

    with pytest.raises(ValueError, match="bounds"):
        parse_plaintext(body, layout="contiguous")

    # Nonzero alignment padding byte must be rejected even if body CRC is recomputed.
    bad = bytearray(body)
    bad[120] = 0xFF
    bad[-16:-14] = binascii.crc_hqx(bad[:-16], 0).to_bytes(2, "big")
    with pytest.raises(ValueError, match="padding"):
        parse_plaintext(bad, layout="aligned16")

    # Nonzero final alignment padding before trailer must be rejected.
    bad_end = bytearray(body)
    bad_end[-17] = 0x01
    bad_end[-16:-14] = binascii.crc_hqx(bad_end[:-16], 0).to_bytes(2, "big")
    with pytest.raises(ValueError, match="trailer"):
        parse_plaintext(bad_end, layout="aligned16")


def test_day0_unpack_roundtrip_and_suffix_solver(tmp_path):
    material = bytes(range(48))
    seed = bytes.fromhex("0102030405060708")
    raw, plain, expected, suffix = synthetic_package(
        [(b"ex2210_010100.b", b"abc"), (b"eg2210_0200i0.b", b"synthetic-main-os")],
        material, seed, mul=0x260, a=7, b=13,
    )

    # Full unpack + pinned key/IV digests + suffix file + bit-exact roundtrip.
    out_plain, _, report = unpack_and_verify(
        raw, material, expected_sections=expected,
        key_sha256=sha(material[:32]), iv_sha256=sha(material[32:]),
        suffix=suffix, check_roundtrip=True,
    )
    assert out_plain == plain
    assert report["bit_exact_roundtrip_verified"] is True
    assert report["outer_digest"]["verified"] is True
    assert report["flashable"] is False

    # Suffix solver recovers synthetic (a=7, b=13) in memory.
    meta, found = solve_suffix_from_seed(raw, plain, seed, multipliers=(0x260,))
    assert found == suffix and meta["a"] == 7 and meta["b"] == 13

    # Wrong key or wrong fingerprint fails closed.
    bad_mat = bytes([material[0] ^ 1]) + material[1:]
    with pytest.raises(ValueError):
        unpack_and_verify(raw, bad_mat, expected_sections=expected)
    with pytest.raises(ValueError, match="pinned fingerprint"):
        unpack_and_verify(raw, material, key_sha256="0" * 64)

    # Hex and raw material loader + exclusive export + symlink/overwrite refusal.
    hex_key = tmp_path / "k.txt"
    hex_key.write_text(material.hex() + "\n", encoding="utf-8")
    assert load_material(hex_key, 48) == material

    exported = export_body(tmp_path, plain)
    assert exported.read_bytes() == plain
    with pytest.raises(FileExistsError):
        export_body(tmp_path, plain)

    sym_root = tmp_path / "sym"
    sym_root.mkdir()
    (sym_root / ".local").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        export_body(sym_root, plain)


def test_chklib_analysis_schema_and_cross_checks():
    docs = {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}
    schema = load_json(ROOT / "schemas/facts.schema.json")
    validate(docs, schema)
    validate_chklib_analysis(docs)

    docs["zr200-chklib-analysis.json"]["verified_legacy_models"][0]["index_a"] = 0
    with pytest.raises(ValueError, match="index mismatch"):
        validate_chklib_analysis(docs)

    docs["zr200-chklib-analysis.json"]["zr200_status"]["status"] = "static_verified"
    with pytest.raises(ValidationError):
        validate(docs, schema)
