"""All directory bytes are generated locally; no stock input is read."""

import binascii
import hashlib
import struct

import pytest

import patch
from patches.zr_package.package import (
    body_view, envelope_facts, extract_main, parse_plaintext, read_verified,
)
from tools.scan_base import generate, scan_main, verify_exports


def checked(data):
    return data + struct.pack(">H", binascii.crc_hqx(data, 0))


def fixture_body(modules):
    first = 48 + len(modules) * 32
    directory = b" " * 32 + struct.pack(">4I", len(modules), first, 0, 0)
    data = b""
    for name, payload in modules:
        directory += struct.pack(">16s4I", name, first + len(data), len(payload) + 2, 0, 0)
        data += checked(payload)
    return checked(directory + data) + bytes(14)


@pytest.fixture
def body():
    return fixture_body([(b"aux.bi", b"aux"), (b"eg1234_0200a0.bi", b"123456789")])


def test_known_crc_and_offsets(body):
    directory = parse_plaintext(body)
    assert directory.main == b"123456789\x31\xc3"  # CRC-16/XMODEM test vector
    assert [m["body_offset"] for m in directory.modules] == [112, 117]
    assert directory.modules[1]["crc16"] == "31c3"
    assert directory.modules[1]["sha256"] == hashlib.sha256(directory.main).hexdigest()
    assert directory.report()["main_payload_sha256"] == hashlib.sha256(b"123456789").hexdigest()


@pytest.mark.parametrize("index", [0, 32, 39, 47, 50, 67, 71, 79, 112, -17, -16, -1])
def test_corruption_is_rejected(body, index):
    corrupt = bytearray(body)
    corrupt[index] ^= 1
    with pytest.raises(ValueError):
        parse_plaintext(corrupt)


def test_module_crc_checked_even_when_body_crc_valid(body):
    corrupt = bytearray(body[:-16])
    corrupt[112] ^= 1
    with pytest.raises(ValueError, match="module CRC16"):
        parse_plaintext(checked(corrupt) + bytes(14))


@pytest.mark.parametrize("names", [[b"aux"], [b"MAIN", b"MAIN"], [b"MAIN", b"eg4321_0200a1.bi"],
                                    [b"MAIN", b"../data"], [b"MAIN", b"a\0b"]])
def test_invalid_identities(names):
    with pytest.raises(ValueError):
        parse_plaintext(fixture_body([(name, b"data") for name in names]))


def test_envelope_and_blocked_inventory(body):
    with pytest.raises(ValueError):
        body_view(bytes(608) + b"!" + body[1:])
    with pytest.raises(ValueError):
        parse_plaintext(body[:40])
    raw = bytes(608) + b" " * 32 + bytes(1024)
    layout = envelope_facts(raw)
    assert layout["outer_repack_mode"] == "emulator_only"
    assert [r["size_bytes"] for r in layout["regions"]] == [608, 32, 1024]
    assert not layout["plaintext_directory_header_visible"]
    inventory = generate(raw)
    assert inventory["memory-map.json"]["directory"] is None
    assert inventory["caves.json"]["scan_status"] == "blocked_no_verified_main"
    with pytest.raises(ValueError, match="unavailable"):
        generate(raw, require_main=True)


def test_extraction_is_exclusive_and_rolls_back(body, tmp_path):
    stock = tmp_path / ".local/stock"
    stock.mkdir(parents=True)
    existing = stock / "MAIN.bin"
    existing.write_bytes(b"unchanged")
    with pytest.raises(FileExistsError):
        extract_main(tmp_path, parse_plaintext(body))
    assert existing.read_bytes() == b"unchanged"
    assert not (stock / "MAIN.bi").exists()


def test_reject_symlink_output_and_wrong_input(body, tmp_path):
    (tmp_path / ".local").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        extract_main(tmp_path, parse_plaintext(body))
    sample = tmp_path / "sample"
    sample.write_bytes(body)
    with pytest.raises(ValueError, match="SHA-256"):
        read_verified(sample, len(body), "0" * 64)


def test_cli_separates_external_input_and_checks_before_write(body, tmp_path, monkeypatch):
    stock = tmp_path / ".local/stock"
    stock.mkdir(parents=True)
    monkeypatch.setattr(patch, "ROOT", tmp_path)
    monkeypatch.setattr(patch, "stock_input", lambda: bytes(608) + b" " * 32 + bytes(len(body) - 32))
    (stock / "body.dec").write_bytes(body)
    assert patch.main(["--check"]) != 0
    assert patch.main(["--extract-main"]) != 0
    assert patch.main(["--extract-main", "--decoded-body-sha256", "0" * 64]) != 0
    assert not list(stock.glob("MAIN.*"))
    args = ["--decoded-body-sha256", hashlib.sha256(body).hexdigest()]
    assert patch.main(["--check", *args]) == 0
    assert not list(stock.glob("MAIN.*"))
    assert patch.main(["--extract-main", *args]) == 0
    assert (stock / "MAIN.bi").read_bytes() == checked(b"123456789")
    assert (stock / "MAIN.bin").read_bytes() == b"123456789"
    metadata = parse_plaintext(body).report()
    verify_exports(tmp_path, metadata)
    (stock / "MAIN.bin").write_bytes(b"123456780")
    with pytest.raises(ValueError, match="SHA-256"):
        verify_exports(tmp_path, metadata)


def test_scan_threshold_maximal_runs_tail_and_identity():
    data = bytes(65535) + b"x" + bytes(65536) + b"C 2.00\0NIKON ZR" + bytes(65537)
    padding, symbols = scan_main(memoryview(data))
    assert [row["size_bytes"] for row in padding] == [65536, 65537]
    assert all(row["status"] == "hypothesis" for row in padding)
    assert len(symbols) == 1  # identity is outside the tail window
    assert symbols[0]["anchor_bytes_sha256"] == hashlib.sha256(b"C 2.00").hexdigest()
    assert scan_main(b"12.00\0" + b"2.001\0")[1] == []
    assert scan_main(b"tail\0NIKON ZR")[1][0]["address"] == "0x5"


def test_generated_scan_excludes_crc():
    payload = b"C 2.00\0" + bytes(65536)
    report = generate(bytes(608) + fixture_body([(b"MAIN", payload)]), require_main=True)
    assert report["caves.json"]["caves"][0]["size_bytes"] == 65537
    assert report["symbols.json"]["main_sha256"] == hashlib.sha256(payload).hexdigest()
    assert report["memory-map.json"]["directory"]["source"] == "stock_body"
