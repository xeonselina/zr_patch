"""Day-0 fail-closed offline ZR C 2.00 decryption and integrity verification.

Accepts user-supplied 48-byte AES-256-CTR material (32B key + 16B initial counter),
validates the complete 16-byte aligned plaintext container and all CRC-16/XMODEM
fields, optionally verifies outer SHA-1 + LCG + bit-exact round-trip against the
stock container, and exports .local/stock/body.dec exclusively on explicit opt-in.

Read-only verification only: never generates modified or flashable firmware.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patch import stock_input
from patches.zr_package.package import (
    LABEL, OUTER_SIZE, parse_plaintext, sha, zr_tail,
)
from tools.check_facts import ROOT, load_json


def load_material(path: Path, expected_bytes: int):
    """Read raw binary or ASCII hex material; never print raw secret bytes."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular material file: {path.name}")
    raw = path.read_bytes()
    if len(raw) == expected_bytes:
        return raw
    try:
        text = "".join(raw.decode("ascii").split())
        decoded = bytes.fromhex(text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{path.name}: expected {expected_bytes} raw bytes or {expected_bytes * 2} hex chars") from exc
    if len(decoded) != expected_bytes:
        raise ValueError(f"{path.name}: expected {expected_bytes} bytes after hex decode, got {len(decoded)}")
    return decoded


def zr_aes_ctr(body: bytes, material: bytes) -> bytes:
    """Apply AES-256-CTR skipping the 32-byte plaintext space label (seek 2 blocks)."""
    if len(material) != 48:
        raise ValueError("material must be 48 bytes (32B AES-256 key + 16B counter)")
    if len(body) < len(LABEL) or body[:len(LABEL)] != LABEL:
        raise ValueError("invalid ZR body space label")
    enc = Cipher(algorithms.AES(material[:32]), modes.CTR(material[32:])).encryptor()
    enc.update(bytes(len(LABEL)))
    return bytes(LABEL) + enc.update(body[len(LABEL):]) + enc.finalize()


def verify_outer_digest(raw: bytes, plain_body: bytes, suffix: bytes):
    """Check outer reverse header, SHA-1(plain_body || suffix), and 12B MSVC LCG tail."""
    if len(suffix) != 8:
        raise ValueError("digest suffix must be 8 bytes")
    if raw[0x220:0x240] != raw[:0x20][::-1]:
        raise ValueError("outer reverse header mismatch at 0x220..0x240")
    digest = hashlib.sha1(plain_body + suffix).digest()
    if raw[0x240:0x254] != digest:
        raise ValueError("outer SHA-1 digest mismatch at 0x240..0x254")
    if raw[0x254:0x260] != zr_tail(digest):
        raise ValueError("outer 12-byte MSVC LCG tail mismatch at 0x254..0x260")
    return {"digest_sha1": digest.hex(), "tail_hex": raw[0x254:0x260].hex(), "verified": True}


def solve_suffix_from_seed(raw: bytes, plain_body: bytes, seed: bytes, multipliers=(0x260, 0xD3)):
    """Search the 2*256*256 LCG suffix space in memory against the stock outer digest."""
    if len(seed) != 8:
        raise ValueError("seed must be 8 bytes")
    want = raw[0x240:0x254]
    base = hashlib.sha1(plain_body)
    for mul in multipliers:
        for a in range(256):
            step0 = (a * mul) & 0xFFFFFFFF
            for b in range(256):
                acc, step = b, step0
                suf = bytearray(8)
                for i in range(8):
                    acc = (acc + step) & 0xFFFFFFFF
                    suf[i] = seed[i] ^ (acc & 0xFF)
                    step = (step + a) & 0xFFFFFFFF
                h = base.copy()
                h.update(suf)
                if h.digest() == want:
                    suffix = bytes(suf)
                    verify_outer_digest(raw, plain_body, suffix)
                    return {"mul": hex(mul), "a": a, "b": b, "suffix_sha256": sha(suffix)}, suffix
    raise ValueError("no matching 8-byte suffix found in candidate space")


def verify_against_directory(directory, expected_sections):
    """Cross-check decoded directory entries against facts/zr200-directory.json."""
    if len(directory.modules) != len(expected_sections):
        raise ValueError("decoded section count differs from zr200-directory.json")
    for mod, exp in zip(directory.modules, expected_sections):
        if (mod["name"] != exp["name"] or mod["body_offset"] != exp["payload_offset"]
                or mod["size_bytes"] != exp["size"]):
            raise ValueError(f"decoded section mismatch for {mod['name']} vs {exp['name']}")


def unpack_and_verify(raw: bytes, material: bytes, *, expected_sections=None,
                      key_sha256=None, iv_sha256=None, suffix=None,
                      solve_seed=None, check_roundtrip=True):
    """Decode stock container in memory and verify all integrity checks."""
    key_digest, iv_digest = sha(material[:32]), sha(material[32:])
    if key_sha256 is not None and key_digest != key_sha256.lower():
        raise ValueError("AES-256 key SHA-256 differs from pinned fingerprint")
    if iv_sha256 is not None and iv_digest != iv_sha256.lower():
        raise ValueError("AES-256 IV SHA-256 differs from pinned fingerprint")
    plain_body = zr_aes_ctr(raw[OUTER_SIZE:], material)
    directory = parse_plaintext(plain_body, layout="aligned16")
    if expected_sections is not None:
        verify_against_directory(directory, expected_sections)

    roundtrip_ok = False
    if check_roundtrip:
        rebuilt = raw[:OUTER_SIZE] + zr_aes_ctr(plain_body, material)
        if rebuilt != raw:
            raise ValueError("bit-exact AES-256-CTR round-trip self-test failed")
        roundtrip_ok = True

    outer = None
    solved = None
    if suffix is not None:
        outer = verify_outer_digest(raw, plain_body, suffix)
    elif solve_seed is not None:
        solved, found = solve_suffix_from_seed(raw, plain_body, solve_seed)
        outer = verify_outer_digest(raw, plain_body, found)

    report = {
        "container_sha256": sha(raw),
        "key_sha256": key_digest,
        "iv_sha256": iv_digest,
        "layout": "aligned16",
        "directory": directory.report(),
        "bit_exact_roundtrip_verified": roundtrip_ok,
        "outer_digest": outer,
        "solved_suffix_meta": solved,
        "flashable": False,
    }
    return plain_body, directory, report


def export_body(root: Path, plain_body: bytes) -> Path:
    """Exclusively write .local/stock/body.dec with 0600 permissions; never overwrite."""
    stock = root / ".local" / "stock"
    for folder in (stock.parent, stock):
        if folder.is_symlink():
            raise ValueError(f"refusing symlink: {folder.name}")
        folder.mkdir(mode=0o700, exist_ok=True)
    target = stock / "body.dec"
    if target.is_symlink() or target.exists():
        raise FileExistsError(f"refusing to overwrite existing {target.name}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            if stream.write(plain_body) != len(plain_body):
                raise OSError("short write")
        with target.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != sha(plain_body):
                raise OSError("read-back SHA-256 mismatch")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--key-file", type=Path, required=True, help="local 48-byte AES key+IV file (raw or hex)")
    parser.add_argument("--key-sha256", help="optional expected SHA-256 of the 32-byte AES key")
    parser.add_argument("--iv-sha256", help="optional expected SHA-256 of the 16-byte initial counter")
    parser.add_argument("--suffix-file", type=Path, help="optional local 8-byte digest suffix file (raw or hex)")
    parser.add_argument("--solve-suffix-seed", help="optional 16-hex-char ChkLib seed to verify suffix in memory")
    parser.add_argument("--write-body", action="store_true", help="exclusively export .local/stock/body.dec")
    args = parser.parse_args(argv)
    if args.suffix_file and args.solve_suffix_seed:
        parser.error("pass at most one of --suffix-file or --solve-suffix-seed")
    try:
        raw = stock_input()
        material = load_material(args.key_file, 48)
        suffix = load_material(args.suffix_file, 8) if args.suffix_file else None
        seed = bytes.fromhex(args.solve_suffix_seed) if args.solve_suffix_seed else None
        expected = load_json(ROOT / "facts/zr200-directory.json")["sections"]
        plain_body, _, report = unpack_and_verify(
            raw, material, expected_sections=expected,
            key_sha256=args.key_sha256, iv_sha256=args.iv_sha256,
            suffix=suffix, solve_seed=seed, check_roundtrip=True,
        )
        if args.write_body:
            out_path = export_body(ROOT, plain_body)
            report["exported_body"] = str(out_path.relative_to(ROOT))
            body_sha = report["directory"]["body_sha256"]
            report["next_commands"] = [
                f".venv/bin/python patch.py --check --decoded-body-sha256 {body_sha}",
                f".venv/bin/python patch.py --extract-main --decoded-body-sha256 {body_sha}",
                f".venv/bin/python tools/scan_base.py --write --require-main --decoded-body-sha256 {body_sha}",
                ".venv/bin/python tools/gate.py --require-main",
            ]
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
