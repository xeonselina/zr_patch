"""Read-only ZR envelope inspection and strict *plaintext* directory parser.

The directory layout is a format hypothesis until independently decoded ZR
bytes pass it. No embedded tables, key material, signing or repacking.
"""

import binascii
from dataclasses import dataclass
import hashlib
import re
import struct
from pathlib import Path

OUTER_SIZE = 608
LABEL = b" " * 32
HEADER = struct.Struct(">4I")
ENTRY = struct.Struct(">16s4I")
DIRECTORY = len(LABEL) + HEADER.size
TRAILER = 16
CRC16_SPEC = {
    "algorithm": "CRC-16/XMODEM",
    "polynomial": "0x1021",
    "initial_value": "0x0000",
    "final_xor": "0x0000",
    "reflect_in": False,
    "reflect_out": False,
    "stored_byte_order": "big",
    "module_coverage": "module[:-2] -> big-endian u16 at module[-2:]",
    "legacy_package_coverage": "body[:-16] -> big-endian u16 at body[-16:-14], followed by 14 zero bytes",
}


def verify_module_crc16(data):
    """Check one standalone module buffer ending in a big-endian CRC-16/XMODEM.

    Establishes internal checksum consistency only, never origin or authenticity.
    """
    view = memoryview(data)
    if len(view) < 3:
        raise ValueError("module buffer too short for payload + 2-byte CRC16")
    stored = int.from_bytes(view[-2:], "big")
    computed = binascii.crc_hqx(view[:-2], 0)
    return {
        "size_bytes": len(view),
        "payload_bytes": len(view) - 2,
        "stored_crc16": f"{stored:04x}",
        "computed_crc16": f"{computed:04x}",
        "valid": computed == stored,
    }


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_verified(path: Path, size: int, digest: str):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"{path.name}: expected regular file, {size} bytes")
    data = path.read_bytes()
    if len(data) != size or sha(data) != digest:
        raise ValueError(f"{path.name}: SHA-256 or size mismatch")
    return data


def body_view(raw):
    body = memoryview(raw)[OUTER_SIZE:]
    if len(body) < DIRECTORY + ENTRY.size + TRAILER or body[:len(LABEL)] != LABEL:
        raise ValueError("invalid ZR envelope length or space label")
    return body


def directory_header(body):
    if len(body) < DIRECTORY or body[:len(LABEL)] != LABEL:
        raise ValueError("missing plaintext body header")
    count, first, r0, r1 = HEADER.unpack_from(body, len(LABEL))
    if (not count or r0 or r1 or first != DIRECTORY + count * ENTRY.size
            or first + 3 * count + TRAILER > len(body)):
        raise ValueError("no valid plaintext BE32 directory; cannot verify MAIN")
    return count, first


def envelope_facts(raw):
    body = body_view(raw)
    try:
        directory_header(body)
    except ValueError:
        visible = False
    else:
        visible = True

    # In the legacy three-index XOR format, two aligned equal plaintext
    # rows of 256 bytes differ by one constant byte after encoding. Test
    # this necessary condition only; never infer a cipher from its absence.
    unit = int.from_bytes(b"\x01" * 256, "little")
    rows = len(body) // 256
    matches = 0
    for i in range(256, (rows - 1) * 256, 256):
        a = int.from_bytes(body[i:i + 256], "little")
        b = int.from_bytes(body[i + 256:i + 512], "little")
        matches += (a ^ b) == (body[i] ^ body[i + 256]) * unit

    def region(name, start, end):
        return {
            "id": name, "address": hex(start), "address_space": "container_file",
            "size_bytes": end - start, "status": "static_verified",
            "anchor_bytes_sha256": sha(memoryview(raw)[start:end]),
            "evidence": [{"command": "python patch.py --check-envelope"}],
        }

    end_label = OUTER_SIZE + len(LABEL)
    return {
        "schema_version": 1,
        "outer_repack_mode": "emulator_only",
        "container_sha256": sha(raw),
        "plaintext_directory_header_visible": visible,
        "aligned_row_pairs_tested": max(0, rows - 2),
        "constant_xor_row_pairs": matches,
        "regions": [
            region("outer_header", 0, OUTER_SIZE),
            region("space_label", OUTER_SIZE, end_label),
            region("body_after_label", end_label, len(raw)),
        ],
    }


@dataclass(frozen=True)
class Directory:
    modules: list[dict]
    main: memoryview  # Includes the stored big-endian CRC.
    body_sha256: str

    def report(self):
        return {"body_sha256": self.body_sha256, "modules": self.modules,
                "main_module_sha256": sha(self.main), "main_payload_sha256": sha(self.main[:-2])}


def zr_tail(digest):
    """Compute the 12-byte MSVC LCG tail derived from digest[0] (steps 20..31)."""
    if len(digest) != 20:
        raise ValueError("expected 20-byte SHA-1 digest")
    state = digest[0]
    out = bytearray()
    for step in range(32):
        state = (214013 * state + 2531011) & 0xffffffff
        if step >= 20:
            out.append((state >> 16) & 0xff)
    return bytes(out)


def _parse_with_layout(body, count, cursor, aligned16):
    limit = len(body) - TRAILER
    modules = []
    names = set()
    candidates = []
    for index in range(count):
        field, offset, size, r0, r1 = ENTRY.unpack_from(body, DIRECTORY + index * ENTRY.size)
        name = field.rstrip(b"\0").decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name) or name in names:
            raise ValueError(f"entry {index}: invalid or duplicate module name")
        names.add(name)
        expected = ((cursor + 15) & ~15) if aligned16 else cursor
        if r0 or r1 or offset != expected or size < 3 or offset + size > limit:
            raise ValueError(f"entry {index}: invalid module bounds or reserved words")
        if aligned16 and any(body[cursor:offset]):
            raise ValueError(f"entry {index}: nonzero alignment padding")
        cursor = offset + size
        module = body[offset:cursor]
        crc = int.from_bytes(module[-2:], "big")
        if binascii.crc_hqx(module[:-2], 0) != crc:
            raise ValueError(f"entry {index}: module CRC16 mismatch")
        modules.append({
            "name": name, "body_offset": offset, "size_bytes": size,
            "crc16": f"{crc:04x}", "sha256": sha(module),
        })
        if re.fullmatch(r"eg\d{4}_[a-zA-Z0-9]+(?:\.bi?)?|MAIN(?:\.bi)?", name):
            candidates.append(module)
    end = ((cursor + 15) & ~15) if aligned16 else cursor
    if end != limit or (aligned16 and any(body[cursor:limit])) or body[-14:] != bytes(14):
        raise ValueError("unexpected trailer or unaccounted bytes")
    if binascii.crc_hqx(body[:limit], 0) != int.from_bytes(body[limit:limit + 2], "big"):
        raise ValueError("body CRC16 mismatch")
    if len(candidates) != 1:
        raise ValueError("missing or ambiguous MAIN module")
    return Directory(modules, candidates[0], sha(body))


def parse_plaintext(data, *, layout="auto"):
    """Parse either legacy contiguous or modern 16-byte aligned plaintext body."""
    if layout not in ("auto", "contiguous", "aligned16"):
        raise ValueError(f"unsupported layout: {layout!r}")
    body = memoryview(data)
    count, cursor = directory_header(body)
    if layout == "contiguous":
        return _parse_with_layout(body, count, cursor, False)
    if layout == "aligned16":
        return _parse_with_layout(body, count, cursor, True)
    try:
        return _parse_with_layout(body, count, cursor, False)
    except ValueError as err_contig:
        try:
            return _parse_with_layout(body, count, cursor, True)
        except ValueError:
            raise err_contig from None


def extract_main(root, directory):
    """Only create new files. Never follow a local output symlink or overwrite."""
    stock = root / ".local" / "stock"
    for folder in (stock.parent, stock):
        if folder.is_symlink():
            raise ValueError(f"refusing symlink: {folder.name}")
        folder.mkdir(mode=0o700, exist_ok=True)
    outputs = [(stock / "MAIN.bi", directory.main), (stock / "MAIN.bin", directory.main[:-2])]
    created = []
    try:
        for path, data in outputs:
            with path.open("xb") as stream:
                created.append(path)
                path.chmod(0o600)
                if stream.write(data) != len(data):
                    raise OSError("short write")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != sha(data):
                    raise OSError(f"read-back mismatch: {path.name}")
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
