"""Compare existing CPIO samples to Nikon's published GPL archive, in memory."""

import argparse
import base64
import io
import json
from pathlib import Path
import re
import stat
import sys
import tarfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patches.zr_package.package import read_verified, sha
from tools.check_facts import ROOT, load_json, validate, verify_input
from tools.zr200_evidence import strict_newc

REPORT = "zr200-linux-reference.json"
ARCHIVE = ROOT / "reference/nikon-oss/ZR_v2.00-GPL_sources.tar.xz"
ARCHIVE_SHA = "876ec9b7baf279fabf2e2fbd9f1d6bdb53da250e096949703d5d1c94973f518d"
CA = "ZR_archives/ca-certificates-20190110.tar.xz"
LINUX = "ZR_archives/linux-src-4.14.tar.xz"
MOZILLA = "ca-certificates-20190110/ca-certificates-20190110/mozilla/"
KERNEL = "linux-src-4.14/linux-4.14/"


def members(blob, names):
    """Only read named regular members of the pinned archive, never run scripts."""
    result = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r|xz") as archive:
        for member in archive:
            if member.name not in names:
                continue
            if not member.isfile() or member.name in result:
                raise ValueError("invalid or duplicate source member")
            result[member.name] = archive.extractfile(member).read()
    if result.keys() != set(names):
        raise ValueError("missing source member")
    return result


def public_pems(certdata, blacklist):
    """Reference ordering hypothesis: bytewise sort of the published .crt names."""
    excluded = {s.partition(b"#")[0].strip() for s in blacklist.splitlines()}
    trusted, certs = set(), {}
    for obj in re.split(rb"(?m)^CKA_CLASS CK_OBJECT_CLASS ", certdata)[1:]:
        label = re.search(rb'(?m)^CKA_LABEL UTF8 "(.+)"$', obj)
        if not label:
            continue
        name = label[1]
        if obj.startswith(b"CKO_NSS_TRUST\n"):
            if (b'"' + name + b'"' not in excluded and
                    b"CKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR" in obj.splitlines()):
                trusted.add(name)
        elif obj.startswith(b"CKO_CERTIFICATE\n"):
            value = re.search(rb"(?ms)^CKA_VALUE MULTILINE_OCTAL\n(.*?)^END$", obj)
            if not value or name in certs or not re.fullmatch(rb"(?:\\[0-3][0-7]{2}|\n)+", value[1]):
                raise ValueError("ambiguous or malformed NSS certificate")
            certs[name] = bytes(int(x, 8) for x in re.findall(rb"\\([0-3][0-7]{2})", value[1]))
    if not trusted or not trusted.issubset(certs):
        raise ValueError("incomplete NSS certificate set")
    files = {}
    for name in trusted:
        filename = name.translate(bytes.maketrans(b"/ (),", b"__==_")) + b".crt"
        if filename in files or b"\\" in filename:
            raise ValueError("ambiguous certificate filename")
        encoded = base64.b64encode(certs[name])
        lines = b"\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
        files[filename] = b"-----BEGIN CERTIFICATE-----\n" + lines + b"\n-----END CERTIFICATE-----\n"
    return [files[key] for key in sorted(files)]


def compare_bundle(sample, pos, pems):
    """Use newc's declared length, without treating its trailing padding as payload."""
    header = sample[pos:pos + 110]
    if not re.fullmatch(rb"070701[0-9a-fA-F]{96}00000000", header):
        raise ValueError("missing CA bundle header")
    size, namesize = int(header[54:62], 16), int(header[94:102], 16)
    name_end = pos + 110 + namesize
    start = (name_end + 3) & ~3
    if (not stat.S_ISREG(int(header[14:22], 16)) or start + size > len(sample)
            or sample[pos + 110:name_end] != b"etc/ssl/certs/ca-certificates.crt\0"):
        raise ValueError("unexpected CA bundle identity or extent")
    payload = sample[start:start + size]
    reference = b"".join(pems)
    common = next((i for i, (a, b) in enumerate(zip(payload, reference)) if a != b),
                  min(len(payload), len(reference)))
    complete = end = 0
    for pem in pems:
        end += len(pem)
        if end > common:
            break
        complete += 1
    if not complete:
        raise ValueError("no complete reference certificate matched")
    return {
        "reference_sha256": sha(reference), "reference_bytes": len(reference),
        "reference_certificates": len(pems), "declared_bytes": size,
        "payload_start": start, "common_prefix_bytes": common,
        "common_prefix_sha256": sha(payload[:common]), "complete_prefix_certificates": complete,
        "unmatched_suffix_bytes": size - common,
    }


def default_nodes(sources):
    required = {b"CONFIG_ARM64=y", b"CONFIG_BLK_DEV_INITRD=y",
                b'CONFIG_INITRAMFS_SOURCE=""', b"CONFIG_RD_GZIP=y"}
    for config in (".config", "arch/arm64/configs/nikon-xxx_defconfig"):
        if not required.issubset(sources[KERNEL + config].splitlines()):
            raise ValueError("unexpected Linux initramfs configuration")
    make = sources[KERNEL + "usr/Makefile"]
    if (b'$(filter-out "",$(CONFIG_INITRAMFS_SOURCE))' not in make
            or b"$(shell echo $(CONFIG_INITRAMFS_SOURCE)),-d)" not in make):
        raise ValueError("default archive selection not established")
    script = sources[KERNEL + "scripts/gen_initramfs_list.sh"]
    block = re.search(rb"(?ms)^default_initramfs\(\) \{\n(.*?)^\s*EOF$", script)
    if not block:
        raise ValueError("missing Linux default archive list")
    result = []
    for line in block[1].splitlines():
        fields = line.strip().split()
        if not fields or fields[0].startswith(b"#") or fields[0] == b"cat":
            continue
        kind, path, mode, uid, gid, *device = fields
        if kind == b"dir" and not device:
            file_type, major, minor = stat.S_IFDIR, 0, 0
        elif kind == b"nod" and len(device) == 3 and device[0] == b"c":
            file_type, major, minor = stat.S_IFCHR, int(device[1]), int(device[2])
        else:
            raise ValueError("unsupported Linux default node")
        result.append((path.removeprefix(b"/"), file_type | int(mode, 8), int(uid), int(gid), major, minor))
    return result


def check_nodes(sample, expected):
    nodes = []
    pos = 0
    while pos < len(sample):
        end = strict_newc(sample, pos)
        if end is None:
            raise ValueError("invalid device CPIO prefix")
        fields = [int(sample[j:j + 8], 16) for j in range(pos + 6, pos + 110, 8)]
        if fields[6]:
            raise ValueError("unexpected device CPIO payload")
        name = sample[pos + 110:pos + 110 + fields[11] - 1]
        nodes.append((name, fields[1], fields[2], fields[3], fields[9], fields[10]))
        pos = end
    if not nodes or nodes != expected:
        raise ValueError("device CPIO does not match Linux defaults")
    return len(nodes)


def collect(documents):
    inputs = documents["zr200-symbols-seed.json"]["artifacts"]
    base = ROOT / "recovered"
    if base.is_symlink() or ARCHIVE.parent.is_symlink() or ARCHIVE.parent.parent.is_symlink():
        raise ValueError("symlinked source or sample directory")

    def sample(name):
        return read_verified(base / name, inputs[name]["size_bytes"], inputs[name]["sha256"])

    outer = members(read_verified(ARCHIVE, 123649884, ARCHIVE_SHA), {CA, LINUX})
    ca = members(outer[CA], {MOZILLA + "certdata.txt", MOZILLA + "blacklist.txt"})
    kernel = members(outer[LINUX], {KERNEL + f for f in (
        ".config", "arch/arm64/configs/nikon-xxx_defconfig", "usr/Makefile", "scripts/gen_initramfs_list.sh")})
    pems = public_pems(ca[MOZILLA + "certdata.txt"], ca[MOZILLA + "blacklist.txt"])
    rootfs = sample("zr200_rootfs_prefix.cpio")
    pos = documents["zr200-stage-b-evidence.json"]["cpio"]["strict_end_exclusive"]
    return {
        "schema_version": 1, "container_sha256": documents["input.json"]["sha256"],
        "archive_sha256": ARCHIVE_SHA, "linux_source_sha256": sha(outer[LINUX]),
        "ca_source_sha256": sha(outer[CA]), "rootfs_sample_sha256": sha(rootfs),
        "dev_sample_sha256": inputs["zr200_cpio_plain.bin"]["sha256"],
        "default_nodes_matched": check_nodes(sample("zr200_cpio_plain.bin"), default_nodes(kernel)),
        "ca_bundle": compare_bundle(rootfs, pos, pems),
        "evidence": [{"command": "python tools/zr200_linux_reference.py --check"}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true", help="create only; never overwrite")
    args = parser.parse_args()
    facts = ROOT / "facts"
    docs = {p.name: load_json(p) for p in facts.glob("*.json")}
    schema = load_json(ROOT / "schemas/facts.schema.json")
    verify_input(ROOT / "ZR__0200.bin", docs["input.json"])
    report = collect(docs)
    validate(docs | {REPORT: report}, schema)
    if args.write:
        with (facts / REPORT).open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    elif docs.get(REPORT) != report:
        raise ValueError("Linux reference observation missing or changed")
    ca = report["ca_bundle"]
    print(f"Public reference: {ca['common_prefix_bytes']} matching bytes, "
          f"{ca['complete_prefix_certificates']} complete certificates, "
          f"{report['default_nodes_matched']} matching default nodes")


if __name__ == "__main__":
    main()
