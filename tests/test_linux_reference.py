"""Synthetic CA source, archive and newc fixtures; no firmware or GPL files."""

import io
import tarfile

import pytest
from jsonschema import ValidationError

from tools.check_facts import ROOT, load_json, validate, validate_linux_reference
from tools.zr200_linux_reference import REPORT, check_nodes, compare_bundle, members, public_pems


def newc(name, payload, mode=0o100644, rdev=(0, 0)):
    fields = [0] * 13
    fields[1], fields[6], fields[11] = mode, len(payload), len(name) + 1
    fields[9:11] = rdev
    header = b"070701" + b"".join(b"%08x" % n for n in fields) + name + b"\0"
    return header + bytes(-len(header) % 4) + payload + bytes(-len(payload) % 4)


def nss(name, value):
    label = b'CKA_LABEL UTF8 "' + name + b'"\n'
    return (b"CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE\n" + label
            + b"CKA_VALUE MULTILINE_OCTAL\n" + value + b"\nEND\n\n"
            + b"CKA_CLASS CK_OBJECT_CLASS CKO_NSS_TRUST\n" + label
            + b"CKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR\n\n")


def test_public_order_exclusions_and_partial_certificate():
    source = nss(b"Z", rb"\132") + nss(b"A", rb"\101") + nss(b"B", rb"\102")
    pems = public_pems(source, b'"B" # excluded\n')
    assert len(pems) == 2 and b"\nQQ==\n" in pems[0] and b"\nWg==\n" in pems[1]
    name = b"etc/ssl/certs/ca-certificates.crt"
    data = pems[0] + pems[1][:11] + b"!"
    record = compare_bundle(newc(name, data), 0, pems)
    assert record["complete_prefix_certificates"] == 1
    assert record["common_prefix_bytes"] == len(pems[0]) + 11
    assert record["unmatched_suffix_bytes"] == 1
    with pytest.raises(ValueError, match="no complete"):
        compare_bundle(newc(name, b"bad"), 0, pems)
    with pytest.raises(ValueError, match="identity or extent"):
        compare_bundle(newc(name, data)[:-8], 0, pems)


def test_reject_malformed_or_ambiguous_reference():
    with pytest.raises(ValueError, match="malformed"):
        public_pems(nss(b"A", rb"\999"), b"")
    with pytest.raises(ValueError, match="ambiguous"):
        public_pems(nss(b"A B", rb"\101") + nss(b"A_B", rb"\102"), b"")


def test_device_metadata_includes_major_minor_and_permissions():
    data = newc(b"dev", b"", 0o40755) + newc(b"dev/console", b"", 0o20600, (5, 1))
    directory = (b"dev", 0o40755, 0, 0, 0, 0)
    console = (b"dev/console", 0o20600, 0, 0, 5, 1)
    assert check_nodes(data, [directory, console]) == 2
    with pytest.raises(ValueError, match="defaults"):
        check_nodes(data, [directory, console[:-1] + (2,)])
    with pytest.raises(ValueError, match="invalid"):
        check_nodes(data[:-1], [directory, console])


def test_named_tar_members_only():
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w:xz") as archive:
        member = tarfile.TarInfo("sample")
        member.size = 3
        archive.addfile(member, io.BytesIO(b"abc"))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "sample"
        archive.addfile(link)
    assert members(blob.getvalue(), {"sample"}) == {"sample": b"abc"}
    with pytest.raises(ValueError, match="missing"):
        members(blob.getvalue(), {"unknown"})
    with pytest.raises(ValueError, match="invalid"):
        members(blob.getvalue(), {"link"})


def test_oss_snapshot_is_closed_and_bound():
    docs = {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}
    ref = docs[REPORT]
    validate_linux_reference(docs)
    ref["ca_bundle"]["unmatched_suffix_bytes"] += 1
    with pytest.raises(ValueError, match="inconsistent"):
        validate_linux_reference(docs)
    ref["rootfs_sample_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="input mismatch"):
        validate_linux_reference(docs)
    ref["ca_bundle"]["payload"] = "unexpected field"
    with pytest.raises(ValidationError):
        validate(docs, load_json(ROOT / "schemas/facts.schema.json"))
