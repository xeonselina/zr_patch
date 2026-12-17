import hashlib

import pytest
from jsonschema import ValidationError

from tools.check_facts import ROOT, load_json, validate, verify_input


@pytest.fixture
def documents():
    return {p.name: load_json(p) for p in (ROOT / "facts").glob("*.json")}


@pytest.fixture(scope="module")
def schema():
    return load_json(ROOT / "schemas/facts.schema.json")


def sample_symbol():
    return {
        "id": "synthetic",
        "address": "0x0",
        "status": "hypothesis",
        "anchor_bytes_sha256": hashlib.sha256(b"synthetic").hexdigest(),
        "evidence": [{"rea_evidence_id": "fixture"}],
    }


@pytest.mark.parametrize("field", ["status", "anchor_bytes_sha256", "evidence"])
def test_missing_provenance(documents, schema, field):
    symbol = sample_symbol()
    del symbol[field]
    documents["symbols.json"]["symbols"] = [symbol]
    with pytest.raises(ValidationError):
        validate(documents, schema)


@pytest.mark.parametrize("change", [
    {"status": "verified"}, {"status": "qemu_verified"}, {"address": 0},
    {"anchor_bytes_sha256": "z" * 64}, {"anchor_bytes_sha256": "f" * 63},
    {"evidence": []}, {"evidence": [{"command": "  "}]}, {"bytes": "private"},
])
def test_invalid_symbol(documents, schema, change):
    documents["symbols.json"]["symbols"] = [sample_symbol() | change]
    with pytest.raises(ValidationError):
        validate(documents, schema)


def test_qemu_evidence_and_duplicate_id(documents, schema):
    symbol = sample_symbol()
    symbol["status"] = "qemu_verified"
    symbol["evidence"].append({"qemu_command": "synthetic fixture only"})
    digest = symbol["anchor_bytes_sha256"]
    documents["memory-map.json"]["directory"] = {
        "source": "external_plaintext", "body_sha256": digest,
        "main_module_sha256": digest, "main_payload_sha256": digest,
        "modules": [{"name": "MAIN", "body_offset": 80, "size_bytes": 11,
                     "crc16": "abcd", "sha256": digest}],
    }
    for name in ("symbols.json", "caves.json"):
        documents[name].update(scan_status="completed", main_sha256=digest)
    records = documents["symbols.json"]["symbols"] = [symbol]
    validate(documents, schema)
    records.append(symbol.copy())
    with pytest.raises(ValueError, match="duplicate id"):
        validate(documents, schema)


def test_no_scan_claims_without_main(documents, schema):
    documents["memory-map.json"]["directory"] = None
    documents["symbols.json"]["symbols"] = [sample_symbol()]
    with pytest.raises(ValueError, match="without a verified MAIN"):
        validate(documents, schema)


def test_repack_policy_cannot_be_relaxed(documents, schema):
    documents["memory-map.json"]["outer_repack_mode"] = "hardware"
    with pytest.raises(ValidationError):
        validate(documents, schema)


def test_closed_document_set(documents, schema):
    documents["extra.json"] = {}
    with pytest.raises(ValidationError):
        validate(documents, schema)
    del documents["extra.json"], documents["caves.json"]
    with pytest.raises(ValidationError):
        validate(documents, schema)


def test_range_overflow(documents, schema):
    record = sample_symbol()
    del record["anchor_bytes_sha256"]
    record.update(address="0xffffffffffffffff", size_bytes=2)
    documents["memory-map.json"]["regions"] = [record]
    with pytest.raises(ValueError, match="64 bits"):
        validate(documents, schema)


@pytest.mark.parametrize("data", ['{"v":1,"v":2}', '{"v":NaN}', '{"v":Infinity}'])
def test_reject_ambiguous_json(tmp_path, data):
    path = tmp_path / "invalid.json"
    path.write_text(data)
    with pytest.raises(ValueError):
        load_json(path)


def test_streaming_fingerprint(tmp_path):
    path = tmp_path / "synthetic"
    meta = {"size_bytes": 3, "sha256": hashlib.sha256(b"abc").hexdigest()}
    path.write_bytes(b"abc")
    verify_input(path, meta)
    path.write_bytes(b"xyz")
    with pytest.raises(ValueError, match="SHA-256"):
        verify_input(path, meta)
    path.write_bytes(b"")
    with pytest.raises(ValueError, match="size"):
        verify_input(path, meta)
