"""Validate all fact documents as one closed, versioned data set."""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def reject_constant(token):
    raise ValueError(f"not a JSON number: {token}")


def load_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except ValueError as exc:
        raise ValueError(f"{path.name}: {exc}") from exc


def canonical_sha256(document):
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_snapshots(documents, schema):
    """Pin pre-schema research notes exactly; this does not verify their claims."""
    for name, spec in schema["properties"].items():
        if "x-snapshot-sha256" in spec:
            if canonical_sha256(documents.get(name)) != spec["x-snapshot-sha256"]:
                raise ValueError(f"{name}: research snapshot changed")


def validate_stage_b(documents):
    report = documents["zr200-symbols-seed.json"]
    if report["container_sha256"] != documents["input.json"]["sha256"]:
        raise ValueError("Stage B input mismatch")
    files = report["artifacts"]
    donors = documents["zr200-donors.json"]["files"] | documents["zr200-keystream-map.json"]["donors_added"]
    for name, expected in donors.items():
        if files.get(name) != {"size_bytes": expected["size"], "sha256": expected["sha256"]}:
            raise ValueError(f"donor mismatch: {name}")
    sections = documents["zr200-directory.json"]["sections"]
    main, linux = sections[2], sections[4]
    sec2, sec4 = report["sec2"], report["sec4"]
    start, end = sec2["window_start"], sec2["window_end_exclusive"]
    observed = sec2["label2_zero_bytes"] + sec2["label2_nonzero_bytes"]
    if (start != main["file_offset"] + 32 or end + sec2["tail_bytes"] != main["file_offset"] + main["size"]
            or end - start != files["zr200_mainos_full.bin"]["size_bytes"]
            or observed + sec2["unknown_bytes"] + sec2["provisional_bytes"] != end - start
            or not sec2["label2_disagreements"] <= sec2["prefix_disagreements"] <= files["zr200_mainos_prefix_4mb.bin"]["size_bytes"]
            or sec2["linear_decode_bytes"] > observed - sec2["label2_disagreements"]
            or sec2["linear_decode_bytes"] % 4):
        raise ValueError("inconsistent sec2 coverage")
    for symbol in report["symbols"]:
        offset = int(symbol["address"], 16)
        if not start <= offset < offset + symbol["size_bytes"] <= end:
            raise ValueError("seed outside measured window")
    if (sec4["gzip_relative"] - sec4["rootfs_hypothesis_relative"] != sec4["gzip_minus_rootfs"]
            or max(sec4["gzip_relative"], sec4["rootfs_hypothesis_relative"]) >= linux["size"] - 2):
        raise ValueError("inconsistent sec4 offsets")
    for key, name in (("rootfs_cpio", "zr200_rootfs_prefix.cpio"), ("dev_cpio", "zr200_cpio_plain.bin")):
        record = sec4[key]
        if record["parsed_bytes"] + record["unparsed_bytes"] != files[name]["size_bytes"]:
            raise ValueError("inconsistent CPIO coverage")


def validate_evidence(documents):
    report = documents["zr200-symbols-seed.json"]
    audit = documents["zr200-stage-b-evidence.json"]
    if (audit["seed_sha256"] != canonical_sha256(report)
            or audit["container_sha256"] != report["container_sha256"]):
        raise ValueError("evidence does not match Stage B snapshot")
    main, sec2 = audit["main"], report["sec2"]
    conflicts = sum(main[f"prefix_{key}_conflicts"] for key in ("unknown", "provisional", "label2"))
    if (conflicts != sec2["prefix_disagreements"] or main["prefix_lsb_conflicts"] > conflicts
            or main["prefix_label2_conflicts"] != sec2["label2_disagreements"]):
        raise ValueError("inconsistent prefix conflict counts")
    bl = [r for r in report["symbols"] if r["id"].startswith("bl_")]
    filters = [main[f"{key}_targets"] for key in ("exact_count", "unique_aligned", "stack_setup")]
    if (main["checked_anchors"] != len(report["symbols"]) or main["bl_targets"] != len(bl)
            or main["claimed_calls"] != sum(int(r["id"].split("_")[1]) for r in bl)
            or main["raw_bl_encodings"] - main["claimed_calls"] < len(bl) - filters[0]
            or max(filters) > len(bl) or not sum(filters) - 2 * len(bl) <= main["all_three_targets"] <= min(filters)):
        raise ValueError("inconsistent independent BL counts")
    sec4, layout = report["sec4"], audit["layout"]
    start, end = sec4["gzip_relative"], layout["reported_gzip_end_exclusive"]
    if (divmod(start, 2048) != (layout["gzip_sector"], layout["offset_in_sector"])
            or not start + 10 < end <= documents["zr200-directory.json"]["sections"][4]["size"] - 2
            or layout["crosses_proposed_boundary"] != (start < sec4["rootfs_hypothesis_relative"] < end)):
        raise ValueError("inconsistent gzip interval")
    cpio = audit["cpio"]
    last = sec4["rootfs_cpio"]["parsed_bytes"]
    if cpio["strict_end_exclusive"] > last or cpio["strict_entries"] > sec4["rootfs_cpio"]["complete_entries"]:
        raise ValueError("inconsistent strict prefix")
    for run in cpio["detached_runs"]:
        if (not last <= run["start"] < run["end_exclusive"] <= report["artifacts"]["zr200_rootfs_prefix.cpio"]["size_bytes"]
                or run["start"] % 4 or run["end_exclusive"] % 4
                or run["end_exclusive"] - run["start"] < run["entries"] * 112):
            raise ValueError("inconsistent detached CPIO run")
        last = run["end_exclusive"]


def validate_linux_reference(documents):
    ref = documents["zr200-linux-reference.json"]
    seed = documents["zr200-symbols-seed.json"]
    files, sec4 = seed["artifacts"], seed["sec4"]
    if (ref["container_sha256"] != seed["container_sha256"]
            or ref["dev_sample_sha256"] != files["zr200_cpio_plain.bin"]["sha256"]
            or ref["rootfs_sample_sha256"] != files["zr200_rootfs_prefix.cpio"]["sha256"]
            or ref["default_nodes_matched"] != sec4["dev_cpio"]["complete_entries"]):
        raise ValueError("Linux reference input mismatch")
    ca = ref["ca_bundle"]
    prefix = documents["zr200-stage-b-evidence.json"]["cpio"]
    payload = ca["payload_start"]
    end = (payload + ca["declared_bytes"] + 3) & ~3
    if (payload % 4 or payload < prefix["strict_end_exclusive"] + 110
            or end != sec4["rootfs_cpio"]["parsed_bytes"]
            or ca["common_prefix_bytes"] + ca["unmatched_suffix_bytes"] != ca["declared_bytes"]
            or ca["common_prefix_bytes"] > ca["reference_bytes"]
            or ca["complete_prefix_certificates"] > ca["reference_certificates"]):
        raise ValueError("inconsistent Linux reference comparison")


def validate_dtb_reference(documents):
    ref = documents["zr200-dtb-reference.json"]
    artifacts = documents["zr200-symbols-seed.json"]["artifacts"]
    if (ref["container_sha256"] != documents["input.json"]["sha256"]
            or ref["linux_source_sha256"] != documents["zr200-linux-reference.json"]["linux_source_sha256"]
            or ref["hypothesis_sha256"] != artifacts["zr200_nisi_hypothesis.json"]["sha256"]):
        raise ValueError("DTB reference input mismatch")
    builds = ref["builds"]
    legacy, pt0 = ref["community_c111_build"], builds["nikon-xxx_pt0.dts"]["both"]
    if any(legacy[k] != pt0[k] for k in ("size_bytes", "sha256")):
        raise ValueError("DTB cross-version reference changed")
    end = documents["zr200-directory.json"]["sections"][4]["size"] - 2
    for index, slot in reversed(list(enumerate(ref["slots"], start=1))):
        size = slot["byte_size"]
        matches = [name for name, b in builds.items() if b["both"]["size_bytes"] == size]
        if (slot["id"] != f"dtb{index}" or matches != [slot["size_match"]]
                or slot["sector_count"] != (size + 2047) // 2048
                or (slot["start_sector"] + slot["sector_count"]) * 2048 != end):
            raise ValueError("inconsistent DTB slot hypothesis")
        end = slot["start_sector"] * 2048
    if len({slot["size_match"] for slot in ref["slots"]}) != len(ref["slots"]):
        raise ValueError("duplicate DTB slot size match")


def validate_mainos_errata(documents):
    err = documents["zr200-mainos-errata.json"]
    seed = documents["zr200-symbols-seed.json"]
    old = seed["artifacts"]["zr200_mainos_full.bin"]
    dep = err["deprecated_artifact"]
    if (err["container_sha256"] != documents["input.json"]["sha256"]
            or dep["sha256"] != old["sha256"] or dep["size_bytes"] != old["size_bytes"]):
        raise ValueError("errata deprecated artifact does not match Stage B snapshot")
    adj = err["adjudication_4mb"]
    if (adj["unknown_bytes"] + adj["provisional_bytes"] + adj["confirmed_bytes"] + adj["ambiguous_tie22_bytes"]
            != adj["window_bytes"]
            or adj["nontie_diffs_prefix_4mb_correct"] + adj["nontie_diffs_deprecated_full_correct"]
            + adj["nontie_diffs_neither_correct"] + adj["diffs_on_tie22_positions"]
            != adj["prefix_4mb_vs_deprecated_full_diffs"]
            or adj["prefix_4mb_vs_deprecated_full_diffs"] != seed["sec2"]["prefix_disagreements"]
            or adj["nontie_mismatches_full_v2_vs_prefix_4mb"] != 0
            or adj["exact_matches_full_v2_vs_adjudicated"] != adj["window_bytes"]):
        raise ValueError("inconsistent 4 MiB adjudication counts")
    fw = err["full_window_v2"]
    sec2 = seed["sec2"]
    if (fw["window_start"] != sec2["window_start"]
            or fw["window_end_exclusive"] != sec2["window_end_exclusive"]
            or fw["tail_bytes"] != sec2["tail_bytes"]
            or fw["unknown_bytes"] != sec2["unknown_bytes"]
            or fw["confirmed_bytes"] != sec2["label2_zero_bytes"] + sec2["label2_nonzero_bytes"]
            or fw["provisional_bytes"] + fw["ambiguous_tie22_bytes"] != sec2["provisional_bytes"]
            or fw["confirmed_zr_zero_bytes"] + fw["confirmed_zr_nonzero_bytes"] != fw["confirmed_bytes"]
            or fw["diffs_vs_deprecated_full_unknown"] != 0
            or fw["diffs_vs_deprecated_full_provisional"] + fw["diffs_vs_deprecated_full_confirmed"]
            + fw["diffs_vs_deprecated_full_ambiguous"] != fw["diffs_vs_deprecated_full_total"]
            or fw["nontie_lsb_diffs_vs_deprecated_full"] != 0
            or fw["linear_decode_bytes"] > fw["confirmed_bytes"]
            or fw["linear_decode_bytes"] % 4
            or fw["all_three_targets"] > min(fw["unique_aligned_targets"], fw["stack_setup_targets"], fw["bl_targets"])):
        raise ValueError("inconsistent v2 Main OS coverage")
    d64 = err["first_64kb_disasm"]
    bl = d64["byte_label_counts"]
    if (sum(bl.values()) != d64["window_bytes"]
            or d64["contiguous_valid_from_zero_bytes"] != d64["contiguous_valid_from_zero_insns"] * 4
            or d64["contiguous_confirmed_valid_from_zero_bytes"] != d64["contiguous_confirmed_valid_from_zero_insns"] * 4
            or d64["contiguous_confirmed_valid_from_zero_insns"] > d64["contiguous_valid_from_zero_insns"]
            or int(d64["first_stop_offset"], 16) != d64["contiguous_valid_from_zero_bytes"]
            or d64["confirmed_valid_insns"] + d64["confirmed_zero_words"]
            + d64["confirmed_invalid_words"] + d64["confirmed_trap_words"] != d64["aligned_confirmed_words"]):
        raise ValueError("inconsistent first 64 KiB disassembly counts")


def validate_crc16_spec(documents):
    crc = documents["zr200-crc16-spec.json"]
    if crc["container_sha256"] != documents["input.json"]["sha256"]:
        raise ValueError("CRC16 spec input mismatch")
    for legacy in crc["legacy_verification"]:
        if len(legacy["modules"]) != legacy["module_count"]:
            raise ValueError("legacy CRC16 module count mismatch")
    sections = documents["zr200-directory.json"]["sections"]
    for idx, (row, sec) in enumerate(zip(crc["zr200_section_readiness"], sections)):
        if (row["index"] != idx or row["name"] != sec["name"]
                or row["file_offset"] != sec["file_offset"] or row["size_bytes"] != sec["size"]
                or row["expected_payload_bytes"] != sec["size"] - 2
                or (row["recovery_status"] == "incomplete" and row["crc16_status"] != "not_run_incomplete_section")):
            raise ValueError("inconsistent ZR C 2.00 CRC16 readiness row")


def validate_chklib_analysis(documents):
    chk = documents["zr200-chklib-analysis.json"]
    if chk["container_sha256"] != documents["input.json"]["sha256"]:
        raise ValueError("ChkLib analysis input mismatch")
    artifacts = documents["zr200-symbols-seed.json"]["artifacts"]
    block = chk["shared_data_block"]
    for row in chk["verified_legacy_models"]:
        if artifacts.get(row["eg_filename"], {}).get("sha256") != row["eg_sha256"]:
            raise ValueError(f"ChkLib eg SHA-256 mismatch: {row['eg_filename']}")
        seed_off = int(row["seed_file_offset"], 16)
        want_ta = 0x40160000 + (seed_off + block["table_a_rel_to_seed"] - 0x20)
        want_tb = 0x40160000 + (seed_off + block["table_b_rel_to_seed"] - 0x20)
        if int(row["table_a_va"], 16) != want_ta or int(row["table_b_va"], 16) != want_tb:
            raise ValueError(f"ChkLib table VA inconsistent for {row['model']}")
        acc = 0
        for ch in row["model_str"].encode("ascii"):
            d = (ch - 48) if 48 <= ch <= 57 else (ch % 10)
            acc = (acc * 10 + d) & 0xff
        mid = int(row["model_id"], 16)
        idx_b = (mid ^ (mid >> 8) ^ (mid >> 16) ^ (mid >> 24)) & 0xff
        if row["index_a"] != acc or row["index_b"] != idx_b:
            raise ValueError(f"ChkLib derived index mismatch for {row['model']}")


def validate(documents, schema):
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(documents)
    validate_snapshots(documents, schema)
    validate_stage_b(documents)
    validate_evidence(documents)
    validate_linux_reference(documents)
    validate_dtb_reference(documents)
    validate_mainos_errata(documents)
    validate_crc16_spec(documents)
    validate_chklib_analysis(documents)
    for filename, field in (("memory-map.json", "regions"), ("symbols.json", "symbols"),
                            ("zr200-symbols-seed.json", "symbols"),
                            ("caves.json", "caves"), ("unknowns.json", "unknowns")):
        seen = set()
        for record in documents[filename][field]:
            if record["id"] in seen:
                raise ValueError(f"{filename}: duplicate id {record['id']}")
            seen.add(record["id"])
            if "size_bytes" in record:
                if int(record["address"], 16) + record["size_bytes"] > 2**64:
                    raise ValueError(f"{filename}: range exceeds 64 bits")
    layout = documents["memory-map.json"]
    if layout["container_sha256"] != documents["input.json"]["sha256"]:
        raise ValueError("container fingerprint differs from input")
    if layout["constant_xor_row_pairs"] > layout["aligned_row_pairs_tested"]:
        raise ValueError("invalid row statistics")
    directory = layout["directory"]
    for field in ("symbols", "caves"):
        document = documents[field + ".json"]
        if directory is None:
            if document["scan_status"] != "blocked_no_verified_main" or document["main_sha256"] is not None or document[field]:
                raise ValueError("results without a verified MAIN")
        elif document["scan_status"] != "completed" or document["main_sha256"] != directory["main_payload_sha256"]:
            raise ValueError("scan source differs from directory MAIN")


def verify_input(path, metadata):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular firmware file: {path.name}")
    if path.stat().st_size != metadata["size_bytes"]:
        raise ValueError(f"{path.name}: unexpected size")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != metadata["sha256"]:
            raise ValueError(f"{path.name}: SHA-256 mismatch")


def main():
    schema = load_json(ROOT / "schemas/facts.schema.json")
    facts = ROOT / "facts"
    documents = {p.name: load_json(p) for p in facts.iterdir() if p.suffix.lower() == ".json"}
    validate(documents, schema)
    metadata = documents["input.json"]
    verify_input(ROOT / metadata["filename"], metadata)
    print(f"Validated {len(documents)} documents and {metadata['filename']} SHA-256")


if __name__ == "__main__":
    main()
