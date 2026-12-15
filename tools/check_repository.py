"""Only small, reviewable text files may enter this research repository."""

from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 1024 * 1024
TEXT_SUFFIXES = {".py", ".json", ".md", ".sh", ".c", ".h", ".s", ".ld", ".toml", ".yml", ".yaml"}
TEXT_NAMES = {".gitignore", "Dockerfile", "requirements.txt", "LICENSE"}
PRIVATE = {".local", ".venv", "local_data", "captures", "dumps", "private", "resources", "traces",
           "donors", "recovered"}
OSS_MARKER = "reference/nikon-oss/.gitkeep"
FORBIDDEN = re.compile(r"\.(?:bi|bin|raw\d*|nef|pcap(?:ng)?|cap|dump|dmp|trace|img|rom|pem|key|fxpatch)(?:\.|$)", re.I)


def check_path(name):
    path = PurePosixPath(name)
    if name == OSS_MARKER:
        return
    if PRIVATE.intersection(name.casefold().split("/")) or FORBIDDEN.search(name):
        raise ValueError(f"private path: {name!r}")
    if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in TEXT_NAMES:
        raise ValueError(f"not an approved source format: {name!r}")


def check_content(name, data):
    if name == OSS_MARKER and data:
        raise ValueError("OSS directory marker must be empty")
    if len(data) > MAX_BYTES or b"\0" in data:
        raise ValueError(f"oversize or binary content: {name!r}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"not UTF-8: {name!r}") from None
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/]{512,}", text):
        raise ValueError(f"private key or opaque payload: {name!r}")


def check_repository(root=ROOT):
    def git(*args, data=None):
        return subprocess.check_output(["git", *args], cwd=root, input=data)

    if Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() != root.resolve():
        raise ValueError("expected a dedicated Git repository")

    # Check the index separately: a clean working copy can mask a staged leak.
    names = set()
    for entry in git("ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, oid, stage = meta.decode().split()
        name = raw.decode()
        check_path(name)
        if stage != "0" or mode not in {"100644", "100755"}:
            raise ValueError(f"unmerged or non-regular index entry: {name!r}")
        if int(git("cat-file", "-s", oid)) > MAX_BYTES:
            raise ValueError(f"oversize staged file: {name!r}")
        check_content(name, git("cat-file", "blob", oid))
        names.add(name)

    names.update(p.decode() for p in git("ls-files", "--others", "--exclude-standard", "-z").split(b"\0") if p)
    for name in sorted(names):
        check_path(name)
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            raise ValueError(f"missing, non-regular or oversize file: {name!r}")
        check_content(name, path.read_bytes())

    probes = {
        "donors/example.json", "recovered/example.json",
        "ZR__0200.bin", "sample.BI", "sample.fxpatch",
        "captures/example.json", ".local/probe",
        "sample.pcapng", "reference/nikon-oss/ZR_v1.11-GPL_sources.tar.xz",
        "reference/nikon-oss/ZR_v2.00-GPL_sources/linux/COPYING",
        "reference/fenestra-r3/Fenestra-Z9-C532-r3.fxpatch",
    }
    ignored = git("check-ignore", "--no-index", "-z", "--stdin",
                  data=b"".join(p.encode() + b"\0" for p in probes))
    if probes != {p.decode() for p in ignored.split(b"\0") if p}:
        raise ValueError("required private-file ignore rules missing")
    print(f"Privacy checks passed for {len(names)} candidate paths")


if __name__ == "__main__":
    check_repository()
