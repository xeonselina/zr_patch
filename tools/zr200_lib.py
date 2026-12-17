"""Shared loader for fdkevin0 decrypt_zr_stream + donor firmware access."""
import importlib.util
from pathlib import Path

TOOLS = "/Users/jimmypan/git_repo/nikon-firmware-tools/firmware decode/z-series/tools/decrypt_zr_stream.py"
DONORS = Path("/Users/jimmypan/git_repo/zr_patch/donors")
ZR200 = Path("/Users/jimmypan/git_repo/zr_patch/ZR__0200.bin")

def load_dzs():
    spec = importlib.util.spec_from_file_location("decrypt_zr_stream", TOOLS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def load_fw(path) -> bytes:
    return Path(path).read_bytes()

def donor_path(name: str) -> Path:
    return DONORS / name
