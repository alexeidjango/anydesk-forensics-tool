"""Prefetch files of AnyDesk: Windows writes them when a program runs.

Windows 10 and 11 compress these files. We keep the original and add a decompressed copy, which can be read on any
system. Decompression always gives the same result, so anyone can repeat it and compare the hashes.
"""
import ctypes
import os
from pathlib import Path

from common.package import DERIVED

FOLDER = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
XPRESS_HUFFMAN = 4  # number of the compression method in the Windows API


def decompress(data: bytes) -> bytes:
    if data[4:8] == b"SCCA":      # not compressed (older Windows)
        return data
    if data[:4] != b"MAM\x04":
        raise ValueError("unknown prefetch format")
    size = int.from_bytes(data[4:8], "little")
    ntdll = ctypes.WinDLL("ntdll")
    workspace_size, unused = ctypes.c_ulong(), ctypes.c_ulong()
    ntdll.RtlGetCompressionWorkSpaceSize(XPRESS_HUFFMAN, ctypes.byref(workspace_size), ctypes.byref(unused))
    workspace = ctypes.create_string_buffer(workspace_size.value)
    output, written = ctypes.create_string_buffer(size), ctypes.c_ulong()
    status = ntdll.RtlDecompressBufferEx(XPRESS_HUFFMAN, output, size, data[8:], len(data) - 8,
                                         ctypes.byref(written), workspace)
    if status != 0 or written.value != size:
        raise ValueError(f"Windows could not decompress the file (status {status & 0xFFFFFFFF:#x})")
    return output.raw


def collect(recorder, scope) -> None:
    if not scope.elevated:
        recorder.skip("Prefetch", "administrator rights are needed")
        return
    try:
        files = [p for p in sorted(FOLDER.iterdir()) if p.name.upper().startswith("ANYDESK") and p.suffix.lower() == ".pf"]
    except OSError as error:
        recorder.skip("Prefetch", str(error))
        return
    if not files:
        recorder.skip("Prefetch", "no AnyDesk prefetch files found")
    for path in files:
        original = recorder.copy_file(path, f"evidence/prefetch/original/{path.name}")
        if original is None:
            continue
        try:
            data = decompress((recorder.staging / original.path).read_bytes())
        except (ValueError, OSError) as error:
            recorder.skip(f"decompressed copy of {path.name}", str(error))
            continue
        recorder.save_bytes(data, f"evidence/prefetch/derived/{path.name}.bin", str(path),
                            "decompressed with Windows ntdll (RtlDecompressBufferEx)", DERIVED, original)
