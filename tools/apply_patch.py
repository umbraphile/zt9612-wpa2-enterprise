#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apply_patch.py - deterministic WPA2-Enterprise (802.1X) patch for usbwifi_ndis650.sys (x64, cab1).

Input  (vendor build 22.52.6.815, cabs/cab1/usbwifi_ndis650.sys):
    sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4
Output (dist/usbwifi_ndis650.sys):
    sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d

Two byte edits (see out/wave-a/patch_plan.md and out/wave-a/S3/patch_targets.json):
  T1  file offset 0x74f97 (RVA 0x75b97), 6 bytes:
        0f853e010000 (jne 0x75cdb)  ->  0f85e9240300 (jne 0xa8086, code cave)
  T2  file offset 0xa7486 (RVA 0xa8086), 58-byte int3 pad (0xcc x 58), 42 bytes written:
        cmp eax,3 ; jne 0x75cdb ; mov al,[rsp+0x51] ; neg al ; sbb ecx,ecx ; and ecx,2 ;
        mov [rbp-0x44],ecx ; mov dword [rbp-0x1c],0xfac01 ; mov dword [rbp-0x20],1 ;
        jmp 0x75bb2

Exit codes: 0 = ok, 2 = refused (wrong input hash / unexpected bytes / already patched),
1 = I/O or internal error (e.g. output sha256 mismatch).

Usage:
    python tools/apply_patch.py                      # cab1 -> dist
    python tools/apply_patch.py --in X.sys --out Y.sys
    python tools/apply_patch.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_IN = os.path.join(ROOT, "cabs", "cab1", "usbwifi_ndis650.sys")
DEFAULT_OUT = os.path.join(ROOT, "dist", "usbwifi_ndis650.sys")

SRC_SHA256 = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"
DST_SHA256 = "e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d"

T1_OFFSET = 0x74F97
T1_ORIG = bytes.fromhex("0f853e010000")
T1_NEW = bytes.fromhex("0f85e9240300")

T2_OFFSET = 0xA7486
T2_PAD_LEN = 58
T2_ORIG = b"\xcc" * T2_PAD_LEN
T2_NEW = bytes.fromhex(
    "83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff"
)

assert len(T1_ORIG) == 6 and len(T1_NEW) == 6
assert len(T2_NEW) == 42 and len(T2_ORIG) == T2_PAD_LEN


class Refused(Exception):
    """Input is not the exact vendor build this patch was verified against."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_bytes(data: bytes) -> bytes:
    """Validate vendor image `data` and return the patched image. Raises Refused."""
    if len(data) < T2_OFFSET + T2_PAD_LEN:
        raise Refused("input too short: %d bytes" % len(data))

    src = sha256_bytes(data)
    if src == DST_SHA256:
        raise Refused("input is ALREADY PATCHED (sha256 %s); refusing" % DST_SHA256)
    if src != SRC_SHA256:
        raise Refused(
            "input sha256 mismatch: got %s, expected vendor build %s; refusing to patch" % (src, SRC_SHA256)
        )

    t1 = bytes(data[T1_OFFSET:T1_OFFSET + len(T1_ORIG)])
    cave = bytes(data[T2_OFFSET:T2_OFFSET + len(T2_ORIG)])
    if t1 == T1_NEW and cave[:len(T2_NEW)] == T2_NEW:
        raise Refused("input bytes already contain T1+T2; refusing")
    if t1 != T1_ORIG:
        raise Refused(
            "T1 bytes at file 0x%x are %s, expected %s; refusing"
            % (T1_OFFSET, t1.hex(), T1_ORIG.hex())
        )
    if cave != T2_ORIG:
        bad = next(i for i, b in enumerate(cave) if b != 0xCC)
        raise Refused(
            "T2 cave at file 0x%x is not 58 x 0xCC (first non-CC at +0x%x); refusing"
            % (T2_OFFSET, bad)
        )

    out = bytearray(data)
    out[T1_OFFSET:T1_OFFSET + len(T1_NEW)] = T1_NEW
    out[T2_OFFSET:T2_OFFSET + len(T2_NEW)] = T2_NEW
    return bytes(out)


def atomic_write(path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def cmd_apply(inp: str, outp: str) -> int:
    try:
        with open(inp, "rb") as f:
            data = f.read()
    except OSError as exc:
        print("ERROR: cannot read input %s: %s" % (inp, exc))
        return 1
    try:
        out = patch_bytes(data)
    except Refused as exc:
        print("REFUSED: %s" % exc)
        print("REFUSED: %s" % inp)
        return 2

    sha_out = sha256_bytes(out)
    if sha_out != DST_SHA256:
        print("ERROR: patched sha256 %s != expected %s" % (sha_out, DST_SHA256))
        return 1
    try:
        atomic_write(outp, out)
    except OSError as exc:
        print("ERROR: cannot write output %s: %s" % (outp, exc))
        return 1

    print("in : %s" % inp)
    print("     sha256 %s (vendor build, verified)" % sha256_bytes(data))
    print("T1 : file 0x%05x (RVA 0x75b97)  %s -> %s" % (T1_OFFSET, T1_ORIG.hex(), T1_NEW.hex()))
    print("T2 : file 0x%05x (RVA 0xa8086)  %d bytes of 0xcc -> %s" % (T2_OFFSET, len(T2_ORIG), T2_NEW.hex()))
    print("out: %s" % outp)
    print("     sha256 %s" % sha_out)
    print("OK: output sha256 matches expected patched hash %s" % DST_SHA256)
    return 0


def _run_cli(args):
    exe = [sys.executable, os.path.abspath(__file__)] + args
    proc = subprocess.run(
        exe,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, (proc.stdout or "").strip()


def _first_line_with(text: str, needle: str) -> str:
    for line in text.splitlines():
        if needle in line:
            return line.strip()
    return ""


def cmd_self_test() -> int:
    ok_all = True
    print("apply_patch.py --self-test")
    print("expected input  sha256: %s" % SRC_SHA256)
    print("expected output sha256: %s" % DST_SHA256)
    print("clean input: %s" % DEFAULT_IN)
    print("-" * 72)

    if not os.path.isfile(DEFAULT_IN):
        print("[FAIL] case a: clean vendor input not found: %s" % DEFAULT_IN)
        print("SELF-TEST: FAIL")
        return 1

    with tempfile.TemporaryDirectory(prefix="apply_patch_selftest_") as td:
        a1 = os.path.join(td, "a1.sys")
        a2 = os.path.join(td, "a2.sys")

        # (a) clean input -> patched, sha matches (run twice: determinism)
        rc, txt = _run_cli(["--in", DEFAULT_IN, "--out", a1])
        rc2, txt2 = _run_cli(["--in", DEFAULT_IN, "--out", a2])
        sha1 = sha256_file(a1) if os.path.isfile(a1) else ""
        sha2 = sha256_file(a2) if os.path.isfile(a2) else ""
        case_a = rc == 0 and rc2 == 0 and sha1 == DST_SHA256 and sha1 == sha2
        if case_a:
            print("[PASS] case a: clean input -> patched, sha256 %s, 2 runs identical" % sha1)
            print("       run1 out: %s" % _first_line_with(txt, "out:").replace("\\", "/"))
            print("       run1 sha: %s" % _first_line_with(txt, DST_SHA256))
            print("       run2 sha: %s" % _first_line_with(txt2, DST_SHA256))
        else:
            ok_all = False
            print("[FAIL] case a: rc=%s/%s sha1=%s sha2=%s (expected %s)" % (rc, rc2, sha1 or "<none>", sha2 or "<none>", DST_SHA256))
            print("       output: %s" % txt.replace("\n", " | "))

        # (b) wrong-hash input: one flipped byte -> refuse, exit 2
        with open(DEFAULT_IN, "rb") as f:
            data = bytearray(f.read())
        flip_at = 0x8000
        data[flip_at] ^= 0x01
        bad = os.path.join(td, "bad_one_byte.sys")
        with open(bad, "wb") as f:
            f.write(data)
        b_out = os.path.join(td, "b_out.sys")
        rc, txt = _run_cli(["--in", bad, "--out", b_out])
        case_b = rc == 2 and ("REFUSED" in txt) and not os.path.exists(b_out)
        if case_b:
            print("[PASS] case b: wrong-hash input (byte 0x%x flipped) -> refused, exit 2, no output written" % flip_at)
            print("       message: %s" % _first_line_with(txt, "REFUSED"))
        else:
            ok_all = False
            print("[FAIL] case b: rc=%s (expected 2), output_written=%s" % (rc, os.path.exists(b_out)))
            print("       output: %s" % txt.replace("\n", " | "))

        # (c) already-patched input -> refuse, exit 2
        c_out = os.path.join(td, "c_out.sys")
        rc, txt = _run_cli(["--in", a1, "--out", c_out])
        case_c = rc == 2 and ("ALREADY PATCHED" in txt) and not os.path.exists(c_out)
        if case_c:
            print("[PASS] case c: already-patched input -> refused, exit 2, no output written")
            print("       message: %s" % _first_line_with(txt, "REFUSED"))
        else:
            ok_all = False
            print("[FAIL] case c: rc=%s (expected 2), output_written=%s" % (rc, os.path.exists(c_out)))
            print("       output: %s" % txt.replace("\n", " | "))

    print("-" * 72)
    print("SELF-TEST: %s" % ("ALL PASS (3/3)" if ok_all else "FAIL"))
    return 0 if ok_all else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic WPA2-Enterprise patch for usbwifi_ndis650.sys (x64, cab1)."
    )
    ap.add_argument("--in", dest="inp", default=DEFAULT_IN, help="input vendor .sys (default: cabs/cab1/usbwifi_ndis650.sys)")
    ap.add_argument("--out", dest="outp", default=DEFAULT_OUT, help="output patched .sys (default: dist/usbwifi_ndis650.sys)")
    ap.add_argument("--self-test", action="store_true", help="run the 3 self-test cases (clean / wrong hash / already patched)")
    args = ap.parse_args(argv)
    if args.self_test:
        return cmd_self_test()
    return cmd_apply(args.inp, args.outp)


if __name__ == "__main__":
    sys.exit(main())
