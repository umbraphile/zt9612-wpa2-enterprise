#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_release_zip.py - read-only audit of dist-release\\ZT9612-WPA2E-<ver>.zip (WAVE E).

Prints: zip sha256 vs .sha256 file, full entry listing (name, size, date, crc), SHA256SUMS.txt
content, per-entry sha256 recomputed from the archive vs SHA256SUMS.txt, SHA256SUMS.txt content,
pristine sys sha256 (must be e539ccf5...b3b6d), and Authenticode status of the packaged
files/usbwifi_ndis650.sys (expected HashMismatch: stale vendor signature broken by the patch)
and files/usbwifi_ndis650_patched.cat (expected NotSigned: fresh makecat catalog).

Usage: python out\\wave-e\\verify_release_zip.py [--version 1.0.0]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXPECTED_SYS = "e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d"
EXPECTED_INF = "eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9"
EXPECTED_CAT = "usbwifi_ndis650_patched.cat"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def auth_status(path: str) -> str:
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell",
                      "v1.0", "powershell.exe")
    cmd = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
           "$s=Get-AuthenticodeSignature -LiteralPath '%s';"
           "Write-Output ($s.Status.ToString() + ' | signer=' + $(if ($null -ne $s.SignerCertificate) { $s.SignerCertificate.Subject } else { '<none>' }))"
           % path.replace("'", "''"))
    p = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", cmd],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    lines = [l.strip() for l in (p.stdout or "").splitlines() if l.strip()]
    return lines[-1] if lines else "<no output>"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="1.0.0")
    args = ap.parse_args(argv)
    top = "ZT9612-WPA2E-%s" % args.version
    zip_path = os.path.join(ROOT, "dist-release", top + ".zip")
    sum_path = zip_path + ".sha256"
    ok = True

    print("== verify_release_zip.py ==")
    print("zip    : %s" % zip_path)
    print("size   : %d bytes" % os.path.getsize(zip_path))
    zip_sha = sha256_bytes(open(zip_path, "rb").read())
    print("sha256 : %s" % zip_sha)
    if os.path.isfile(sum_path):
        sum_line = open(sum_path, "r", encoding="ascii").read().strip()
        print("sha256 file: %s" % sum_line)
        exp = sum_line.split()[0] if sum_line else ""
        good = (exp == zip_sha) and (os.path.basename(zip_path) in sum_line)
        print("sha256 file matches zip: %s" % ("YES" if good else "NO"))
        ok = ok and good
    else:
        print("ERROR: .sha256 file missing")
        ok = False

    print("\n-- entries --")
    zf = zipfile.ZipFile(zip_path)
    names = zf.namelist()
    print("%-58s %10s  %-19s %s" % ("name", "size", "date_time", "sha256"))
    data_by_name = {}
    for zi in zf.infolist():
        data = zf.read(zi.filename)
        data_by_name[zi.filename] = data
        print("%-58s %10d  %-19s %s" % (zi.filename, zi.file_size, "-".join("%02d" % v for v in zi.date_time),
                                        sha256_bytes(data)))
    dirs = [n for n in names if n.endswith("/")]
    print("entries: %d (directories: %d)" % (len(names), len(dirs)))

    expected_names = [
        top + "/Install-ZT9612-WPA2E.ps1",
        top + "/Uninstall-ZT9612-WPA2E.ps1",
        top + "/install.cmd",
        top + "/uninstall.cmd",
        top + "/README-RU.txt",
        top + "/files/usbwifi_ndis650.sys",
        top + "/files/usbwifi_ndis650.inf",
        top + "/files/" + EXPECTED_CAT,
        top + "/SHA256SUMS.txt",
    ]
    missing = [n for n in expected_names if n not in names]
    extra = [n for n in names if n not in expected_names]
    print("\nlayout check: missing=%s extra=%s -> %s" % (missing, extra, "OK" if not (missing or extra) else "FAIL"))
    ok = ok and not missing and not extra

    sums_name = top + "/SHA256SUMS.txt"
    sums_text = data_by_name[sums_name].decode("ascii")
    print("\n-- SHA256SUMS.txt content --")
    print(sums_text.rstrip())
    print("-- end SHA256SUMS.txt --")
    sum_map = {}
    for line in sums_text.splitlines():
        if not line.strip():
            continue
        h, name = line.split("  ", 1)
        sum_map[name] = h
    all_match = True
    for name, h in sum_map.items():
        actual = sha256_bytes(data_by_name[top + "/" + name])
        good = (actual == h)
        all_match = all_match and good
        print("  sums check %-40s %s" % (name, "OK" if good else "MISMATCH got " + actual))
    ok = ok and all_match
    print("SHA256SUMS.txt covers %d files; all match archive: %s" % (len(sum_map), "YES" if all_match else "NO"))
    covered = sorted(sum_map.keys())
    expected_cov = sorted(n[len(top) + 1:] for n in expected_names if not n.endswith("SHA256SUMS.txt"))
    print("SHA256SUMS.txt coverage complete: %s" % ("YES" if covered == expected_cov else "NO " + str(covered)))

    # ---- pristine payload checks -----------------------------------------
    print("\n-- payload checks --")
    sys_data = data_by_name[top + "/files/usbwifi_ndis650.sys"]
    inf_data = data_by_name[top + "/files/usbwifi_ndis650.inf"]
    cat_data = data_by_name[top + "/files/" + EXPECTED_CAT]
    sys_sha = sha256_bytes(sys_data)
    inf_sha = sha256_bytes(inf_data)
    cat_sha = sha256_bytes(cat_data)
    print("sys sha256 = %s  == e539ccf5...b3b6d: %s" % (sys_sha, "YES" if sys_sha == EXPECTED_SYS else "NO"))
    print("inf sha256 = %s  == eca79bc7...915c9: %s" % (inf_sha, "YES" if inf_sha == EXPECTED_INF else "NO"))
    ok = ok and sys_sha == EXPECTED_SYS and inf_sha == EXPECTED_INF
    print("cat size   = %d bytes (makecat, sha256 %s)" % (len(cat_data), cat_sha))
    print("inf DriverVer 12/17/2026,22.52.6.816 in inf: %s" % (b"DriverVer = 12/17/2026,22.52.6.816" in inf_data))
    print("inf CatalogFile = usbwifi_ndis650_patched.cat in inf: %s" % (b"CatalogFile\t= usbwifi_ndis650_patched.cat" in inf_data))
    ok = ok and (b"DriverVer = 12/17/2026,22.52.6.816" in inf_data) and (b"CatalogFile\t= usbwifi_ndis650_patched.cat" in inf_data)

    td = tempfile.mkdtemp(prefix="zt9612_zipcheck_")
    try:
        for n, d in data_by_name.items():
            p = os.path.join(td, n.replace("/", os.sep))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(d)
        st_sys = auth_status(os.path.join(td, top, "files/usbwifi_ndis650.sys"))
        st_cat = auth_status(os.path.join(td, top, "files", EXPECTED_CAT))
        print("Get-AuthenticodeSignature(sys) = %s" % st_sys)
        print("Get-AuthenticodeSignature(cat) = %s" % st_cat)
        if not st_sys.startswith("HashMismatch"):
            ok = False
        if not st_cat.startswith("NotSigned"):
            ok = False
        if "ZT9612 Test Patch" in (st_sys + st_cat):
            print("ERROR: test-signed artifact inside release zip!")
            ok = False
    finally:
        shutil.rmtree(td, ignore_errors=True)

    print("\nRESULT: %s" % ("OK" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
