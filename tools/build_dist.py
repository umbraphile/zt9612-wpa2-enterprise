#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_dist.py - build the patched ZT9612 driver package in dist\\.

Steps (all deterministic except the catalog timestamp):
  1. dist\\usbwifi_ndis650.sys  <- tools\\apply_patch.py (cab1 -> dist), sha256 must be e539ccf5...b3b6d
  2. dist\\usbwifi_ndis650.inf  <- cabs\\cab1\\usbwifi_ndis650.inf with 2 line edits:
        CatalogFile = usbwifi_ndis650.cat   ->  usbwifi_ndis650_patched.cat
        DriverVer   = 06/11/2026,22.52.6.815 -> 12/17/2026,22.52.6.816
     Everything else (Provider, HWIDs, [ZTOP.CopyFiles], KMDF 1.15, PnpLockdown=1) is byte-identical.
  3. tools\\usbwifi_ndis650_patched.cdf  <- catalog definition (INF + SYS)
  4. dist\\usbwifi_ndis650_patched.cat  <- makecat (new, UNSIGNED catalog; sign_install.ps1 signs it)
  5. verifies: cat contains both member names (UTF-16LE) + sha256(inf) + Authenticode PE hash of (dist sys)

Run from anywhere:  python tools\\build_dist.py
NOTE: rebuilds an UNSIGNED dist; do not run it after the owner's elevated sign_install.ps1 signed the files.
"""
from __future__ import annotations

import hashlib
import os
import struct
import struct as _struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
DIST = os.path.join(ROOT, "dist")
SRC_SYS = os.path.join(ROOT, "cabs", "cab1", "usbwifi_ndis650.sys")
SRC_INF = os.path.join(ROOT, "cabs", "cab1", "usbwifi_ndis650.inf")
DST_SYS = os.path.join(DIST, "usbwifi_ndis650.sys")
DST_INF = os.path.join(DIST, "usbwifi_ndis650.inf")
DST_CAT = os.path.join(DIST, "usbwifi_ndis650_patched.cat")
CDF = os.path.join(TOOLS, "usbwifi_ndis650_patched.cdf")

SRC_SHA256 = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"
DST_SHA256 = "e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d"
# Authenticode PE digest (skips CheckSum + Security directory entry, drops cert table):
#   vendor cab1 sys -> member #1 of the vendor catalog (cabs/cab1/usbwifi_ndis650.cat)
#   dist patched sys -> member of dist/usbwifi_ndis650_patched.cat
VENDOR_PE_SHA256 = "0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c"
DST_PE_SHA256 = "9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc"

INF_EDITS = [
    (b"CatalogFile\t= usbwifi_ndis650.cat", b"CatalogFile\t= usbwifi_ndis650_patched.cat"),
    (b"DriverVer = 06/11/2026,22.52.6.815", b"DriverVer = 12/17/2026,22.52.6.816"),
]

CDF_TEXT = (
    "; CDF for makecat: builds dist\\usbwifi_ndis650_patched.cat from dist\\usbwifi_ndis650.inf + .sys\r\n"
    "; Run from repo root:  makecat tools\\usbwifi_ndis650_patched.cdf\r\n"
    "; CatalogVersion=2 + HashAlgorithms=SHA256 -> SHA-256 catalog (CTL 1.3.6.1.4.1.311.12.1.3),\r\n"
    "; like the vendor catalog; <HASH> prefix + ATTR1 File= are required for v2 members.\r\n"
    "[CatalogHeader]\r\n"
    "Name=usbwifi_ndis650_patched.cat\r\n"
    "ResultDir=dist\r\n"
    "CatalogVersion=2\r\n"
    "HashAlgorithms=SHA256\r\n"
    "PublicVersion=0.1\r\n"
    "EncodingType=0x00010001\r\n"
    "CATATTR1=0x10010001:OSAttr:2:10.0\r\n"
    "\r\n"
    "[CatalogFiles]\r\n"
    "<HASH>usbwifi_ndis650.inf=dist\\usbwifi_ndis650.inf\r\n"
    "<HASH>usbwifi_ndis650.infATTR1=0x11010001:File:usbwifi_ndis650.inf\r\n"
    "<HASH>usbwifi_ndis650.sys=dist\\usbwifi_ndis650.sys\r\n"
    "<HASH>usbwifi_ndis650.sysATTR1=0x11010001:File:usbwifi_ndis650.sys\r\n"
)

MAKECAT_CANDIDATES = [
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe",
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\makecat.exe",
    r"C:\Program Files\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe",
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_makecat() -> str:
    for p in MAKECAT_CANDIDATES:
        if os.path.isfile(p):
            return p
    kits = r"C:\Program Files (x86)\Windows Kits\10\bin"
    if os.path.isdir(kits):
        vers = sorted((d for d in os.listdir(kits) if d[:2].isdigit()), reverse=True)
        for v in vers:
            p = os.path.join(kits, v, "x64", "makecat.exe")
            if os.path.isfile(p):
                return p
    raise SystemExit("ERROR: makecat.exe not found in Windows Kits 10 bin")


def pe_authenticode_sha256(data: bytes) -> str:
    """Authenticode PE digest (sha256) per the Windows PE signing spec.

    The digest is computed over the file with the CheckSum field (4 bytes) and the Security
    data-directory entry (8 bytes) *skipped* (not zeroed), the certificate table excluded and
    any trailing bytes after it dropped.
    """
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    coff = e_lfanew + 4
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise ValueError("not PE32+ (x64)")
    checksum_off = opt + 64
    dd_off = opt + 112
    sec_entry_off = dd_off + 4 * 8
    cert_off, cert_size = struct.unpack_from("<II", data, sec_entry_off)

    chunks = [
        data[:checksum_off],
        data[checksum_off + 4:sec_entry_off],
        data[sec_entry_off + 8:cert_off if (cert_off and cert_size) else len(data)],
    ]
    if cert_off and cert_size:
        chunks.append(data[cert_off + cert_size:])
    return hashlib.sha256(b"".join(chunks)).hexdigest()


def main() -> int:
    os.makedirs(DIST, exist_ok=True)
    sys.path.insert(0, TOOLS)
    import apply_patch  # noqa: E402  (local module)

    print("== build_dist.py ==")
    print("root:", ROOT)

    # --- 1. sys -------------------------------------------------------------
    print("\n[1/4] usbwifi_ndis650.sys")
    if not os.path.isfile(SRC_SYS):
        print("ERROR: missing vendor input", SRC_SYS)
        return 1
    src_sha = sha256_file(SRC_SYS)
    if src_sha != SRC_SHA256:
        print("ERROR: vendor input sha256 %s != %s" % (src_sha, SRC_SHA256))
        return 1
    if os.path.isfile(DST_SYS) and sha256_file(DST_SYS) == DST_SHA256:
        print("dist sys already patched:", DST_SHA256)
    else:
        rc = apply_patch.cmd_apply(SRC_SYS, DST_SYS)
        if rc != 0:
            print("ERROR: apply_patch failed rc=%d" % rc)
            return 1
    if sha256_file(DST_SYS) != DST_SHA256:
        print("ERROR: dist sys sha256 mismatch")
        return 1
    print("dist sys sha256:", DST_SHA256, "(OK)")

    # --- 2. inf -------------------------------------------------------------
    print("\n[2/4] usbwifi_ndis650.inf")
    with open(SRC_INF, "rb") as f:
        inf = f.read()
    for old, new in INF_EDITS:
        n = inf.count(old)
        if n != 1:
            print("ERROR: expected exactly 1 occurrence of %r in cab1 INF, found %d" % (old, n))
            return 1
        inf = inf.replace(old, new)
        print("edited: %s -> %s" % (old.decode("ascii"), new.decode("ascii")))
    if inf[:3] == b"\xef\xbb\xbf":
        print("ERROR: unexpected BOM in INF")
        return 1
    with open(DST_INF, "wb") as f:
        f.write(inf)
    print("dist inf written: %d bytes, sha256 %s" % (len(inf), sha256_file(DST_INF)))
    # sanity: HWIDs untouched (4 in each architecture section => 8 occurrences of "USB\\VID_350B")
    hwid_count = inf.count(b"USB\\VID_350B&PID_")
    if hwid_count != 8:
        print("ERROR: HWID line count changed: %d (expected 8)" % hwid_count)
        return 1
    if b"PnpLockdown = 1" not in inf or b"KmdfLibraryVersion = 1.15" not in inf:
        print("ERROR: PnpLockdown/KMDF lines missing from INF")
        return 1

    # --- 3. cdf -------------------------------------------------------------
    print("\n[3/4] cdf")
    with open(CDF, "wb") as f:
        f.write(CDF_TEXT.encode("ascii"))
    print("cdf written:", CDF)

    # --- 4. makecat ---------------------------------------------------------
    print("\n[4/4] makecat")
    makecat = find_makecat()
    print("makecat:", makecat)
    if os.path.isfile(DST_CAT):
        os.remove(DST_CAT)
    proc = subprocess.run(
        [makecat, "-v", os.path.relpath(CDF, ROOT)],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    print(proc.stdout.strip())
    if proc.returncode != 0:
        print("ERROR: makecat rc=%d" % proc.returncode)
        return 1
    if not os.path.isfile(DST_CAT):
        print("ERROR: makecat did not produce", DST_CAT)
        return 1
    print("cat written: %s (%d bytes), sha256 %s" % (DST_CAT, os.path.getsize(DST_CAT), sha256_file(DST_CAT)))

    # --- 5. verify catalog membership --------------------------------------
    print("\n[verify] catalog membership")
    with open(DST_CAT, "rb") as f:
        cat = f.read()
    ok = True
    for name in (b"usbwifi_ndis650.inf", b"usbwifi_ndis650.sys"):
        present = name.decode("ascii").encode("utf-16-le") in cat
        print("  member name %-22s in cat: %s" % (name.decode("ascii"), "YES" if present else "NO"))
        ok = ok and present
    inf_hash = sha256_file(DST_INF)
    present = bytes.fromhex(inf_hash) in cat
    print("  sha256(inf) %s... in cat: %s" % (inf_hash[:16], "YES" if present else "NO"))
    ok = ok and present
    with open(DST_SYS, "rb") as f:
        sys_bytes = f.read()
    pe_hash = pe_authenticode_sha256(sys_bytes)
    present = bytes.fromhex(pe_hash) in cat
    print("  Authenticode PE sha256(sys) %s... in cat: %s" % (pe_hash[:16], "YES" if present else "NO"))
    ok = ok and present
    print("  pe_authenticode_sha256(vendor cab1 sys) = %s" % pe_authenticode_sha256(open(SRC_SYS, "rb").read()))
    vendor_pe = pe_authenticode_sha256(open(SRC_SYS, "rb").read())
    if vendor_pe != VENDOR_PE_SHA256:
        print("ERROR: PE digest algorithm check failed: vendor sys PE hash %s != vendor catalog member %s" % (vendor_pe, VENDOR_PE_SHA256))
        return 1
    print("  vendor PE hash == member hash in vendor cab1 catalog (%s...): YES" % VENDOR_PE_SHA256[:16])
    print("  pe_authenticode_sha256(dist sys) = %s (expected %s)" % (pe_hash, DST_PE_SHA256))
    if pe_hash != DST_PE_SHA256:
        print("ERROR: dist sys PE hash unexpected")
        return 1
    if not ok:
        print("ERROR: catalog membership check failed")
        return 1
    print("\nBUILD OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
