#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Static PE dump for wifi6-re / wave-a / S4.
Read-only: parses files, never executes them.
Usage: python pe_dump.py
Outputs: pe_dump.log, ztopusb_strings.txt (in same dir as script)
"""
import os, sys, math, struct, hashlib, datetime, re
import pefile

BASE = os.path.dirname(os.path.abspath(__file__))
S4 = os.path.dirname(BASE)
ROOT = os.path.abspath(os.path.join(S4, "..", "..", ".."))
CAB0 = os.path.join(ROOT, "cabs", "cab0")

TARGETS = [
    ("Ztopusbswsrvc.exe", "full"),
    ("Auto_eject.exe", "brief"),
    ("uninstall.exe", "brief"),
]

LOG_LINES = []


def log(*a):
    s = " ".join(str(x) for x in a)
    LOG_LINES.append(s)
    print(s)


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    e = 0.0
    n = len(data)
    for c in freq:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rva_to_off(pe, rva):
    try:
        return pe.get_offset_from_rva(rva)
    except Exception:
        return None


def fmt_ts(ts):
    try:
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return "n/a"


MACHINE = {0x8664: "AMD64", 0x14c: "I386", 0xaa64: "ARM64", 0x1c0: "ARM"}
SUBSYS = {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 9: "WINDOWS_CE_GUI"}


def dump_headers(pe, name):
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    log("=" * 78)
    log("FILE:", name, " size:", os.path.getsize(os.path.join(CAB0, name)),
        " sha256:", sha256_of(os.path.join(CAB0, name)))
    log("-" * 78)
    log("PE_HEADER:")
    log("  Machine                : 0x%04x (%s)" % (fh.Machine, MACHINE.get(fh.Machine, "?")))
    log("  NumberOfSections       : %d" % fh.NumberOfSections)
    log("  TimeDateStamp          : 0x%08x (%s)" % (fh.TimeDateStamp, fmt_ts(fh.TimeDateStamp)))
    log("  PointerToSymbolTable   : 0x%x" % fh.PointerToSymbolTable)
    log("  NumberOfSymbols        : %d" % fh.NumberOfSymbols)
    log("  SizeOfOptionalHeader   : 0x%x" % fh.SizeOfOptionalHeader)
    log("  Characteristics        : 0x%04x" % fh.Characteristics)
    chars = []
    for bit, nm in [(0x0001, "RELOCS_STRIPPED"), (0x0002, "EXECUTABLE_IMAGE"),
                    (0x0020, "LARGE_ADDRESS_AWARE"), (0x0100, "32BIT_MACHINE"),
                    (0x0200, "DEBUG_STRIPPED"), (0x1000, "SYSTEM"), (0x2000, "DLL")]:
        if fh.Characteristics & bit:
            chars.append(nm)
    log("  Characteristics flags  : %s" % (", ".join(chars) or "-"))
    log("OPTIONAL_HEADER:")
    log("  Magic                  : 0x%04x (%s)" % (oh.Magic, "PE32+" if oh.Magic == 0x20b else "PE32"))
    log("  Subsystem              : %d (%s)" % (oh.Subsystem, SUBSYS.get(oh.Subsystem, "?")))
    log("  DllCharacteristics     : 0x%04x" % oh.DllCharacteristics)
    dflags = []
    for bit, nm in [(0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"),
                    (0x0080, "FORCE_INTEGRITY"), (0x0100, "NX_COMPAT"),
                    (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"),
                    (0x0800, "NO_BIND"), (0x1000, "APPCONTAINER"),
                    (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE")]:
        if oh.DllCharacteristics & bit:
            dflags.append(nm)
    log("  DllCharacteristics flg : %s" % (", ".join(dflags) or "-"))
    log("  ImageBase              : 0x%x" % oh.ImageBase)
    log("  AddressOfEntryPoint    : 0x%x" % oh.AddressOfEntryPoint)
    log("  SizeOfImage            : 0x%x" % oh.SizeOfImage)
    log("  SizeOfHeaders          : 0x%x" % oh.SizeOfHeaders)
    log("  CheckSum               : 0x%x" % oh.CheckSum)
    # Subsystem version
    try:
        log("  MajorSubsystemVersion  : %d.%d" % (oh.MajorSubsystemVersion, oh.MinorSubsystemVersion))
        log("  MajorOperatingSystemVer: %d.%d" % (oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion))
    except Exception:
        pass

    # NET / CLR
    net_dir = pe.DIRECTORY_ENTRY.get("COM_DESCRIPTOR") if hasattr(pe, "DIRECTORY_ENTRY") else None
    com_rva, com_size = oh.DATA_DIRECTORY[14].VirtualAddress, oh.DATA_DIRECTORY[14].Size
    log("  .NET CLR (COM Descriptor dir[14]): RVA=0x%x Size=0x%x -> %s" % (
        com_rva, com_size, "MANAGED (.NET) assembly" if (com_rva or com_size) else "NATIVE (no CLR header)"))
    # Security dir
    sec = oh.DATA_DIRECTORY[4]
    log("  Security dir[4] (Authenticode): RVA=0x%x Size=0x%x -> %s" % (
        sec.VirtualAddress, sec.Size,
        "PRESENT (%d bytes)" % sec.Size if sec.Size else "ABSENT"))
    if sec.Size:
        off = sec.VirtualAddress  # for security dir this is a file offset
        try:
            with open(os.path.join(CAB0, name), "rb") as f:
                f.seek(off)
                blob = f.read(8)
            dwLength, wRev, wCertType = struct.unpack("<IHH", blob)
            log("    WIN_CERTIFICATE: dwLength=%d wRevision=0x%04x wCertificateType=0x%04x (at file off 0x%x)" % (
                dwLength, wRev, wCertType, off))
        except Exception as e:
            log("    WIN_CERTIFICATE parse error:", e)
    # Debug dir / PDB
    try:
        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            try:
                pdb = dbg.entry.PdbFileName.rstrip(b"\x00").decode("utf-8", "replace") if dbg.struct.Type == 2 else ""
            except Exception:
                pdb = ""
            log("  DEBUG dir: type=%d size=%d timestamp=0x%08x pdb=%r" % (
                dbg.struct.Type, dbg.struct.SizeOfData, dbg.struct.TimeDateStamp, pdb))
    except Exception:
        pass
    # Rich header
    try:
        rh = pe.parse_rich_header()
        if rh:
            log("  Rich header: present, xor_key=0x%x entries=%d" % (rh.get("key", 0), len(rh.get("values", [])) or 0))
    except Exception:
        pass


def dump_sections(pe):
    log("-" * 78)
    log("SECTIONS: name | VA | VSize | RawOffset | RawSize | entropy | flags")
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        data = s.get_data()
        ch = s.Characteristics
        fl = []
        for bit, f in [(0x00000020, "CODE"), (0x00000040, "IDATA"), (0x00000080, "UDATA"),
                       (0x02000000, "DISCARDABLE"), (0x20000000, "EXECUTE"),
                       (0x40000000, "READ"), (0x80000000, "WRITE")]:
            if ch & bit:
                fl.append(f)
        log("  %-8s VA=0x%08x VSize=0x%08x RawOff=0x%08x RawSize=0x%08x ent=%.4f  %s" % (
            nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
            entropy(data), ",".join(fl)))
    if getattr(pe, "OVERLAY", None):
        ov = pe.OVERLAY
        log("  OVERLAY: offset=0x%x size=%d entropy=%.4f" % (pe.get_overlay_data_start_offset(), ov.size(), entropy(ov)))
    else:
        log("  OVERLAY: none")


INTEREST = ["setupapi", "advapi32", "ntdll", "winusb", "cfgmgr32", "wlanapi", "wlanui", "ndis",
            "netapi32", "iphlpapi", "kernel32", "user32", "shell32", "ole32", "oleaut32",
            "comctl32", "msvcrt", "ucrtbase", "vcruntime", "ws2_32", "wtsapi32", "crypt32",
            "bcrypt", "winhttp", "rpcrt4", "sechost", "shlwapi", "version", "psapi", "dbghelp"]


def dump_imports(pe, verbose=True):
    log("-" * 78)
    log("IMPORTS (grouped by DLL):")
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        log("  (none)")
        return
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("utf-8", "replace")
        funcs = []
        for imp in entry.imports:
            nm = imp.name.decode("utf-8", "replace") if imp.name else "Ordinal_%d" % imp.ordinal
            funcs.append((nm, imp.address))
        log("  %s  (%d functions)  IAT RVA=0x%x" % (dll, len(funcs), entry.struct.FirstThunk if hasattr(entry, 'struct') else 0))
        if verbose:
            for nm, addr in funcs:
                log("      %s" % nm)
        else:
            log("      " + ", ".join(nm for nm, _ in funcs))


def dump_delayed_imports(pe):
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        log("DELAY IMPORTS:")
        for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            log("  %s: %s" % (entry.dll.decode("utf-8", "replace"),
                              ", ".join((i.name or b"ord").decode("utf-8", "replace") for i in entry.imports)))


def dump_exports(pe):
    log("-" * 78)
    log("EXPORTS:")
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        log("  (none)")
        return
    exp = pe.DIRECTORY_ENTRY_EXPORT
    log("  Name: %s  Base: %d  NumberOfFunctions: %d  NumberOfNames: %d" % (
        exp.name.decode("utf-8", "replace") if exp.name else "?", exp.struct.Base,
        exp.struct.NumberOfFunctions, exp.struct.NumberOfNames))
    for sym in exp.symbols[:200]:
        log("    ord=%d rva=0x%x name=%s" % (sym.ordinal, sym.address,
                                            sym.name.decode("utf-8", "replace") if sym.name else "-"))


def dump_resources(pe, verbose=True):
    log("-" * 78)
    log("RESOURCES:")
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        log("  (none)")
        return
    RT = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
          9: "ACCELERATOR", 10: "RCDATA", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"}
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        rid = entry.struct.Id if entry.struct.Id is not None else None
        rtype = entry.name.string.decode("utf-8", "replace") if entry.name else RT.get(rid, str(rid))
        names = []
        for e2 in entry.directory.entries:
            for e3 in e2.directory.entries:
                try:
                    data = pe.get_data(e3.data.struct.OffsetToData, e3.data.struct.Size)
                except Exception:
                    continue
                names.append((e2.struct.Id, e3.data.struct.Size, e3.data.struct.OffsetToData, data))
        log("  Resource type %s: %d entries" % (rtype, len(names)))
        if verbose:
            for run, size, off, data in names[:40]:
                log("    id=%s size=%d rva=0x%x (file off 0x%x)" % (run, size, off, rva_to_off(pe, off) or 0))
                if rtype == "VERSION":
                    try:
                        fi = pe.FileInfo
                        _dump_fileinfo(fi)
                    except Exception as e:
                        log("      version parse error:", e)
                elif rtype == "MANIFEST":
                    try:
                        log("    MANIFEST (first 2500 chars):\n" + data.decode("utf-8", "replace")[:2500])
                    except Exception:
                        pass
                elif rtype == "RCDATA":
                    try:
                        log("    RCDATA (first 600 chars):\n" + data.decode("utf-8", "replace")[:600])
                    except Exception:
                        pass


def _dump_fileinfo(fi):
    keys = {"CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename",
            "ProductName", "ProductVersion", "LegalCopyright", "Comments", "LegalTrademarks"}
    for f in fi:
        for entry in getattr(f, "StringTable", []):
            for k, v in entry.entries.items():
                kk = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                vv = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                log("    VI: %s = %s" % (kk, vv))
        try:
            ff = f.ffi
            if ff:
                log("    FixedFileInfo: FileVersion %d.%d.%d.%d ProductVersion %d.%d.%d.%d Flags=0x%x OS=%d Type=%d" % (
                    ff.dwFileVersionMS >> 16, ff.dwFileVersionMS & 0xffff,
                    ff.dwFileVersionLS >> 16, ff.dwFileVersionLS & 0xffff,
                    ff.dwProductVersionMS >> 16, ff.dwProductVersionMS & 0xffff,
                    ff.dwProductVersionLS >> 16, ff.dwProductVersionLS & 0xffff,
                    ff.dwFileFlags, ff.dwFileOS, ff.dwFileType))
        except Exception:
            pass


def extract_strings(data, min_ascii=5, min_utf16=4):
    """Return list of (offset, kind, string)."""
    out = []
    # ASCII
    i = 0
    n = len(data)
    cur = bytearray()
    start = 0
    for idx in range(n):
        b = data[idx]
        if 0x20 <= b <= 0x7e or b == 0x09:
            if not cur:
                start = idx
            cur.append(b)
        else:
            if len(cur) >= min_ascii:
                out.append((start, "ASCII", cur.decode("ascii", "replace")))
            cur = bytearray()
    if len(cur) >= min_ascii:
        out.append((start, "ASCII", cur.decode("ascii", "replace")))
    # UTF-16LE
    i = 0
    while i + 2 <= n:
        # try start at i
        j = i
        chunks = []
        while j + 2 <= n:
            lo = data[j]
            hi = data[j + 1]
            if hi == 0 and (0x20 <= lo <= 0x7e):
                chunks.append(chr(lo))
                j += 2
            else:
                break
        if len(chunks) >= min_utf16:
            out.append((i, "UTF-16LE", "".join(chunks)))
            i = j
        else:
            i += 1 if data[i] else 1
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def dump_strings(data, path_out, per_target_min=5):
    strs = extract_strings(data)
    with open(path_out, "w", encoding="utf-8") as f:
        f.write("# strings dump: offset(hex)\tkind\tstring\n")
        for off, kind, s in strs:
            f.write("0x%08x\t%s\t%s\n" % (off, kind, s))
    return strs


def main():
    log("pe_dump.py static analysis; pefile %s; root=%s" % (pefile.__version__, ROOT))
    for name, mode in TARGETS:
        path = os.path.join(CAB0, name)
        if not os.path.exists(path):
            log("MISSING:", path)
            continue
        pe = pefile.PE(path, fast_load=False)
        dump_headers(pe, name)
        dump_sections(pe)
        dump_imports(pe, verbose=(mode == "full"))
        dump_delayed_imports(pe)
        dump_exports(pe)
        dump_resources(pe, verbose=(mode == "full"))
        if mode == "full":
            data = open(path, "rb").read()
            outstr = os.path.join(BASE, "ztopusb_strings.txt")
            strs = dump_strings(data, outstr)
            log("-" * 78)
            log("STRINGS: %d total (ASCII>=5, UTF-16LE>=4) -> %s" % (len(strs), outstr))
        else:
            data = open(path, "rb").read()
            strs = extract_strings(data, min_ascii=6, min_utf16=5)
            log("-" * 78)
            log("STRINGS (interesting subset, %d total):" % len(strs))
            kws = ["service", "Service", "ztop", "ZTop", "ZT", "usbwifi", "usb", "USB", "eject", "Eject",
                   "bluetooth", "Bluetooth", "BT", "wifi", "WiFi", "WIFI", "SYSTEM\\", "SOFTWARE\\",
                   "ImagePath", "DisplayName", "Start", "sc ", "net ", "Wlan", "WLAN", "driver",
                   "Driver", "setup", "Setup", "Install", "install", "NDIS", "ndis", "Radio", "radio",
                   "mode", "Mode", "switch", "Switch", "cmd", "exe", "dll", "DLL", "reg ", "HKLM",
                   "DEVICE", "Device", "\\\\.\\", "\\Device\\", "Global\\", "0x", "Uninstall"]
            seen = 0
            for off, kind, s in strs:
                if any(k in s for k in kws):
                    log("  0x%08x %-8s %s" % (off, kind, s[:200]))
                    seen += 1
            log("  -> %d keyword hits" % seen)
            dump_strings(data, os.path.join(BASE, "%s_strings.txt" % name.replace(".exe", "")))
        pe.close()

    with open(os.path.join(BASE, "pe_dump.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(LOG_LINES) + "\n")
    print("WROTE", os.path.join(BASE, "pe_dump.log"))


if __name__ == "__main__":
    main()
