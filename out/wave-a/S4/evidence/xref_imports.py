#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Find code references (call dword ptr [IAT]) to interesting imports in Ztopusbswsrvc.exe,
and show nearby string references. Read-only."""
import os, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, "..", "..", "..", ".."))
EXE = os.path.join(ROOT, "cabs", "cab0", "Ztopusbswsrvc.exe")

pe = pefile.PE(EXE)
data = open(EXE, "rb").read()
text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
base = pe.OPTIONAL_HEADER.ImageBase
text_va = base + text.VirtualAddress
text_off = text.PointerToRawData
text_raw = data[text_off:text_off + text.SizeOfRawData]

WANT = ["WlanOpenHandle", "WlanCloseHandle", "WlanEnumInterfaces", "WlanQueryInterface",
        "WlanScan", "WlanGetAvailableNetworkList", "WlanConnect", "WlanGetProfile",
        "WlanGetProfileList", "WlanFreeMemory",
        "SetupOpenInfFileA", "SetupCloseInfFile", "SetupFindFirstLineA", "SetupFindNextLine",
        "SetupGetStringFieldA",
        "RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey",
        "StartServiceCtrlDispatcherA", "RegisterServiceCtrlHandlerA", "SetServiceStatus",
        "OpenFileMappingA", "MapViewOfFile", "UnmapViewOfFile", "CreateFileW",
        "StringFromGUID2", "GetWindowsDirectoryA", "GetFullPathNameA"]

imps = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        nm = i.name.decode() if i.name else "ord%d" % i.ordinal
        imps[nm] = i.address

md = Cs(CS_ARCH_X86, CS_MODE_32)
insns = list(md.disasm(text_raw, text_va))
print("# disassembled %d instructions, .text va=0x%x raw=0x%x" % (len(insns), text_va, text_off))

# map: for each instruction index, find near string refs (absolute imm in .rdata/.data pointing to printable)
def str_at(va):
    rva = va - base
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(data):
        return None
    # ascii
    end = data.find(b"\x00", off, min(off + 200, len(data)))
    if end < 0:
        return None
    chunk = data[off:end]
    if len(chunk) >= 4 and all(0x20 <= c < 0x7f for c in chunk):
        return chunk.decode("ascii", "replace")
    # utf16
    s = []
    j = off
    while j + 2 <= len(data):
        lo, hi = data[j], data[j + 1]
        if hi == 0 and 0x20 <= lo < 0x7f:
            s.append(chr(lo))
            j += 2
        else:
            break
    if len(s) >= 4:
        return "".join(s)
    return None

for nm in WANT:
    if nm not in imps:
        print("MISSING IMPORT:", nm)
        continue
    ia = imps[nm]
    hits = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("dword ptr [0x"):
            try:
                tgt = int(ins.op_str.split("[")[1].split("]")[0], 16)
            except Exception:
                continue
            if tgt == ia:
                hits.append(idx)
    print("\n### %s  IAT=0x%08x  call sites=%d" % (nm, ia, len(hits)))
    for idx in hits:
        ins = insns[idx]
        ctx = []
        for k in range(max(0, idx - 14), min(len(insns), idx + 4)):
            op = insns[k].op_str
            m = re.search(r"0x([0-9a-f]{6,8})", op)
            if m:
                s = str_at(int(m.group(1), 16))
                if s:
                    ctx.append("%s @0x%x" % (s[:70], insns[k].address))
        print("  call at file_off=0x%08x va=0x%08x  nearby strings: %s" % (
            text_off + (ins.address - text_va), ins.address, " | ".join(dict.fromkeys(ctx)) or "-"))
