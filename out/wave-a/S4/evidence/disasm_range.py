#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Annotated disassembly of a VA range in Ztopusbswsrvc.exe with resolved string/import operands.
Usage: python disasm_range.py <va_start_hex> <va_end_hex>"""
import sys, os, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, "..", "..", "..", ".."))
EXE = os.path.join(ROOT, "cabs", "cab0", "Ztopusbswsrvc.exe")
pe = pefile.PE(EXE)
data = open(EXE, "rb").read()
base = pe.OPTIONAL_HEADER.ImageBase
text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
tva = base + text.VirtualAddress
toff = text.PointerToRawData

imps = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        nm = i.name.decode() if i.name else "ord%d" % i.ordinal
        imps[i.address] = nm


def str_at(va):
    try:
        off = pe.get_offset_from_rva(va - base)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(off + 200, len(data)))
    if end > 0:
        chunk = data[off:end]
        if len(chunk) >= 3 and all(0x20 <= c < 0x7f for c in chunk):
            return chunk.decode("ascii", "replace")
    s = []
    j = off
    while j + 2 <= len(data):
        lo, hi = data[j], data[j + 1]
        if hi == 0 and 0x20 <= lo < 0x7f:
            s.append(chr(lo))
            j += 2
        else:
            break
    if len(s) >= 3:
        return "".join(s)
    return None


def main():
    a = int(sys.argv[1], 0)
    b = int(sys.argv[2], 0)
    raw = data[toff + (a - tva): toff + (b - tva)]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    prev = None
    for i in md.disasm(raw, a):
        note = ""
        if prev is not None and i.address - prev > 0:
            pass
        m = re.search(r"0x([0-9a-f]{6,8})", i.op_str)
        if m:
            v = int(m.group(1), 16)
            if v in imps:
                note = "  ; IMPORT " + imps[v]
            else:
                s = str_at(v)
                if s:
                    note = "  ; STR " + repr(s[:120])
                elif base <= v < base + 0x24000:
                    note = "  ; VA 0x%x" % v
        print("0x%08x (file 0x%06x)  %-16s %-34s%s" % (i.address, toff + (i.address - tva),
                                                       i.bytes.hex(), i.mnemonic + " " + i.op_str, note))


if __name__ == "__main__":
    main()
