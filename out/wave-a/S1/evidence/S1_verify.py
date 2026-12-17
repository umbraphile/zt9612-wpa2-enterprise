#!/usr/bin/env python3
# S1 independent verification of worker-reported numbers (read-only).
# Usage: python S1_verify.py > verify_report.txt
import hashlib, json, os, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = r"C:/Users/osakadrift/wifi6-re"
S1 = ROOT + "/out/wave-a/S1"

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

files = {
    "cab1": ROOT + "/cabs/cab1/usbwifi_ndis650.sys",
    "cab2": ROOT + "/cabs/cab2/usbwifi_ndis650.sys",
    "cab3": ROOT + "/cabs/cab3/usbwifi_ndis620.sys",
    "cab4": ROOT + "/cabs/cab4/usbwifi_ndis620.sys",
}
print("== sha256 / size ==")
meta = {}
for k, p in files.items():
    pe = pefile.PE(p, fast_load=True)
    meta[k] = dict(sha=sha256(p), size=os.path.getsize(p),
                   machine=hex(pe.FILE_HEADER.Machine),
                   tds=pe.FILE_HEADER.TimeDateStamp,
                   imagebase=hex(pe.OPTIONAL_HEADER.ImageBase),
                   soi=hex(pe.OPTIONAL_HEADER.SizeOfImage),
                   entry=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                   checksum=hex(pe.OPTIONAL_HEADER.CheckSum),
                   subsys=pe.OPTIONAL_HEADER.Subsystem,
                   osver=(pe.OPTIONAL_HEADER.MajorOperatingSystemVersion, pe.OPTIONAL_HEADER.MinorOperatingSystemVersion),
                   subver=(pe.OPTIONAL_HEADER.MajorSubsystemVersion, pe.OPTIONAL_HEADER.MinorSubsystemVersion),
                   nsec=pe.FILE_HEADER.NumberOfSections,
                   dllchars=hex(pe.OPTIONAL_HEADER.DllCharacteristics))
    print(k, json.dumps(meta[k]))
    pe.close()
print("all sha match SHA256_IN:", all(meta[k]["sha"] in open(ROOT + "/SHA256_IN.txt").read() for k in meta))

print("\n== target sections ==")
p1 = files["cab1"]
data = open(p1, "rb").read()
pe = pefile.PE(data=data, fast_load=False)
for s in pe.sections:
    print(s.Name.rstrip(b"\x00").decode(), hex(s.VirtualAddress), hex(s.Misc_VirtualSize),
          hex(s.PointerToRawData), hex(s.SizeOfRawData), hex(s.Characteristics))
dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
print("dirs:", {d.name: (hex(d.VirtualAddress), hex(d.Size)) for d in dd if d.Size})

print("\n== imports ==")
for e in pe.DIRECTORY_ENTRY_IMPORT:
    names = [i.name.decode() if i.name else "#%d" % i.ordinal for i in e.imports]
    print(e.dll.decode(), len(names), names[:5])
print("total funcs:", sum(len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT))

print("\n== exports/resources ==")
print("has export dir:", hasattr(pe, "DIRECTORY_ENTRY_EXPORT"))
print("has resource dir:", hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"))

print("\n== debug dir ==")
dbg = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
print("debug rva/size:", hex(dbg.VirtualAddress), hex(dbg.Size), "file_off", hex(pe.get_offset_from_rva(dbg.VirtualAddress)))
for i, d in enumerate(pe.DIRECTORY_ENTRY_DEBUG):
    print(i, "type", d.struct.Type, "size", hex(d.struct.SizeOfData),
          "rawptr", hex(d.struct.PointerToRawData), "ts", hex(d.struct.TimeDateStamp))
    if d.struct.Type == 2:
        raw = data[d.struct.PointerToRawData: d.struct.PointerToRawData + d.struct.SizeOfData]
        print("   sig", raw[:4], "guid_raw", raw[4:20].hex(), "age", struct.unpack("<I", raw[20:24])[0],
              "pdb", raw[24:].split(b"\x00")[0].decode())

print("\n== pdb strings in file ==")
import re
for m in re.finditer(rb"[ -~]{0,200}?\.pdb", data):
    print(hex(m.start()), data[m.start():m.end()].decode("latin1"))

print("\n== entry disasm (first 8 insns) ==")
md = Cs(CS_ARCH_X86, CS_MODE_64)
er = pe.OPTIONAL_HEADER.AddressOfEntryPoint
code_off = pe.get_offset_from_rva(er)
for ins in md.disasm(data[code_off:code_off + 40], 0x140000000 + er):
    print(hex(ins.address), ins.mnemonic, ins.op_str)

# ---- WDI descriptor tables (W3 claim) ----
print("\n== W3 tables check ==")
def rd32(rva): return struct.unpack("<I", data[pe.get_offset_from_rva(rva):pe.get_offset_from_rva(rva) + 4])[0]
def rd64(rva): return struct.unpack("<Q", data[pe.get_offset_from_rva(rva):pe.get_offset_from_rva(rva) + 8])[0]
def cstr(rva):
    o = pe.get_offset_from_rva(rva)
    return data[o:data.index(b"\x00", o)].decode("latin1")

def dump_table(name, base, stride, count, hoff):
    print("--", name, "base", hex(base), "stride", hex(stride), "count", count, "file_off", hex(pe.get_offset_from_rva(base)))
    rows = []
    for i in range(count):
        e = base + i * stride
        cls, cid = rd32(e), rd32(e + 4)
        o = pe.get_offset_from_rva(e + 8)
        nm = data[o:data.index(b"\x00", o)].decode("latin1")
        h = rd64(e + hoff) - 0x140000000
        rows.append((i, hex(e), cls, hex(cid), hex(h), nm))
        print(i, hex(e), "class", cls, "id", hex(cid), "name", nm, "handler_va", hex(rd64(e + hoff)), "handler_rva", hex(h),
              "in_text", 0x1000 <= h < 0xd21d1, "aligned16", h % 16 == 0)
    return rows

t_task = dump_table("TASK", 0xfc4b0, 0xa8, 16, 0x80)
t_oid = dump_table("OID", 0xfcf30, 0x80, 27, 0x78)
print("task/oid boundary:", hex(0xfc4b0 + 16 * 0xa8), "== ", hex(0xfcf30), "end oid", hex(0xfcf30 + 27 * 0x80))
print("next dword after oid table:", hex(rd32(0xfcf30 + 27 * 0x80)), "prev dword before task base:", hex(rd32(0xfc4b0 - 4)))

print("\n== dispatcher 0x95ab8 disasm ==")
o = pe.get_offset_from_rva(0x95ab8)
for ins in md.disasm(data[o:o + 0x70], 0x140095ab8):
    print(hex(ins.address), ins.mnemonic, ins.op_str)
    if ins.mnemonic == "ret":
        break

# ---- strings_wdi.tsv verification ----
print("\n== strings_wdi.tsv verify ==")
rows = [l.rstrip("\n").split("\t") for l in open(S1 + "/strings_wdi.tsv", encoding="utf-8")]
hdr, rows = rows[0], rows[1:]
print("header:", hdr, "data rows:", len(rows))
bad = 0
secs = [(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
for r in rows:
    fo, rva, sec, blen, s = int(r[0]), r[1], r[2], int(r[3]), r[4]
    b = data[fo:fo + blen]
    if b != s.encode("latin1") or b.find(b"WDI_") < 0:
        bad += 1
        if bad < 5: print("BAD", r)
    if rva:
        exp = None
        for n, va, vs, ro, rs in secs:
            if ro <= fo < ro + rs:
                exp = va + (fo - ro)
        if exp != int(rva, 16): bad += 1; print("RVA BAD", r, hex(exp) if exp else None)
    else:
        bad += 1; print("NO RVA", r)
print("rows checked:", len(rows), "bad:", bad)
# independent count
occ = len(re.findall(rb"WDI_", data))
tok = len(re.findall(rb"WDI_[A-Za-z0-9_]+", data))
print("bytes occurrences WDI_:", occ, " token matches WDI_[A-Za-z0-9_]+:", tok)
print("utf16 WDI marker count:", data.count(b"W\x00D\x00I\x00_\x00"))
print("sections distribution:")
from collections import Counter
print(Counter(r[2] for r in rows))

# ---- INF ----
print("\n== INF check ==")
inf = open(ROOT + "/cabs/cab1/usbwifi_ndis650.inf", "rb").read()
for pat in [b"DriverVer", b"PnpLockdown", b"CatalogFile", b"VID_350B&PID_", b"WirelessMode_24G", b"WirelessMode_5G", b"USBMode", b"HeMcsMap", b"Vht24gOn", b"KmdfLibraryVersion", b"DriverPackageDisplayName"]:
    idx = inf.find(pat)
    print(pat.decode(), hex(idx) if idx >= 0 else "ABSENT", inf[idx:inf.index(b"\n", idx)].rstrip(b"\r").decode("latin1") if idx >= 0 else "")
print("inf sha:", sha256(ROOT + "/cabs/cab1/usbwifi_ndis650.inf"))
print("cat sha:", sha256(ROOT + "/cabs/cab1/usbwifi_ndis650.cat"))
