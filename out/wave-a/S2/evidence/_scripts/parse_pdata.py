import pefile, struct, sys, os

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence/functions.tsv"

pe = pefile.PE(BIN, fast_load=True)
print("ImageBase", hex(pe.OPTIONAL_HEADER.ImageBase))
for s in pe.sections:
    print(s.Name.decode().rstrip("\x00"), "RVA", hex(s.VirtualAddress), "VSize", hex(s.Misc_VirtualSize),
          "raw_off", hex(s.PointerToRawData), "raw_size", hex(s.SizeOfRawData))

sec = [s for s in pe.sections if s.Name.startswith(b".pdata")][0]
print("pdata RVA", hex(sec.VirtualAddress), "VSize", hex(sec.Misc_VirtualSize), "raw", hex(sec.PointerToRawData), hex(sec.SizeOfRawData))
data = pe.get_data(sec.VirtualAddress, sec.Misc_VirtualSize)
print("got bytes", len(data), "entries", len(data)//12, "rem", len(data)%12)
n = len(data)//12

rows = []
for i in range(n):
    b, e, u = struct.unpack_from("<III", data, i*12)
    rows.append((b, e, u))
print("first 3", [(hex(b),hex(e),hex(u)) for b,e,u in rows[:3]])
print("last 3", [(hex(b),hex(e),hex(u)) for b,e,u in rows[-3:]])

# sanity: begin < end, unwind rva within .rdata
bad = [r for r in rows if r[0] >= r[1]]
print("bad begin>=end:", len(bad))

# check which section holds unwind info
def sec_of(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.Name.decode().rstrip("\x00")
    return "?"

from collections import Counter
print("unwind sections", Counter(sec_of(u) for _,_,u in rows))
print("unwind min/max", hex(min(u for _,_,u in rows)), hex(max(u for _,_,u in rows)))

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("begin_rva\tend_rva\tsize\tunwind_rva\n")
    for b, e, u in rows:
        f.write(f"0x{b:08x}\t0x{e:08x}\t0x{e-b:x}\t0x{u:08x}\n")
print("wrote", OUT)
