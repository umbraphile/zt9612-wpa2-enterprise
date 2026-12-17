import pefile, re, collections

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
EV = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence"
DATA = open(BIN, "rb").read()
pe = pefile.PE(BIN, fast_load=True)
ImageBase = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append((s.Name.decode().rstrip("\x00"), s.PointerToRawData,
                 s.PointerToRawData + s.SizeOfRawData, s.VirtualAddress))

def off2rva(off):
    for name, ro, re_, va in SECS:
        if ro <= off < re_:
            return va + (off - ro), name
    return None, "headers"

pat = b"WDI_TLV_"
hits = []
PRINT = set(range(0x20, 0x7f))
for m in re.finditer(re.escape(pat), DATA):
    st = m.start()
    # `strings`-style boundary: preceding byte is non-printable => the run starts here
    prev_ok = (st == 0) or (DATA[st-1] not in PRINT)
    end = DATA.find(b"\x00", st)
    if end < 0: end = len(DATA)
    raw = DATA[st:end]
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        continue
    # printable check
    if not all(0x20 <= ord(c) < 0x7f for c in s):
        continue
    hits.append((st, prev_ok, s))

standalone = [h for h in hits if h[1]]
embedded = [h for h in hits if not h[1]]
print("raw matches with WDI_TLV_ printable:", len(hits))
print("standalone (preceded by NUL):", len(standalone), "embedded:", len(embedded))
print("examples embedded:", [(hex(o), s) for o, _, s in embedded[:10]])

rows = []
for off, _, s in standalone:
    rva, sec = off2rva(off)
    rows.append((off, rva, sec, s))

print("unique names:", len({r[3] for r in rows}))
print("sections:", collections.Counter(r[2] for r in rows))
print("first/last off:", hex(rows[0][0]), hex(rows[-1][0]), "rva", hex(rows[0][1]), hex(rows[-1][1]))
# duplicates?
dup = [k for k, v in collections.Counter(r[3] for r in rows).items() if v > 1]
print("dupes:", dup[:10], len(dup))
# names not starting strictly - check any with lowercase / weird
weird = [r[3] for r in rows if not re.fullmatch(r"WDI_TLV_[A-Z0-9_]+", r[3])]
print("non-canonical names:", weird[:20], len(weird))

with open(EV + "/tlv_strings.tsv", "w", encoding="utf-8", newline="\n") as f:
    f.write("file_offset_hex\trva_hex\tsection\tname\n")
    for off, rva, sec, s in rows:
        f.write(f"0x{off:08x}\t0x{rva:08x}\t{sec}\t{s}\n")
print("wrote", EV + "/tlv_strings.tsv", len(rows))
