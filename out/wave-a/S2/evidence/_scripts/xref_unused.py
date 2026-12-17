import pefile, struct, csv, bisect, re
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
EV = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence"
DATA = open(BIN, "rb").read()
pe = pefile.PE(BIN, fast_load=True)
text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
tva, toff, tsz = text.VirtualAddress, text.PointerToRawData, text.Misc_VirtualSize
tb = DATA[toff:toff+tsz]

unused = []
for r in csv.DictReader(open(EV + "/tlv_strings.tsv"), delimiter="\t"):
    if r["section"] != ".rdata": continue
    unused.append((r["name"], int(r["rva_hex"], 16)))
used = {r["name"] for r in csv.DictReader(open(EV + "/tlv_id_name_map.tsv"), delimiter="\t") if r["source"] == "switch"}
targets = {rva: n for n, rva in unused if n not in used}

# scan for lea reg,[rip+disp32] (REX + 8d /r mod=00 rm=101) targeting any of targets
hits = {}
i = 0
n = len(tb)
pat = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
for m in pat.finditer(tb):
    st = m.start()
    if st + 7 > n: continue
    disp = struct.unpack_from("<i", tb, st + 3)[0]
    va = tva + st
    tgt = va + 7 + disp
    if tgt in targets:
        hits.setdefault(tgt, []).append(va + 0x140000000)
print("targets unreferenced-by-switch:", len(targets), "with rip-lea xrefs:", len(hits))
for tgt, xs in sorted(hits.items(), key=lambda x: x[1][0]):
    print(hex(tgt), targets[tgt], [hex(x) for x in xs][:4])
