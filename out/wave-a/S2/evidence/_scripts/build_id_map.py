import json, collections, pefile

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
EV = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence"
d = json.load(open(EV + "/_scripts/idmap_raw.json"))
rows = []
for k, v in d.items():
    i = int(k)
    rows.append((i, v[0], v[1]))
rows.sort()

real = [(i, va, name) for i, va, name in rows if name and name != "UNKNOWN_TLV"]
unk = [(i, va, name) for i, va, name in rows if not name or name == "UNKNOWN_TLV"]
print("total ids", len(rows), "real", len(real), "default/unknown", len(unk))
print("real id range", hex(real[0][0]), hex(real[-1][0]))
# gaps within 0..0x60
missing = [hex(i) for i in range(0, 0x61) if i not in {r[0] for r in real}]
print("missing in 0x00-0x60:", missing)
print("missing count in 0..0x120:", len([i for i in range(0x120) if i not in {r[0] for r in real}]))
print("real ids >= 0x200:", [(hex(i), n) for i, va, n in real if i >= 0x200][:60])

# sanity: unique names count
print("unique names", len({n for _, _, n in real}))

with open(EV + "/tlv_id_name_map.tsv", "w", encoding="utf-8", newline="\n") as f:
    f.write("tlv_id_hex\ttlv_id_dec\tname\tstring_rva\tsource\n")
    printed = set()
    for i, va, name in real:
        f.write(f"0x{i:04x}\t{i}\t{name}\t0x{va-0x140000000:08x}\tswitch\n")
        printed.add(i)
    for i in range(0x00, 0x61):
        if i not in printed:
            va, name = d[str(i)][0], d[str(i)][1]
            f.write(f"0x{i:04x}\t{i}\t{name or 'UNKNOWN_TLV'}\t0x{va-0x140000000:08x}\tdefault\n")
            printed.add(i)
print("wrote tlv_id_name_map.tsv rows", len(printed))
