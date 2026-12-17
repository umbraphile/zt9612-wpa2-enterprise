import json, struct, hashlib, sys

base = r"C:\Users\osakadrift\wifi6-re"
d = open(base + r"\cabs\cab1\usbwifi_ndis650.sys", "rb").read()

cap = json.load(open(base + r"\out\wave-a\cap_table.json", encoding="utf-8"))
print("cap keys:", list(cap.keys()))
print("answers:", json.dumps(cap.get("answers", {}), ensure_ascii=False)[:800])
for e in cap.get("entries", []):
    print(" entry:", e.get("tlv_name"), "| off", e.get("data_file_offset") or e.get("file_offset"),
          "| count", e.get("count"), "| rva", e.get("data_rva") or e.get("rva"))
print("arrays at file offsets:")
for name, off, n in [("unicast", 0xfa690, 22), ("multicast_data", 0xfa740, 22), ("multicast_mgmt", 0xfa7f0, 3)]:
    rows = [struct.unpack_from("<II", d, off + i * 8) for i in range(n)]
    print(" ", name, hex(off), rows)

p = bytearray(d)
assert p[0x74f97:0x74f97 + 6] == bytes.fromhex("0f853e010000")
p[0x74f97:0x74f97 + 6] = bytes.fromhex("0f85e9240300")
cav = bytes.fromhex("83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff")
assert len(cav) == 42
assert set(p[0xa7486:0xa7486 + 58]) == {0xcc}
p[0xa7486:0xa7486 + 42] = cav
print("my patched sha256:", hashlib.sha256(p).hexdigest())
rel = struct.unpack("<i", bytes.fromhex("e9240300"))[0]
print("T1 jne target rva:", hex(0x75b97 + 6 + rel))
