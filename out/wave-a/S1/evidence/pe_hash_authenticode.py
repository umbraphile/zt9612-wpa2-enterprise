#!/usr/bin/env python3
# S1: Authenticode PE hash (skip-mode) of cabs/cab1/usbwifi_ndis650.sys vs CAT members.
# Skip-mode = hash file excluding CheckSum (4 B), SecurityDirectory entry (8 B), and the certificate table.
import hashlib, struct
ROOT = r"C:/Users/osakadrift/wifi6-re"
for p in ["cabs/cab1/usbwifi_ndis650.sys", "cabs/cab2/usbwifi_ndis650.sys",
          "cabs/cab3/usbwifi_ndis620.sys", "cabs/cab4/usbwifi_ndis620.sys"]:
    raw = open(ROOT + "/" + p, "rb").read()
    opt = struct.unpack_from("<I", raw, 0x3c)[0] + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    dd_base = 96 if magic == 0x10b else 112  # PE32 vs PE32+
    cks = opt + 64
    sec = opt + dd_base + 4 * 8
    certoff, certlen = struct.unpack_from("<II", raw, sec)
    print(p, "magic", hex(magic), "cert_off", hex(certoff), "cert_len", certlen, "file_len", len(raw))
    for alg in ("sha256", "sha1"):
        h = hashlib.new(alg)
        h.update(raw[:cks]); h.update(raw[cks + 4:sec]); h.update(raw[sec + 8:certoff])
        print("   ", alg, h.hexdigest())
