import json, hashlib, struct, os

ROOT = r"C:/Users/osakadrift/wifi6-re"
SRC  = ROOT + "/cabs/cab1/usbwifi_ndis650.sys"
OUT  = ROOT + "/out/wave-a"
b = open(SRC, "rb").read()
sha = hashlib.sha256(b).hexdigest()
assert sha == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4", sha

def fo(rva):
    return rva - 0x1a00 if rva >= 0xd3000 else rva - 0xc00
def hx(off, n):
    return b[off:off+n].hex()

# --- worker's own re-reads -------------------------------------------------
arrays = []
for rva, cnt, tlv in ((0xfc090, 22, "WDI_TLV_UNICAST_ALGORITHM_LIST"),
                      (0xfc140, 22, "WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST"),
                      (0xfc1f0, 3,  "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST")):
    o = fo(rva)
    pairs = []
    for i in range(cnt):
        a, c = struct.unpack_from("<II", b, o + i*8)
        pairs.append([a, c])
    arrays.append({"tlv": tlv, "rva": hex(rva), "file_offset": hex(o), "count": cnt,
                   "element_size": 8, "raw_sha256": hashlib.sha256(b[o:o+cnt*8]).hexdigest(),
                   "pairs": pairs})
byte_checks = []
for rva, n, exp, note in (
    (0x8d714, 6, "41bc01000000", "mov r12d,1"),
    (0x8d75a, 5, "458d442415",   "lea r8d,[r12+0x15] -> 0x16 = 22"),
    (0x8d789, 5, "458d5c2402",   "lea r11d,[r12+2] -> 3"),
    (0x8d766, 7, "488d0d23e90600", "lea rcx,[rip+..] -> 0x1400fc090"),
    (0x8d772, 7, "488d15c7e90600", "lea rdx,[rip+..] -> 0x1400fc140"),
    (0x8d7ad, 7, "488d053cea0600", "lea rax,[rip+..] -> 0x1400fc1f0"),
    (0x8d832, 7, "448983c0000000", "mov [rbx+0xc0],r8d (count unicast=22)"),
    (0x8d840, 7, "448983d8000000", "mov [rbx+0xd8],r8d (count multicast=22)"),
    (0x8d847, 7, "44899bf0000000", "mov [rbx+0xf0],r11d (count mgmt=3)"),
    (0x8d779, 5, "4488634a45",     "mov byte [rbx+0x4a],r12b -> SAEAuthenticationSupported=1"),
    (0x8d7bd, 5, "4488734783",     "mov byte [rbx+0x47],r14b(=0) -> Miracast-sink field"),
    (0x75b8f, 3, "8b4338",         "mov eax,[rbx+0x38] (internal auth)"),
    (0x75b92, 5, "a9f3ffffff",     "test eax,0xfffffff3 -> allows only 0,4,8"),
    (0x75b97, 6, "0f853e010000",   "jne 0x75cdb (reject branch)"),
    (0x75ba0, 6, "0f8435010000",   "je 0x75cdb (auth==0xc rejected)"),
    (0x77044, 5, "83ea01743f",     "sub edx,1; je +0x3f (auth mapping chain)"),
):
    got = hx(fo(rva), n)
    byte_checks.append({"rva": hex(rva), "file_offset": hex(fo(rva)), "bytes": got,
                        "expected": exp, "ok": got == exp, "note": note})

# OID/task table re-read
def cstr(off):
    e = b.index(b"\0", off)
    return b[off:e].decode("ascii", "replace")
tbl = []
for base, stride, n, kind, hp in ((0xfc4b0, 0xa8, 16, "TASK", 0x80), (0xfcf30, 0x80, 27, "OID", 0x78)):
    for i in range(n):
        rec = base + i*stride
        f = fo(rec)
        tbl.append({"kind": kind, "slot": i, "rec_rva": hex(rec), "rec_file_offset": hex(f),
                    "class": struct.unpack_from("<I", b, f)[0],
                    "message_id": hex(struct.unpack_from("<I", b, f+4)[0]),
                    "name": cstr(f+8),
                    "name_file_offset": hex(f+8),
                    "handler": hex(struct.unpack_from("<Q", b, f+hp)[0])})

patch_verify = {
    "orig_sha256": sha,
    "patched_sha256": "e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d",
    "patched_test_file": "out/wave-a/evidence/patched_TEST_ONLY.sys",
    "T1": {"rva": "0x75b97", "file_offset": "0x74f97", "orig": "0f853e010000", "new": "0f85e9240300",
           "new_target_rva": "0xa8086"},
    "T2": {"rva": "0xa8086", "file_offset": "0xa7486", "orig": "cc"*58,
           "new_hex_42b": "83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff",
           "cave_len": 58, "used": 42,
           "decoded": ["cmp eax,3", "jne 0x75cdb", "mov al,[rsp+0x51]", "neg al", "sbb ecx,ecx",
                       "and ecx,2", "mov [rbp-0x44],ecx", "mov dword [rbp-0x1c],0xfac01",
                       "mov dword [rbp-0x20],1", "jmp 0x75bb2"]},
    "verified_by": "out/wave-a/evidence/worker_verify_patch.py + llvm-objdump of patched_TEST_ONLY.sys",
}

ver = {
    "worker": "Wave A worker (level 1)",
    "source_sha256": sha,
    "byte_reread_arrays": arrays,
    "code_byte_checks": byte_checks,
    "code_byte_checks_all_ok": all(c["ok"] for c in byte_checks),
    "wdi_dispatch_table": {"task_records": 16, "task_stride": "0xa8", "task_base_rva": "0xfc4b0",
                           "oid_records": 27, "oid_stride": "0x80", "oid_base_rva": "0xfcf30",
                           "handler_ptr_offsets": {"TASK": "+0x80", "OID": "+0x78"},
                           "records": tbl},
    "wdi_string_count_regex": 489,
    "wdi_raw_token_count": b.count(b"WDI_"),
    "gate_75b92": {"rva": "0x75b92", "file_offset": hex(fo(0x75b92)), "bytes": hx(fo(0x75b92), 5),
                   "meaning": "test eax,0xfffffff3; jne 0x75cdb -> CCMP branch accepts internal auth {0,4,8} only; internal auth 3 (EAP, from WDI RSNA=6 / WPA=3) -> reject 0x75cdb"},
    "patch_test": patch_verify,
    "o4_crosscheck": {"subagent": "S5", "method": "independent data-driven pair scan + RIP-relative xref",
                      "result": "agreement on all three arrays (rva, count 22/22/3, raw_hex, pairs) and all boolean answers",
                      "files": ["out/wave-a/S5/crosscheck.json", "out/wave-a/S5/comparison.json"]},
    "dynamic_confirmation": {
        "source": "out/wave-b/DYNAMIC-FACTS.md",
        "installed_driver_sha256_matches": True,
        "netsh_list_matches_22_pair_arrays": True,
        "mapping": {
            "named_lines": "(1,0) Open None; (1,1)/(2,1) Open WEP-40; (1,5)/(2,5) Open WEP-104; (1,0x101)/(2,0x101) Open WEP; (3,2)/(4,2)/(6,2)/(7,2) WPA/WPA2-Ent/Pers TKIP; (3,4)/(4,4)/(6,4)/(7,4) WPA/WPA2-Ent/Pers CCMP; (9,4) WPA3-Personal CCMP",
            "vendor_defined_lines": "(0x80000001,1) WEP-40bit; (0x80000001,5) WEP-104bit; (0x80000001,2) TKIP; (0x80000001,4) CCMP; (0x80000010,0x80000010) Vendor defined; (0x80000011,0x80000010) Vendor defined",
        },
        "failure_signature": "8000 -> 11000 -> ~4 s -> 8002 'driver disconnected during network negotiation', no 11001/11010/12011 -> matches reject branch at 0x75cdb (empty crypto -> async failure)"},
    "corrections_to_subagent_reports": [
        "S3 rev.1 claimed capability counts 6/6/3 and a static-vs-netsh discrepancy; worker byte re-read + S3 rev.2 confirm 22/22/3 and full agreement with netsh.",
        "S3 rev.1 claimed SAEAuthenticationSupported=0 at 0x8d7bd; correct is [rbx+0x4a]=1 (0x8d779), 0x8d7bd is the Miracast-sink field.",
        "Worker's own first reading of the 0x77044 chain (10 -> 4) was wrong; re-derived 10 -> 8 (AUTOMATIC), matches S3 rev.2."
    ]
}
json.dump(ver, open(OUT + "/evidence/worker_verification.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

# --- merge cap_table.json --------------------------------------------------
cap = json.load(open(ROOT + "/out/wave-a/S2/cap_table.json", encoding="utf-8"))
cap["merged_by"] = "wave-a worker from out/wave-a/S2/cap_table.json (S2 subagent, verified)"
cap["worker_verification"] = {
    "byte_reread": "out/wave-a/evidence/worker_verification.json:byte_reread_arrays",
    "all_code_byte_checks_ok": ver["code_byte_checks_all_ok"],
    "counts_confirmed": "22 / 22 / 3 (r12d=1 @0x8d714; r8d=r12+0x15 @0x8d75a; r11d=r12+2 @0x8d789)",
    "o4_crosscheck": "S5 independent scan: full agreement (out/wave-a/S5/comparison.json)",
    "dynamic_confirmation": "netsh list of Wave B = 13 named + 6 vendor-defined lines = exactly the 22 pairs (see worker_verification.json:dynamic_confirmation)",
}
cap["worker_answers_summary"] = {
    "wpa2_enterprise_advertised": True,
    "wpa3_enterprise_advertised": False,
    "wpa3_ent_192_advertised": False,
    "sae_advertised": True,
    "owe_advertised": False,
    "gcmp_256_advertised": False,
    "ccmp_256_advertised": False,
    "bip_gmac_256_advertised": False,
    "sae_authentication_supported_flag": True,
    "mf_p_capable": True,
    "note": "advertised != working: WPA2-Enterprise is advertised but its connect path is rejected at 0x75b92/0x75cdb"
}
json.dump(cap, open(OUT + "/cap_table.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

# --- merge oid_map.json ---------------------------------------------------
om = json.load(open(ROOT + "/out/wave-a/S3/oid_map.json", encoding="utf-8"))
om["merged_by"] = "wave-a worker from out/wave-a/S3/oid_map.json (S3 subagent)"
om["dispatch"] = {
    "dispatcher_rva": "0x93a08",
    "lookup_rva": "0x95ab8",
    "task_table_base_rva": "0xfc4b0", "task_stride": "0xa8", "task_records": 16,
    "oid_table_base_rva": "0xfcf30", "oid_stride": "0x80", "oid_records": 27,
    "handler_ptr_offsets": {"TASK": "+0x80", "OID": "+0x78"},
    "worker_reread": "out/wave-a/evidence/worker_verification.json:wdi_dispatch_table",
    "full_table": "out/wave-a/evidence/worker_verify_oidtable.log"
}
om["worker_verification"] = {
    "table_reread_records": len(tbl),
    "wdi_strings_regex": ver["wdi_string_count_regex"],
    "spot_checks": ["OID_WDI_TASK_CONNECT slot 3 rec 0xfc6a8 id 0xe4400006 handler 0x914a0",
                    "OID_WDI_GET_ADAPTER_CAPABILITIES slot 7 rec 0xfd2b0 id 0xe4400025 handler 0x8e100",
                    "OID_WDI_SET_ADD_CIPHER_KEYS slot 0 rec 0xfcf30 id 0xe440001d handler 0x8eb30",
                    "OID_WDI_SET_SAE_AUTH_PARAMS slot 25 rec 0xfdbb0 id 0xe4400087 handler 0x90e80"]
}
json.dump(om, open(OUT + "/oid_map.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

for f in (OUT + "/cap_table.json", OUT + "/oid_map.json", OUT + "/evidence/worker_verification.json"):
    print(f, os.path.getsize(f), hashlib.sha256(open(f, "rb").read()).hexdigest())
print("byte checks ok:", ver["code_byte_checks_all_ok"], "arrays:", [(a["rva"], a["count"]) for a in arrays])
print("table records:", len(tbl))
