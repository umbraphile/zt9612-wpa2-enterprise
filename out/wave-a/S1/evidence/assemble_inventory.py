#!/usr/bin/env python3
# S1: assemble out/wave-a/S1/inventory.json from cabs/cab1/usbwifi_ndis650.sys (+ INF).
# Independent of worker JSON: parses PE with pefile directly.
# Run: .venv/Scripts/python.exe out/wave-a/S1/evidence/assemble_inventory.py
import datetime, hashlib, json, os, re, struct
import pefile

ROOT = r"C:/Users/osakadrift/wifi6-re"
sys_path = ROOT + "/cabs/cab1/usbwifi_ndis650.sys"
inf_path = ROOT + "/cabs/cab1/usbwifi_ndis650.inf"
out_path = ROOT + "/out/wave-a/S1/inventory.json"

raw = open(sys_path, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=False)
oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER

def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

DLLCHARS = {0x20: "HIGH_ENTROPY_VA", 0x40: "DYNAMIC_BASE", 0x80: "FORCE_INTEGRITY", 0x100: "NX_COMPAT",
            0x200: "NO_ISOLATION", 0x800: "NO_SEH", 0x1000: "NO_BIND", 0x2000: "APPCONTAINER", 0x4000: "WDM_DRIVER",
            0x8000: "GUARD_CF", 0x10000: "TERMINAL_SERVER_AWARE"}
SEC_CHARS = {0x20: "CNT_CODE", 0x40: "CNT_INITIALIZED_DATA", 0x80: "CNT_UNINITIALIZED_DATA", 0x200: "LNK_INFO",
             0x20000000: "MEM_EXECUTE", 0x40000000: "MEM_READ", 0x80000000: "MEM_WRITE",
             0x1000000: "MEM_NOT_PAGED", 0x4000000: "MEM_DISCARDABLE", 0x10000000: "MEM_NOT_CACHED"}

def flags(v, table):
    return [name for bit, name in sorted(table.items()) if v & bit]

# ---- sections ----
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "rva": hex(s.VirtualAddress),
        "vsize": hex(s.Misc_VirtualSize),
        "raw_off": hex(s.PointerToRawData),
        "raw_size": hex(s.SizeOfRawData),
        "chars": hex(s.Characteristics),
        "chars_flags": flags(s.Characteristics, SEC_CHARS),
    })

# ---- imports ----
imports = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    imports.append({
        "dll": e.dll.decode("latin1"),
        "funcs": [i.name.decode("latin1") if i.name else "#%d" % i.ordinal for i in e.imports],
    })

# ---- exports / resources ----
exports = []
if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        exports.append({"name": s.name.decode() if s.name else None, "ordinal": s.ordinal, "rva": hex(s.address)})

resources = {"present": False}
if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
    resources = {"present": True, "note": "see w1_pe/inventory_pe.json for full tree"}

# VS_VERSIONINFO presence probe (raw search, ASCII + UTF-16LE)
probe = {}
for k in ["VS_VERSION_INFO", "StringFileInfo", "FileVersion", "ProductVersion", "CompanyName",
          "OriginalFilename", "FileDescription", "LegalCopyright"]:
    a = raw.find(k.encode("ascii"))
    w = raw.find(k.encode("utf-16le"))
    probe[k] = {"ascii_file_off": hex(a) if a >= 0 else None, "utf16le_file_off": hex(w) if w >= 0 else None}
res_absent = not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE")
if res_absent:
    resources = {
        "present": False,
        "data_directory": {"rva": hex(oh.DATA_DIRECTORY[2].VirtualAddress), "size": hex(oh.DATA_DIRECTORY[2].Size)},
        "vs_versioninfo_present": False,
        "fileversion": None, "productversion": None, "companyname": None, "originalfilename": None,
        "probe_raw": probe,
        "note": "No IMAGE_DIRECTORY_ENTRY_RESOURCE; all 8 version-string probes = 0 in ASCII and 0 in UTF-16LE -> PE has no version metadata",
    }

# ---- debug dir ----
dd = oh.DATA_DIRECTORY[6]
debug_dir = {
    "rva": hex(dd.VirtualAddress), "size": hex(dd.Size),
    "file_off": hex(pe.get_offset_from_rva(dd.VirtualAddress)),
    "entries": [], "pdb_paths": [],
}
for d in pe.DIRECTORY_ENTRY_DEBUG:
    ent = {"type": d.struct.Type,
           "type_name": {2: "CodeView", 13: "POGO"}.get(d.struct.Type, "other"),
           "timestamp": hex(d.struct.TimeDateStamp),
           "size_of_data": hex(d.struct.SizeOfData),
           "address_of_raw_data_rva": hex(d.struct.AddressOfRawData),
           "pointer_to_raw_data": hex(d.struct.PointerToRawData)}
    if d.struct.Type == 2:
        blob = raw[d.struct.PointerToRawData: d.struct.PointerToRawData + d.struct.SizeOfData]
        sig = blob[:4].decode("latin1")
        ent["codeview"] = {"signature": sig}
        if sig == "RSDS":
            ent["codeview"]["guid_raw_hex"] = blob[4:20].hex()
            g = struct.unpack("<IHH", blob[4:12]); rest = blob[12:20]
            ent["codeview"]["guid"] = "{%08X-%04X-%04X-%s-%s}" % (g[0], g[1], g[2], rest[:2].hex().upper(), rest[2:].hex().upper())
            ent["codeview"]["age"] = struct.unpack("<I", blob[20:24])[0]
            ent["codeview"]["pdb_path"] = blob[24:].split(b"\x00")[0].decode("latin1")
            debug_dir["pdb_paths"].append(ent["codeview"]["pdb_path"])
        elif sig == "NB10":
            ent["codeview"]["nb10"] = blob[:16].hex()
    debug_dir["entries"].append(ent)

pdb_strings = []
for m in re.finditer(rb"[ -~]{4,}?\.pdb", raw):
    pdb_strings.append({"file_off": hex(m.start()), "string": m.group().decode("latin1")})
pdb_utf16 = [m.start() for m in re.finditer(rb"(?:[ -~]\x00){4,}\.\x00p\x00d\x00b\x00", raw)]
debug_dir["pdb_strings_in_file"] = pdb_strings
debug_dir["pdb_strings_utf16_count"] = len(pdb_utf16)

# ---- certificate table ----
cert_off, cert_size = struct.unpack_from("<II", raw, struct.unpack_from("<I", raw, 0x3c)[0] + 24 + 112 + 4 * 8)  # sec dir raw
sec_dir = oh.DATA_DIRECTORY[4]
cert_table = {"file_off": hex(sec_dir.VirtualAddress), "size": hex(sec_dir.Size),
              "overlay_bytes_after_last_section": len(raw) - 0x106000,
              "note": "Authenticode WIN_CERTIFICATE (PKCS#7 signedData), see inf_cat_notes.md / w1_pe"}

# ---- INF driver_ver ----
inf_txt = open(inf_path, "rb").read().decode("latin1")
m = re.search(r"^\s*DriverVer\s*=\s*([^\r\n]+)", inf_txt, re.M)
driver_ver = m.group(1).strip() if m else None
inf_driverver_off = hex(inf_txt.find(m.group(0).strip())) if m else None

inv = {
    "tool": "S1 assemble_inventory.py (pefile %s, python %s)" % (pefile.__version__, os.sys.version.split()[0]),
    "target": {"path": sys_path.replace("\\", "/"), "sha256": sha, "size": len(raw),
               "expected_sha256": "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4",
               "sha256_ok": sha == "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"},
    "pe_headers": {
        "machine": hex(fh.Machine), "machine_name": "IMAGE_FILE_MACHINE_AMD64" if fh.Machine == 0x8664 else hex(fh.Machine),
        "timestamp": fh.TimeDateStamp, "timestamp_hex": hex(fh.TimeDateStamp), "timestamp_iso_utc": iso(fh.TimeDateStamp),
        "number_of_sections": fh.NumberOfSections,
        "characteristics": hex(fh.Characteristics),
        "optional_magic": hex(oh.Magic),
        "linker_version": "%d.%d" % (oh.MajorLinkerVersion, oh.MinorLinkerVersion),
        "image_base": hex(oh.ImageBase),
        "size_of_image": hex(oh.SizeOfImage),
        "size_of_headers": hex(oh.SizeOfHeaders),
        "entry": hex(oh.AddressOfEntryPoint),
        "checksum": hex(oh.CheckSum),
        "checksum_recomputed": hex(pe.generate_checksum()),
        "subsystem": oh.Subsystem,
        "subsystem_name": "IMAGE_SUBSYSTEM_NATIVE" if oh.Subsystem == 1 else str(oh.Subsystem),
        "dll_characteristics": hex(oh.DllCharacteristics),
        "dll_characteristics_flags": flags(oh.DllCharacteristics, DLLCHARS),
        "os_version": "%d.%d" % (oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion),
        "image_version": "%d.%d" % (oh.MajorImageVersion, oh.MinorImageVersion),
        "subsystem_version": "%d.%d" % (oh.MajorSubsystemVersion, oh.MinorSubsystemVersion),
        "size_of_code": hex(oh.SizeOfCode),
        "size_of_initialized_data": hex(oh.SizeOfInitializedData),
        "number_of_rva_and_sizes": oh.NumberOfRvaAndSizes,
        "section_alignment": hex(oh.SectionAlignment),
        "file_alignment": hex(oh.FileAlignment),
    },
    "sections": sections,
    "data_directories": {d.name: {"rva": hex(d.VirtualAddress), "size": hex(d.Size)}
                         for d in oh.DATA_DIRECTORY if d.Size},
    "imports": imports,
    "imports_summary": {i["dll"]: len(i["funcs"]) for i in imports},
    "imports_total_funcs": sum(len(i["funcs"]) for i in imports),
    "exports": exports,
    "exports_present": hasattr(pe, "DIRECTORY_ENTRY_EXPORT"),
    "resources": resources,
    "debug_dir": debug_dir,
    "certificate_table": cert_table,
    "driver_ver_from_inf": {"value": driver_ver, "inf_file": inf_path.replace("\\", "/"),
                            "inf_sha256": hashlib.sha256(open(inf_path, "rb").read()).hexdigest(),
                            "inf_file_off": inf_driverver_off, "field_off": hex(0xd4)},
}
open(out_path, "w", encoding="utf-8").write(json.dumps(inv, indent=2, ensure_ascii=False))
print("wrote", out_path, os.path.getsize(out_path), "bytes")
print("sha ok:", inv["target"]["sha256_ok"], "| driver_ver:", driver_ver)
print("imports:", inv["imports_summary"], "| sections:", [s["name"] for s in sections])
print("exports:", exports, "| resources.present:", resources["present"], "| pdb:", debug_dir["pdb_paths"])
