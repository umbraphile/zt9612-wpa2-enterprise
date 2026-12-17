import pefile, hashlib, json, datetime, os, sys

FILES = [
    ("cab1_ndis650_x64", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2_ndis650_x86", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3_ndis620_x64", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4_ndis620_x86", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]

out = []
for tag, path in FILES:
    data = open(path, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(path, fast_load=False)
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    ts = fh.TimeDateStamp
    iso = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()
    d = {
        "tag": tag,
        "path": path.replace("/", "\\"),
        "sha256": sha,
        "size": len(data),
        "machine": hex(fh.Machine),
        "machine_name": "AMD64" if fh.Machine == 0x8664 else ("I386" if fh.Machine == 0x14C else "?"),
        "characteristics": hex(fh.Characteristics),
        "timestamp_num": ts,
        "timestamp_iso": iso,
        "image_base": hex(oh.ImageBase),
        "size_of_image": oh.SizeOfImage,
        "size_of_headers": oh.SizeOfHeaders,
        "entry_rva": hex(oh.AddressOfEntryPoint),
        "checksum": hex(oh.CheckSum),
        "subsystem": oh.Subsystem,
        "subsystem_name": {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI"}.get(oh.Subsystem, str(oh.Subsystem)),
        "major_os": oh.MajorOperatingSystemVersion,
        "minor_os": oh.MinorOperatingSystemVersion,
        "major_subsys": oh.MajorSubsystemVersion,
        "minor_subsys": oh.MinorSubsystemVersion,
        "dll_characteristics": hex(oh.DllCharacteristics),
        "sections": [{"name": s.Name.rstrip(b"\x00").decode("latin1"), "vsize": s.Misc_VirtualSize,
                      "vaddr": hex(s.VirtualAddress), "rawsize": s.SizeOfRawData,
                      "rawptr": hex(s.PointerToRawData)} for s in pe.sections],
        "imports": [],
        "delay_imports": [],
        "pdb_paths": [],
        "debug_entries": [],
        "version_info": {},
    }
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            names = []
            for imp in e.imports:
                if imp.name:
                    names.append(imp.name.decode("latin1", "replace"))
            d["imports"].append({"dll": e.dll.decode("latin1", "replace"), "count": len(names), "names": names})
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            d["delay_imports"].append(e.dll.decode("latin1", "replace"))
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            ent = {"type": dbg.struct.Type, "size": dbg.struct.SizeOfData,
                   "addr": hex(dbg.struct.AddressOfRawData), "ts": dbg.struct.TimeDateStamp}
            if dbg.struct.Type == 2:
                rva = dbg.struct.AddressOfRawData
                sz = dbg.struct.SizeOfData
                blob = pe.get_data(rva, sz) if rva else b""
                if blob[:4] == b"RSDS" and len(blob) >= 24:
                    guid = blob[4:20]
                    age = int.from_bytes(blob[20:24], "little")
                    pdb = blob[24:].split(b"\x00")[0].decode("latin1", "replace")
                    ent["guid"] = guid.hex()
                    ent["age"] = age
                    ent["pdb"] = pdb
                    d["pdb_paths"].append(pdb)
            d["debug_entries"].append(ent)
    # version info
    if hasattr(pe, "FileInfo"):
        for fi in pe.FileInfo:
            for entry in fi:
                if hasattr(entry, "StringTable"):
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            d["version_info"][k.decode("latin1", "replace")] = v.decode("latin1", "replace")
    out.append(d)

print(json.dumps(out, indent=1, ensure_ascii=False))
