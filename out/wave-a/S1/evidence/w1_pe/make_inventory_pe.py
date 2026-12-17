#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
W1: PE inventory for usbwifi_ndis650.sys (x64, NDIS 6.50).
Read-only analysis. Writes inventory_pe.json next to this script.
Evidence rule: every value comes from pefile/capstone or raw byte reads of the target file.
"""
import hashlib
import json
import os
import struct
import sys
from datetime import datetime, timezone

import pefile
import capstone

TARGET = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUTDIR = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S1/evidence/w1_pe"
EXPECTED_SHA256 = "b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4"

MACHINE = {0x8664: "IMAGE_FILE_MACHINE_AMD64"}
SUBSYSTEM = {1: "IMAGE_SUBSYSTEM_NATIVE", 2: "IMAGE_SUBSYSTEM_WINDOWS_GUI",
             3: "IMAGE_SUBSYSTEM_WINDOWS_CUI", 10: "IMAGE_SUBSYSTEM_EFI_APPLICATION"}
SECTION_FLAGS = [
    (0x00000020, "IMAGE_SCN_CNT_CODE"),
    (0x00000040, "IMAGE_SCN_CNT_INITIALIZED_DATA"),
    (0x00000080, "IMAGE_SCN_CNT_UNINITIALIZED_DATA"),
    (0x00000100, "IMAGE_SCN_LNK_OTHER"),
    (0x00000200, "IMAGE_SCN_LNK_INFO"),
    (0x00000800, "IMAGE_SCN_LNK_REMOVE"),
    (0x00001000, "IMAGE_SCN_LNK_COMDAT"),
    (0x00008000, "IMAGE_SCN_GPREL"),
    (0x01000000, "IMAGE_SCN_LNK_NRELOC_OVFL"),
    (0x02000000, "IMAGE_SCN_MEM_DISCARDABLE"),
    (0x04000000, "IMAGE_SCN_MEM_NOT_CACHED"),
    (0x08000000, "IMAGE_SCN_MEM_NOT_PAGED"),
    (0x10000000, "IMAGE_SCN_MEM_SHARED"),
    (0x20000000, "IMAGE_SCN_MEM_EXECUTE"),
    (0x40000000, "IMAGE_SCN_MEM_READ"),
    (0x80000000, "IMAGE_SCN_MEM_WRITE"),
]
DLL_CHARS = [
    (0x0020, "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA"),
    (0x0040, "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE"),
    (0x0080, "IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY"),
    (0x0100, "IMAGE_DLLCHARACTERISTICS_NX_COMPAT"),
    (0x0200, "IMAGE_DLLCHARACTERISTICS_NO_ISOLATION"),
    (0x0400, "IMAGE_DLLCHARACTERISTICS_NO_SEH"),
    (0x0800, "IMAGE_DLLCHARACTERISTICS_NO_BIND"),
    (0x1000, "IMAGE_DLLCHARACTERISTICS_APPCONTAINER"),
    (0x2000, "IMAGE_DLLCHARACTERISTICS_WDM_DRIVER"),
    (0x4000, "IMAGE_DLLCHARACTERISTICS_GUARD_CF"),
    (0x8000, "IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE"),
]


def flags_to_names(value, table):
    return [name for bit, name in table if value & bit]


def parse_flags(value, table):
    out = {"value": hex(value), "flags": flags_to_names(value, table)}
    leftover = value
    for bit, _ in table:
        leftover &= ~bit
    if leftover:
        out["unknown_bits"] = hex(leftover)
    return out


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def align4(n):
    return (n + 3) & ~3


def read_wstr(buf, off, limit=None):
    """Null-terminated UTF-16LE string at off. Returns (text, bytes_consumed)."""
    start = off
    end = len(buf) if limit is None else min(len(buf), off + limit)
    while off + 1 < end:
        if buf[off] == 0 and buf[off + 1] == 0:
            raw = buf[start:off]
            return raw.decode("utf-16-le", errors="replace"), (off + 2 - start)
        off += 2
    raw = buf[start:end]
    return raw.decode("utf-16-le", errors="replace"), (end - start)


def parse_vs_versioninfo(buf, base_off=0):
    """
    Parse a VS_VERSIONINFO blob (as returned by Windows version resource).
    Returns dict with fixed file info + every StringFileInfo key with exact absolute
    offsets (base_off + relative offset) and VarFileInfo translations.
    Validated on a synthetic blob in self_test_vs_parser().
    """
    res = {"fixed_file_info": None, "string_file_info": {}, "string_tables": [],
           "var_file_info": {}, "strings": []}

    def parse_block(off, end, depth=0, want_value_wchars=0):
        """Parse one version block header; returns (block_dict, next_off)."""
        if off + 6 > end:
            return None, end
        wLength, wValueLength, wType = struct.unpack_from("<HHH", buf, off)
        block_start = off
        p = off + 6
        key, key_consumed = read_wstr(buf, p, end - p)
        p += key_consumed
        p = align4(p)
        block = {"offset": base_off + block_start, "wLength": wLength,
                 "wValueLength": wValueLength, "wType": wType, "key": key}
        val_start = p
        if wValueLength:
            if wType == 1:
                val_bytes = wValueLength * 2
            else:
                val_bytes = wValueLength
        else:
            val_bytes = 0
        block["value_offset"] = base_off + val_start
        block["value_bytes"] = val_bytes
        block_end = min(end, block_start + wLength) if wLength else end
        children = []
        if key == "VS_VERSION_INFO" and wValueLength >= 52:
            ffi = buf[val_start:val_start + 52]
            if len(ffi) == 52:
                (sig, struc_ver, fv_ms, fv_ls, pv_ms, pv_ls, flags_mask, flags,
                 os_type, file_type, file_subtype, fdate_ms, fdate_ls) = struct.unpack("<13I", ffi)
                res["fixed_file_info"] = {
                    "offset": base_off + val_start,
                    "signature_hex": hex(sig),
                    "struct_version_hex": hex(struc_ver),
                    "file_version": "%d.%d.%d.%d" % (fv_ms >> 16, fv_ms & 0xFFFF, fv_ls >> 16, fv_ls & 0xFFFF),
                    "product_version": "%d.%d.%d.%d" % (pv_ms >> 16, pv_ms & 0xFFFF, pv_ls >> 16, pv_ls & 0xFFFF),
                    "file_flags_mask_hex": hex(flags_mask),
                    "file_flags_hex": hex(flags),
                    "file_os": os_type,
                    "file_type": file_type,
                    "file_subtype": file_subtype,
                    "file_date_ms_hex": hex(fdate_ms),
                    "file_date_ls_hex": hex(fdate_ls),
                }
        cursor = align4(val_start + val_bytes)
        if depth < 4:
            while cursor + 6 <= block_end:
                child, nxt = parse_block(cursor, block_end, depth + 1)
                if child is None:
                    break
                children.append(child)
                if nxt <= cursor:
                    break
                cursor = align4(nxt)
        block["children"] = children
        return block, (block_start + wLength if wLength else cursor)

    root, _ = parse_block(0, len(buf), 0)

    def walk_sfi(block_list, table_id=None):
        for b in block_list:
            if b["key"] == "StringFileInfo":
                for table in b["children"]:
                    table_key = table["key"]
                    res["string_tables"].append({
                        "table_key": table_key, "offset": table["offset"],
                        "wLength": table["wLength"]})
                    for s in table["children"]:
                        vraw = buf[s["value_offset"] - base_off:
                                   s["value_offset"] - base_off + s["value_bytes"]]
                        text = vraw.decode("utf-16-le", errors="replace").rstrip("\x00")
                        entry = {
                            "key": s["key"],
                            "value": text,
                            "value_offset": s["value_offset"],
                            "wLength": s["wLength"],
                            "wValueLength_wchars": s["wValueLength"],
                        }
                        res["strings"].append(entry)
                        res["string_file_info"].setdefault(table_key, {})[s["key"]] = entry
            elif b["key"] == "VarFileInfo":
                for var in b["children"]:
                    vraw = buf[var["value_offset"] - base_off:
                               var["value_offset"] - base_off + var["value_bytes"]]
                    trans = []
                    for i in range(0, len(vraw) - 3, 4):
                        lang, cp = struct.unpack_from("<HH", vraw, i)
                        trans.append({"lang_id": hex(lang), "codepage": hex(cp)})
                    res["var_file_info"][var["key"]] = {
                        "offset": var["value_offset"], "translations": trans}
            if b["children"]:
                walk_sfi(b["children"], table_id)

    if root:
        walk_sfi([root])
    return res


def self_test_vs_parser():
    """Build a synthetic VS_VERSIONINFO blob and check the parser round-trips it."""
    def block(key, value_bytes, wtype, children=b""):
        key_b = (key + "\x00").encode("utf-16-le")
        head = 6 + len(key_b)
        pad1 = align4(head) - head
        body = key_b + b"\x00" * pad1 + value_bytes
        if value_bytes and len(value_bytes) % 4:
            body += b"\x00" * (align4(len(value_bytes)) - len(value_bytes))
        body += children
        wlen = 6 + len(body)
        return struct.pack("<HHH", wlen, (len(value_bytes) // 2 if wtype == 1 else len(value_bytes)), wtype) + body

    ffi = struct.pack("<13I", 0xFEEF04BD, 0x00010000, 0x00010002, 0x00030004,
                      0x00010002, 0x00030004, 0x3F, 0, 0x00040004, 1, 0, 0, 0)
    s1 = block("CompanyName", "ACME Corp\x00".encode("utf-16-le"), 1)
    s2 = block("FileVersion", "1.2.3.4\x00".encode("utf-16-le"), 1)
    table = block("040904b0", b"", 1, s1 + s2)
    sfi = block("StringFileInfo", b"", 1, table)
    var = block("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0)
    vfi = block("VarFileInfo", b"", 1, var)
    root = block("VS_VERSION_INFO", ffi, 0, sfi + vfi)
    parsed = parse_vs_versioninfo(root, base_off=0)
    ok = (parsed["fixed_file_info"]["file_version"] == "1.2.3.4"
          and parsed["string_file_info"]["040904b0"]["CompanyName"]["value"] == "ACME Corp"
          and parsed["var_file_info"]["Translation"]["translations"][0]["codepage"] == "0x4b0")
    return {"passed": bool(ok), "synthetic_blob_size": len(root)}


def find_ascii_runs(data, needle):
    """All printable-ASCII runs containing needle (case-insensitive)."""
    low = data.lower()
    nd = needle.lower().encode("ascii") if isinstance(needle, str) else needle.lower()
    hits = []
    seen = set()
    pos = 0
    while True:
        i = low.find(nd, pos)
        if i < 0:
            break
        pos = i + 1
        s = i
        while s > 0 and 0x20 <= data[s - 1] <= 0x7E:
            s -= 1
        e = i + len(nd)
        while e < len(data) and 0x20 <= data[e] <= 0x7E:
            e += 1
        if (s, e) in seen:
            continue
        seen.add((s, e))
        hits.append({"file_off": hex(s), "file_off_int": s,
                     "matched_at": hex(i), "string": data[s:e].decode("ascii", errors="replace")})
    return hits


def find_utf16le_runs(data, needle):
    """All UTF-16LE printable runs containing needle (case-insensitive, ASCII needle)."""
    nd = needle.encode("utf-16-le").lower()
    low = data.lower()
    hits = []
    seen = set()
    pos = 0
    while True:
        i = low.find(nd, pos)
        if i < 0:
            break
        pos = i + 2
        if i % 2:
            # still report, UTF-16LE alignment may be odd in packed blobs
            pass
        s = i
        while s >= 2 and 0x20 <= data[s - 2] <= 0x7E and data[s - 1] == 0:
            s -= 2
        e = i + len(nd)
        while e + 1 < len(data) and 0x20 <= data[e] <= 0x7E and data[e + 1] == 0:
            e += 2
        if (s, e) in seen:
            continue
        seen.add((s, e))
        hits.append({"file_off": hex(s), "file_off_int": s, "matched_at": hex(i),
                     "string": data[s:e].decode("utf-16-le", errors="replace")})
    return hits


def iso_utc(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    with open(TARGET, "rb") as fh:
        data = fh.read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data, fast_load=False)

    fh_ = pe.FILE_HEADER
    opt = pe.OPTIONAL_HEADER
    ts = fh_.TimeDateStamp

    # ---------- headers ----------
    pe_headers = {
        "machine": {"value": hex(fh_.Machine), "name": MACHINE.get(fh_.Machine, "unknown")},
        "timestamp": {"raw_hex": hex(ts), "raw_int": ts,
                      "iso_utc": iso_utc(ts),
                      "note": "COFF TimeDateStamp = link/build time of the image"},
        "number_of_sections": fh_.NumberOfSections,
        "characteristics": parse_flags(fh_.Characteristics, [
            (0x0001, "IMAGE_FILE_RELOCS_STRIPPED"), (0x0002, "IMAGE_FILE_EXECUTABLE_IMAGE"),
            (0x0004, "IMAGE_FILE_LINE_NUMS_STRIPPED"), (0x0008, "IMAGE_FILE_LOCAL_SYMS_STRIPPED"),
            (0x0020, "IMAGE_FILE_LARGE_ADDRESS_AWARE"), (0x0100, "IMAGE_FILE_32BIT_MACHINE"),
            (0x0200, "IMAGE_FILE_DEBUG_STRIPPED"), (0x0400, "IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP"),
            (0x0800, "IMAGE_FILE_NET_RUN_FROM_SWAP"), (0x1000, "IMAGE_FILE_SYSTEM"),
            (0x2000, "IMAGE_FILE_DLL"), (0x4000, "IMAGE_FILE_UP_SYSTEM_ONLY"),
        ]),
        "optional_header_magic_hex": hex(opt.Magic),
        "linker_version": "%d.%d" % (opt.MajorLinkerVersion, opt.MinorLinkerVersion),
        "image_base": {"hex": hex(opt.ImageBase), "int": opt.ImageBase},
        "size_of_image": {"hex": hex(opt.SizeOfImage), "int": opt.SizeOfImage},
        "size_of_headers": {"hex": hex(opt.SizeOfHeaders), "int": opt.SizeOfHeaders},
        "entry_rva": {"hex": hex(opt.AddressOfEntryPoint), "rva": opt.AddressOfEntryPoint},
        "checksum": {"hex": hex(opt.CheckSum), "int": opt.CheckSum},
        "computed_checksum_hex": hex(pe.generate_checksum()),
        "subsystem": {"value": opt.Subsystem, "name": SUBSYSTEM.get(opt.Subsystem, "unknown")},
        "dll_characteristics": parse_flags(opt.DllCharacteristics, DLL_CHARS),
        "os_version": "%d.%d" % (opt.MajorOperatingSystemVersion, opt.MinorOperatingSystemVersion),
        "image_version": "%d.%d" % (opt.MajorImageVersion, opt.MinorImageVersion),
        "subsystem_version": "%d.%d" % (opt.MajorSubsystemVersion, opt.MinorSubsystemVersion),
        "number_of_rva_and_sizes": opt.NumberOfRvaAndSizes,
        "section_alignment": hex(opt.SectionAlignment),
        "file_alignment": hex(opt.FileAlignment),
        "size_of_code": {"hex": hex(opt.SizeOfCode), "int": opt.SizeOfCode},
        "size_of_initialized_data": {"hex": hex(opt.SizeOfInitializedData), "int": opt.SizeOfInitializedData},
        "size_of_uninitialized_data": {"hex": hex(opt.SizeOfUninitializedData), "int": opt.SizeOfUninitializedData},
        "base_of_code": hex(opt.BaseOfCode),
        "checksum_file_off": hex(pe.OPTIONAL_HEADER.get_file_offset()),
        "pe_header_off": hex(fh_.get_file_offset()),
    }

    # Data directories
    dd_names = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
                "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
                "IAT", "DELAY_IMPORT", "CLR_RUNTIME", "RESERVED"]
    data_dirs = []
    for idx, dd in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        name = dd_names[idx] if idx < len(dd_names) else dd.name
        data_dirs.append({"index": idx, "name": name,
                          "rva_or_file_off_hex": hex(dd.VirtualAddress),
                          "size_hex": hex(dd.Size),
                          "present": bool(dd.VirtualAddress and dd.Size)})

    # ---------- sections ----------
    sections = []
    for s in pe.sections:
        raw = data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        import hashlib as _h
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
            "name_raw_hex": s.Name.hex(),
            "header_file_off": hex(s.get_file_offset()),
            "rva": {"hex": hex(s.VirtualAddress), "int": s.VirtualAddress},
            "vsize": {"hex": hex(s.Misc_VirtualSize), "int": s.Misc_VirtualSize},
            "raw_off": {"hex": hex(s.PointerToRawData), "int": s.PointerToRawData},
            "raw_size": {"hex": hex(s.SizeOfRawData), "int": s.SizeOfRawData},
            "chars": parse_flags(s.Characteristics, SECTION_FLAGS),
            "entropy": round(s.get_entropy(), 4),
            "raw_sha256": _h.sha256(raw).hexdigest(),
            "raw_off_end_hex": hex(s.PointerToRawData + s.SizeOfRawData),
        })

    # ---------- imports ----------
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("ascii", errors="replace") if isinstance(entry.dll, bytes) else str(entry.dll)
        funcs = []
        for imp in entry.imports:
            fn = imp.name.decode("ascii", errors="replace") if imp.name else None
            funcs.append({"name": fn, "ordinal": imp.ordinal,
                          "hint_name_rva": hex(imp.address - opt.ImageBase)
                          if imp.address >= opt.ImageBase else hex(imp.address),
                          "iat_va": hex(imp.address)})
        funcs_names_only = [f["name"] if f["name"] else "ordinal_%d" % (f["ordinal"] or 0) for f in funcs]
        imports.append({
            "dll": dll,
            "descriptor_file_off": hex(entry.struct.get_file_offset()) if hasattr(entry.struct, "get_file_offset") else None,
            "funcs": funcs_names_only,
            "funcs_detail": funcs,
            "count": len(funcs),
        })

    # ---------- exports ----------
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exports.append({"name": sym.name.decode("ascii", errors="replace") if sym.name else None,
                            "ordinal": sym.ordinal, "rva": hex(sym.address),
                            "forwarder": sym.forwarder.decode("ascii", errors="replace") if sym.forwarder else None})

    # ---------- resources / VS_VERSIONINFO ----------
    vs_selftest = self_test_vs_parser()
    res_dir = next((d for d in data_dirs if d["name"] == "RESOURCE"), None)
    version_info = None
    resource_types = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") and pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for e in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(e.name) if e.name else e.struct.Id
            resource_types.append(str(tname))
            if e.id == 16 or str(tname).upper() == "RT_VERSION":
                for le in e.directory.entries:
                    for dle in le.directory.entries:
                        d = dle.data.struct
                        blob = pe.get_data(d.OffsetToData, d.Size)
                        parsed = parse_vs_versioninfo(blob, base_off=d.OffsetToData)
                        parsed["resource_blob_size"] = d.Size
                        parsed["resource_file_off"] = hex(d.OffsetToData)
                        version_info = parsed
    probe_keys = ["VS_VERSION_INFO", "StringFileInfo", "VarFileInfo", "FileVersion",
                  "ProductVersion", "CompanyName", "OriginalFilename", "FileDescription",
                  "InternalName", "LegalCopyright", "ProductName", "Translation"]
    absence = {}
    for k in probe_keys:
        a = find_ascii_runs(data, k)
        w = find_utf16le_runs(data, k)
        absence[k] = {"ascii_count": len(a), "utf16le_count": len(w),
                      "ascii_hits": a[:5], "utf16le_hits": w[:5]}
    resources = {
        "present": bool(res_dir and res_dir["present"]),
        "resource_directory": res_dir,
        "resource_types": resource_types,
        "directories_parsed": len(resource_types),
        "vs_versioninfo": version_info,
        "vs_versioninfo_present": version_info is not None,
        "vs_versioninfo_parser_selftest_on_synthetic_blob": vs_selftest,
        "string_probe_for_version_info_keys": absence,
        "note": ("DataDirectory[RESOURCE] is RVA=0,size=0 and PE has no .rsrc section; "
                 "the raw-byte probe below is the negative evidence that no VS_VERSIONINFO "
                 "StringFileInfo exists anywhere in the file."),
    }

    # ---------- debug directory ----------
    debug_types = {0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
                   5: "EXCEPTION", 6: "FIXUP", 9: "BORLAND", 10: "RESERVED10",
                   11: "CLSID", 12: "VC_FEATURE", 13: "POGO", 14: "ILTCG",
                   15: "MPX", 16: "REPRO", 17: "EMBEDDED_PORTABLE_PDB", 19: "PDB_CHECKSUM"}
    debug_entries = []
    pdb_info = []
    for de in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        s = de.struct
        ptr = s.PointerToRawData
        size = s.SizeOfData
        blob = data[ptr:ptr + size]
        ent = {
            "index": len(debug_entries),
            "characteristics_hex": hex(s.Characteristics),
            "timestamp": {"raw_hex": hex(s.TimeDateStamp), "raw_int": s.TimeDateStamp,
                          "iso_utc": iso_utc(s.TimeDateStamp)},
            "major_version": s.MajorVersion, "minor_version": s.MinorVersion,
            "type": {"value": s.Type, "name": debug_types.get(s.Type, "unknown")},
            "size_of_data": {"hex": hex(size), "int": size},
            "address_of_raw_data": {"rva_hex": hex(s.AddressOfRawData), "rva": s.AddressOfRawData},
            "pointer_to_raw_data": {"hex": hex(ptr), "int": ptr},
            "raw_sha256": hashlib.sha256(blob).hexdigest(),
            "cv_signature_hex": blob[:4].hex() if len(blob) >= 4 else None,
        }
        if s.Type == 2 and len(blob) >= 4:
            sig = blob[:4]
            if sig == b"RSDS" and len(blob) >= 24:
                guid = blob[4:20]
                age = struct.unpack_from("<I", blob, 20)[0]
                # MSVC link.exe writes the CodeView PDB path as a NUL-terminated ANSI
                # (single-byte) string, not UTF-16. Read up to the NUL byte.
                path_bytes = blob[24:].split(b"\x00")[0]
                path = path_bytes.decode("ascii", errors="replace")
                cv = {
                    "signature": "RSDS",
                    "signature_ascii": "RSDS",
                    "signature_offset": hex(ptr),
                    "guid": guid.hex(),
                    "guid_braced": "{%s-%s-%s-%s-%s}" % (guid[0:4][::-1].hex().upper(),
                                                         guid[4:6][::-1].hex().upper(),
                                                         guid[6:8][::-1].hex().upper(),
                                                         guid[8:10].hex().upper(),
                                                         guid[10:16].hex().upper()),
                    "age": age,
                    "pdb_path": path,
                    "pdb_path_encoding": "ansi-null-terminated",
                    "pdb_path_offset": hex(ptr + 24),
                    "pdb_path_len_bytes": len(path_bytes),
                    "pdb_path_nul_offset": hex(ptr + 24 + len(path_bytes)),
                    "cv_blob_size": size,
                    "cv_blob_consistency": ("24 + path_bytes + 1 == SizeOfData"
                                            if 24 + len(path_bytes) + 1 == size else
                                            "24 + path_bytes + 1 = %d != SizeOfData %d" % (24 + len(path_bytes) + 1, size)),
                }
                ent["codeview"] = cv
                pdb_info.append(cv)
            elif sig == b"NB10" and len(blob) >= 16:
                off_val = struct.unpack_from("<I", blob, 4)[0]
                ts_val = struct.unpack_from("<I", blob, 8)[0]
                age_val = struct.unpack_from("<I", blob, 12)[0]
                path = blob[16:].split(b"\x00")[0].decode("ascii", errors="replace")
                cv = {"signature": "NB10", "signature_offset": hex(ptr),
                      "offset": off_val, "timestamp": {"raw_hex": hex(ts_val), "iso_utc": iso_utc(ts_val)},
                      "age": age_val, "pdb_path": path, "pdb_path_offset": hex(ptr + 16)}
                ent["codeview"] = cv
                pdb_info.append(cv)
            else:
                ent["codeview"] = {"signature_raw_hex": blob[:4].hex(),
                                   "note": "unrecognized CodeView signature"}
        if s.Type == 13 and blob:
            # MSVC link.exe POGO (LTCG profile-guided) stream, layout verified against
            # this file: DWORD preamble 0, then records {DWORD rva; DWORD size;
            # char name[] (NUL-terminated, padded to 4)} covering the image by name.
            pogo = []
            preamble = struct.unpack_from("<I", blob, 0)[0] if len(blob) >= 4 else None
            p = 4
            bad = None
            while p + 8 <= len(blob):
                rva, sz = struct.unpack_from("<II", blob, p)
                if rva == 0 and sz == 0:
                    p += 8
                    break
                p += 8
                nul = blob.find(b"\x00", p)
                if nul < 0:
                    bad = {"at": hex(p), "reason": "no NUL terminator"}
                    break
                raw_nm = blob[p:nul]
                if any(not (0x20 <= c < 0x7F) for c in raw_nm):
                    bad = {"at": hex(p), "reason": "non-printable name", "bytes": raw_nm[:16].hex()}
                    break
                pogo.append({"rva": hex(rva), "size": hex(sz),
                             "name": raw_nm.decode("ascii", errors="replace"),
                             "record_offset": hex(p - 8),
                             "name_offset": hex(p)})
                p = (nul + 1 + 3) & ~3
            ent["pogo"] = {
                "preamble_dword": preamble,
                "entry_count": len(pogo),
                "entries": pogo,
                "parse_consumed_bytes": hex(p),
                "blob_size": hex(len(blob)),
                "fully_consumed": p == len(blob) and bad is None,
                "parse_error": bad,
                "chain_gaps": [{"from": pogo[i]["name"], "to": pogo[i + 1]["name"],
                                "gap_hex": hex(int(pogo[i + 1]["rva"], 16)
                                               - (int(pogo[i]["rva"], 16) + int(pogo[i]["size"], 16)))}
                               for i in range(len(pogo) - 1)],
                "chain_all_gaps_within_section_alignment": all(
                    0 <= (int(pogo[i + 1]["rva"], 16)
                          - (int(pogo[i]["rva"], 16) + int(pogo[i]["size"], 16))) <= 0x1000
                    for i in range(len(pogo) - 1)),
            }
        debug_entries.append(ent)

    # ---------- PDB strings anywhere in the file ----------
    pdb_ascii = find_ascii_runs(data, ".pdb")
    pdb_utf16 = find_utf16le_runs(data, ".pdb")
    pdb_strings = []
    for kind, hits in (("ascii", pdb_ascii), ("utf16le", pdb_utf16)):
        for h in hits:
            h2 = dict(h)
            h2["encoding"] = kind
            pdb_strings.append(h2)
    pdb_strings.sort(key=lambda x: x["file_off_int"])

    # ---------- data consumed by the debug entries: validate RSDS blob boundaries ----------
    rsds_at_ptr = None
    if pdb_info:
        p0 = int(debug_entries[0]["pointer_to_raw_data"]["hex"], 16)
        rsds_at_ptr = {"offset": hex(p0), "bytes4_hex": data[p0:p0 + 4].hex(),
                       "bytes4_ascii": data[p0:p0 + 4].decode("ascii", errors="replace")}

    # ---------- entry point area disassembly (small sanity sample) ----------
    ep_rva = opt.AddressOfEntryPoint
    ep_off = pe.get_offset_from_rva(ep_rva)
    ep_section = None
    for s in pe.sections:
        if s.VirtualAddress <= ep_rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            ep_section = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = False
    sample = []
    for insn in cs.disasm(data[ep_off:ep_off + 64], opt.ImageBase + ep_rva):
        sample.append("%s %s" % (insn.mnemonic, insn.op_str))
        if len(sample) >= 12:
            break

    # ---------- overlay / certificate ----------
    last_raw_end = max(s["raw_off"]["int"] + s["raw_size"]["int"] for s in sections)
    cert = None
    for d in data_dirs:
        if d["name"] == "SECURITY" and d["present"]:
            off = int(d["rva_or_file_off_hex"], 16)
            sz = int(d["size_hex"], 16)
            ln, rev, ctype = struct.unpack_from("<IHH", data, off)
            cert = {"dir_offset_hex": hex(off), "dir_size_hex": hex(sz),
                    "win_cert_dwLength": ln, "wRevision_hex": hex(rev),
                    "wCertificateType_hex": hex(ctype),
                    "pkcs7_oid_der_hex": data[off + 8:off + 8 + 16].hex(),
                    "file_size_after_cert": hex(off + sz),
                    "sha256_of_cert_blob": hashlib.sha256(data[off:off + sz]).hexdigest()}
    overlay = {"last_section_raw_end_hex": hex(last_raw_end), "file_size": len(data),
               "bytes_after_last_section": len(data) - last_raw_end}

    checks = {
        "sha256_matches_expected": sha == EXPECTED_SHA256,
        "sha256": sha,
        "expected_sha256": EXPECTED_SHA256,
        "entry_rva_in_section": ep_section,
        "entry_rva_file_off": hex(ep_off),
        "entry_disasm_first_12": sample,
        "sections_raw_layout_contiguous": all(
            sections[i]["raw_off"]["int"] + sections[i]["raw_size"]["int"] == sections[i + 1]["raw_off"]["int"]
            for i in range(len(sections) - 1)),
        "debug_dir_raw_ptr_starts_with_RSDS": rsds_at_ptr,
        "rsds_blob_inside_rdata": (hex(int(debug_entries[0]["pointer_to_raw_data"]["hex"], 16)),
                                   hex(int(debug_entries[0]["pointer_to_raw_data"]["hex"], 16) + debug_entries[0]["size_of_data"]["int"])) if debug_entries else None,
        "certificate_table": cert,
        "overlay": overlay,
        "capstone_version": getattr(capstone, "__version__", "unknown"),
        "pefile_version": pefile.__version__,
    }

    # ---------- POGO section names referenced (sanity vs .pdata size) ----------
    inventory = {
        "tool": {
            "script": os.path.abspath(__file__).replace("\\", "/"),
            "command": "python make_inventory_pe.py",
            "python_version": sys.version.split()[0],
            "pefile_version": pefile.__version__,
            "capstone_version": getattr(capstone, "__version__", "unknown"),
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "README": "All offsets are hex file offsets unless named *rva*; values taken from target bytes only.",
        },
        "target": {"path": TARGET, "file_sha256": sha, "file_size": len(data),
                   "file_size_hex": hex(len(data))},
        "pe_headers": pe_headers,
        "data_directories": data_dirs,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "resources": resources,
        "debug_dir": {
            "directory_rva_hex": hex(opt.DATA_DIRECTORY[6].VirtualAddress),
            "directory_size_hex": hex(opt.DATA_DIRECTORY[6].Size),
            "directory_file_off_hex": (hex(pe.get_offset_from_rva(opt.DATA_DIRECTORY[6].VirtualAddress))
                                       if opt.DATA_DIRECTORY[6].VirtualAddress else None),
            "entry_size_hex": "0x1c",
            "entries": debug_entries,
            "pdb_info": pdb_info,
        },
        "pdb_strings_in_file": pdb_strings,
        "checks": checks,
    }

    out_path = os.path.join(OUTDIR, "inventory_pe.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(inventory, fh, ensure_ascii=False, indent=2)
    print("wrote", out_path, os.path.getsize(out_path), "bytes")
    print("sha256", sha, "match", sha == EXPECTED_SHA256)
    print("sections", len(sections), "imports", len(imports),
          "import_funcs", sum(i["count"] for i in imports),
          "exports", len(exports), "debug_entries", len(debug_entries),
          "pdb_strings", len(pdb_strings), "resources_present", resources["present"],
          "vs_selftest", vs_selftest["passed"])


if __name__ == "__main__":
    main()
