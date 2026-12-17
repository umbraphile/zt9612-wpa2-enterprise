# WAVE A CONTRACT — static reverse engineering of ZT9612 WDI driver (read-only)

Inputs (sha256 in `C:\Users\osakadrift\wifi6-re\SHA256_IN.txt`), all read-only:
- `cabs\cab1\usbwifi_ndis650.sys` (x64, primary target) sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4
- `cabs\cab1\usbwifi_ndis650.inf`, `.cat`
- `cabs\cab2\usbwifi_ndis650.sys` (x86), `cabs\cab3\usbwifi_ndis620.sys` (x64), `cabs\cab4\usbwifi_ndis620.sys` (x86)
- `cabs\cab0\zt9612_fw.bin`, `cabs\cab0\rwnx_settings.ini`, `cabs\cab0\Ztopusbswsrvc.exe`
- FRAME: `C:\Users\osakadrift\wifi6-re\FRAME.md` (read it first)

Output dir: `C:\Users\osakadrift\wifi6-re\out\wave-a\` — worker writes `REPORT.md`, `cap_table.json`, `oid_map.json`, `patch_plan.md`, `evidence\*`. Subagents write only in `out\wave-a\<S-id>\`.

## Required results

1. `cap_table.json` — decoded WDI adapter-capability TLVs of the x64 ndis650 binary: for every supported auth-algorithm list / cipher-algorithm list / "extended capabilities" element found: file offset, raw bytes (hex), decoded enum names (WDI_AUTH_ALGO_*, WDI_CIPHER_ALGO_*), and the code RVA that builds it. Explicitly answer: is WPA2-Enterprise / WPA3-Enterprise auth algo advertised? Are GCMP-256 / CCMP-256 / BIP-GMAC-256 ciphers advertised? Is "SAE" / WPA3-Personal advertised? Is "OWE" advertised? Note: enum values must be taken from Microsoft WDI docs (cite URL) or from the driver's own comparison code, never guessed.
2. `oid_map.json` — for all `OID_WDI_*`, `WDI_OID_*` and `WDI_TASK_*`/`WDI_INDICATION_*` strings related to connect/auth/SAE/cipher keys/PMKID/OWE/power: string file offset, table slot RVA if found, referencing code RVAs. Plus a list of handler functions found (from the WDI command table / dispatch function) with their RVAs.
3. `REPORT.md` (Russian) — architecture (WDI minidriver vs fullmac; where MLME lives; firmware protocol), the data path of a connect: OS task -> WDI TLV parse -> cfg80211/mac80211-style state machine -> firmware command; where 802.1X / EAPOL / port-authorization is handled; what exactly is missing or gated for (a) WPA2-Enterprise 802.1X, (b) WPA3-Enterprise (AKM 00-0F-AC:5 SHA-256 / 192-bit Suite-B AKM 8, GCMP-256), (c) WPA3-Personal SAE. For each: evidence (offset/RVA/disasm snippet/string), and verdict "supported / partially coded but gated / absent".
4. `patch_plan.md` — concrete plan: exact file offsets and original bytes, new bytes or new-code strategy (cave/append section, relative-call distance limits), what each patch changes in observable behaviour, expected change in cap_table.json after patch, how the patch script will be deterministic (apply to original -> sha256), and the risks (signing invalidated, WDI TLV length coupling, firmware unsupported command). Mark items that cannot be decided without dynamic data.
5. `evidence\` — raw outputs: llvm-objdump slices used (function listings with RVA headers), strings maps, scripts written (`.py`) that produce cap_table.json/oid_map.json, their stdout logs.
6. OTG/Android track: short section in REPORT.md — what would be needed to run this adapter on an Android phone over OTG (kernel driver availability for ZT9612/RWNX USB, Android's userspace wpa_supplicant WPA3-Enterprise support, root/GKI module requirement); state clearly if that is a separate multi-week project.

## Method requirements

- Use llvm-objdump (`--arch-name=x86-64`, function-level disassembly with `--disassemble-symbols` / `--start-address/--stop-address` with `--adjust-vma` as needed), python venv with capstone+pefile (create with uv as described in FRAME section 3).
- RTTI/strings are ASCII; some WDI TLV names may be UTF-16 — check both.
- Every enum numeric value must be sourced (doc URL or driver code). Guessing = defect.
- Cross-check (O4): two independent derivations of the auth/cipher list location must agree; report both.
- No full-prophet answers: anything unproven goes into "не проверено" with the reason.

## Stop condition and budget

Read-only phase; no system changes; no driver install. If a needed fact cannot be obtained statically, write it as an open question for Wave B instead of inventing it.
