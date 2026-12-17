
import json
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
handlers = json.load(open(OUT + "/subD_handlers.json"))
def cv(tlv, value, wi, fo, note):
    return {"tlv": tlv, "value": value, "where_instr_rva": wi, "file_offset": fo, "note": note}
cap_values = [
 cv("WDI_TLV_UNICAST_ALGORITHM_LIST (0x13, nested in WDI_TLV_STATION_ATTRIBUTES 0x22)",
    "6 pairs {u32 auth, u32 cipher}: (1,0) 80211_OPEN+NONE, (7,4) RSNA_PSK+CCMP, (1,1) OPEN+WEP40, (2,1) SHARED_KEY+WEP40, (1,5) OPEN+WEP104, (2,5) SHARED_KEY+WEP104",
    "count: 0x8d832 (mov [rbx+0xc0], r8d; r8d=6 из lea r8d,[r12+5] @0x8d745); ptr: 0x8d839 (mov [rbx+0xc8], rcx; rcx=0x1400fc090 из lea @0x8d766)",
    "data: 0xfa690 (RVA 0xfc090, .data); instr: 0x8cc32 / 0x8cc39",
    "Элементы — 8-байтовые пары (u32 auth, u32 cipher); сырые dwords @0xfc090: 1,0,7,4,1,1,2,1,1,5,2,5. Вывод: auth={1,2,7}, cipher={0,1,4,5}; RSNA(6), WPA(3), WPA_PSK(4), TKIP(2), GCMP(8), GCMP_256(9), CCMP_256(10), BIP_GMAC_128/256(11/12) ОТСУТСТВУЮТ"),
 cv("WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST (0x14, nested in 0x22)",
    "6 pairs: (1,0),(7,4),(1,1),(2,1),(1,5),(2,5) — идентично unicast-списку",
    "count: 0x8d840 (mov [rbx+0xd8], r8d=6); ptr: 0x8d7c8 (mov [rbx+0xe0], rdx; rdx=0x1400fc140 из lea @0x8d772)",
    "data: 0xfa740 (RVA 0xfc140); instr 0x8cc40 / 0x8cbc8",
    "Сырые dwords @0xfc140: 1,0,7,4,1,1,2,1,1,5,2,5 (побайтовая копия списка unicast)"),
 cv("WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST (0x15, nested in 0x22)",
    "3 pairs: (7,6) RSNA_PSK+BIP, (6,6) RSNA+BIP, (9,6) WPA3_SAE+BIP",
    "count: 0x8d847 (mov [rbx+0xf0], r11d; r11d=3 из lea r11d,[r12+2] @0x8d789); ptr: 0x8d7cf (mov [rbx+0xf8], rax; rax=0x1400fc1f0 из lea @0x8d7ad)",
    "data: 0xfa7f0 (RVA 0xfc1f0); instr 0x8cc47 / 0x8cbcf",
    "Сырые dwords @0xfc1f0: 7,6,6,6,9,6. auth 9 = WDI_AUTH_ALGO_WPA3_SAE; cipher 6 = WDI_CIPHER_ALGO_BIP. WPA3_ENT_192(8), OWE(10) отсутствуют"),
 cv("WDI_TLV_AUTH_ALGO_LIST (0x3c)", "НЕ формируется обработчиком 0x8e100 (отсутствует в таблице дескрипторов 0xdae18)", "-", "-",
    "TLV 0x3c встречается только в таблицах разбора входящих задач (0xda6e0 = START_AP-подобный набор: 0x3b,0xab,0xab,0x3c,0x3d,0x3e,0x82,0x127)"),
 cv("WDI_TLV_MULTICAST_CIPHER_ALGO_LIST (0x3d)", "НЕ формируется обработчиком 0x8e100", "-", "-", "см. таблицу 0xdae18: только 15 TLV атрибутов"),
 cv("WDI_TLV_UNICAST_CIPHER_ALGO_LIST (0x3e)", "НЕ формируется обработчиком 0x8e100", "-", "-", "см. таблицу 0xdae18"),
 cv("WDI_TLV_INTERFACE_CAPABILITIES (0x0f, nested in WDI_TLV_INTERFACE_ATTRIBUTES 0x21 @off 0x10)",
    "dwords @caps+0x14=0x5dc(1500), +0x18=0x20, +0x1c=0x20, +0x24=0xd2f0(54000), +0x28=0xd2f0, +0x2c=0x01010101, +0x30=0x01010101; +0x50=6",
    "0x8d733 mov [rbx+0x14],0x5dc; 0x8d742 [rbx+0x18]; 0x8d74a word [rbx+0x1c]; 0x8d796/0x8d79f [rbx+0x24]/[0x28]=0xd2f0; 0x8d753/0x8d75f [rbx+0x2c]/[0x30]=0x01010101; 0x8d782 [rbx+0x50]=6",
    "instr file offsets: 0x8cb33, 0x8cb42, 0x8cb4a, 0x8cb96/0x8cb9f, 0x8cb53/0x8cb5f, 0x8cb82",
    "8 байт 0x01 в 0x2c..0x33 = флаги возм. (radio/PLR/FLR/потоки); [0x58]=0x1400fc2a4 ('wlans')"),
 cv("WDI_TLV_STATION_CAPABILITIES (0x11, nested in WDI_TLV_STATION_ATTRIBUTES 0x22 @off 0x80)",
    "dwords @caps+0x80(with or 7)=7, +0x84=0xff, +0x88=8, +0x8c=1, +0x90=0x20, +0x94=0x20, +0x98=4, +0x9c=0xc, +0xa0=0x20, +0xa4=0x10100, +0xac=0xa",
    "0x8d7c1 or [rbx+0x80],7; 0x8d7d6 [rbx+0x84]=r10d(0xff); 0x8d7dd [rbx+0x88]=8; 0x8d7e7 [rbx+0x8c]=1; 0x8d7ee/0x8d7f4 [rbx+0x90]/[0x94]=0x20; 0x8d7fa [rbx+0x98]=4; 0x8d801 [rbx+0x9c]=0xc; 0x8d808 [rbx+0xa0]=0x20; 0x8d80e [rbx+0xa4]=0x10100; 0x8d820 [rbx+0xac]=0xa",
    "instr file offsets: 0x8cbc1, 0x8cbd6, 0x8cbdd, 0x8cbe7, 0x8cbee/0x8cbf4, 0x8cbfa, 0x8cc01, 0x8cc08, 0x8cc0e, 0x8cc20",
    "Смещения относительно caps-структуры (base rsp+0x40 в 0x8e100). Раскладка по MSDN WDI_TLV_STATION_CAPABILITIES"),
]
findings = [
 {"claim": "Обработчик OID_WDI_GET_ADAPTER_CAPABILITIES = 0x8e100..0x8e2ba. Он не пишет TLV сам: memset 0x348 @0x8e13b; 0x8d6a8(handle,&caps) @0x8e186 заполняет native-структуру ответа; 0x8a2fc8(&caps,0,[handle+8]+0x1220,&size,&ptr) @0x8e1ac сериализует её; результат копируется в [out+0x28]+0x10 вызовом 0x8a13c @0x8e20d. 0x8a2fc8 — тонкая обёртка над 0xa47a0 (rcx=0x348, r8d=0x25, r9=таблица 0x1400dae18), которая через 0xa44b0/0xa4aa0 пишет TLV.",
  "evidence": "subD_caps_disasm.txt (0x8e100..0x8e2ba), subD_callee_8d6a8.txt, subD_tlv_walker_a44b0.txt, subD_tlv_write_a4aa0.txt", "confidence": "high"},
 {"claim": "Таблица дескрипторов ответа 0x1400dae18: {u64 entries=0x1400dacb0; u16 count=15; u16 struct_size=0x348}; запись 24 байта: {u64 type_descr; u64 sub; u16 tlv_id; u16 struct_off; u16 flags; u16 ord}. 15 TLV: 0x20 COMMUNICATION_CONFIGURATION_ATTRIBUTES(off 4), 0x21 INTERFACE_ATTRIBUTES(0x10), 0x22 STATION_ATTRIBUTES(0x80), 0x23 AP_ATTRIBUTES(0x108), 0x24 VIRTUALIZATION_ATTRIBUTES(0x158), 0x25 P2P_ATTRIBUTES(0x160), 0xb8 DATAPATH_ATTRIBUTES(0x1b0), 0x27 BAND_INFO(0x1c8), 0x26 PHY_INFO(0x1e0), 0x42 PM_CAPABILITIES(0x1f8), 0x12 COUNTRY_REGION_LIST(0x230), 0x9a RECEIVE_COALESCING_CAPABILITIES(0x248), 0xca TCP_OFFLOAD_CAPABILITIES(0x290), 0x130 SUPPORTED_GUIDS(0x328), 0x144 OS_POWER_MANAGEMENT_FEATURES(0x340). Набор совпадает с MSDN OID_WDI_GET_ADAPTER_CAPABILITIES (15 TLV).",
  "evidence": "subD_tables.json (header 0xdae18), subD_tables_scan.py; https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-wdi-get-adapter-capabilities", "confidence": "high"},
 {"claim": "WDI_TLV_AUTH_ALGO_LIST (id 0x3c), WDI_TLV_MULTICAST_CIPHER_ALGO_LIST (0x3d) и WDI_TLV_UNICAST_CIPHER_ALGO_LIST (0x3e) в ответе 0x8e100 ОТСУТСТВУЮТ. По WDI-спеке они вообще не входят в OID_WDI_GET_ADAPTER_CAPABILITIES; в этом драйвере id 0x3c/0x3d/0x3e встречаются только в таблицах разбора входящих команд (например заголовок 0xda6e0: {entries=0xda620,count=8,size=0x98} с записями SSID 0x3b, START_AP 0xab, AUTH_ALGO_LIST 0x3c@off0x30, MULTICAST_CIPHER 0x3d@0x48, UNICAST_CIPHER 0x3e@0x60, P2P_CHANNEL 0x82, AP_BAND_CHANNEL 0x127).",
  "evidence": "subD_tables.json (0xdae18, 0xda6e0), subD_sub.py, subD_tables_scan.py", "confidence": "high"},
 {"claim": "Алгоритмы auth/cipher в ответе GET_ADAPTER_CAPABILITIES передаются как вложенные TLV внутри WDI_TLV_STATION_ATTRIBUTES (0x22): WDI_TLV_UNICAST_ALGORITHM_LIST (0x13), WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST (0x14), WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST (0x15). В native-структуре (0x8d6a8) это три поля {u32 count; pad; u64 ptr} с шагом 0x18: caps+0xc0/0xc8 (6 -> 0x1400fc090), caps+0xd8/0xe0 (6 -> 0x1400fc140), caps+0xf0/0xf8 (3 -> 0x1400fc1f0).",
  "evidence": "subD_callee_8d6a8.txt (0x8d832/0x8d839/0x8d840/0x8d7c8/0x8d847/0x8d7cf, lea @0x8d766/0x8d772/0x8d7ad), subD_raw_movs.txt; https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-attributes", "confidence": "high"},
 {"claim": "Конкретные значения (сырые u32-пары auth,cipher): @RVA 0xfc090 (file 0xfa690): (1,0),(7,4),(1,1),(2,1),(1,5),(2,5); @0xfc140 (0xfa740): то же самое; @0xfc1f0 (0xfa7f0): (7,6),(6,6),(9,6). В терминах WDI_AUTH_ALGORITHM (UNKNOWN=0, OPEN=1, SHARED_KEY=2, WPA=3, WPA_PSK=4, WPA_NONE=5, RSNA=6, RSNA_PSK=7, WPA3_ENT_192=8, WPA3_SAE=9, OWE=10) и WDI_CIPHER_ALGORITHM (NONE=0, WEP40=1, TKIP=2, CCMP=4, WEP104=5, BIP=6, GCMP=8, GCMP_256=9, CCMP_256=10, BIP_GMAC_128=11, BIP_GMAC_256=12, BIP_CMAC_256=13).",
  "evidence": "subD_dump5.py (дамп .data 0xfc040..0xfc330), subD_data_arrays.py; MS docs: WDI_AUTH_ALGORITHM/WDI_CIPHER_ALGORITHM enums", "confidence": "high"},
 {"claim": "Ответ на вопросы: RSNA(6) — ЕСТЬ, только в multicast-mgmt парах (6,6); RSNA_PSK(7) — ЕСТЬ в unicast, multicast-data (7,4) и mgmt (7,6); WPA3_SAE(9) — ЕСТЬ только в mgmt (9,6); WPA3_ENT_192(8), OWE(10), WPA3_ENT(11), WPA(3), WPA_PSK(4) — ОТСУТСТВУЮТ. По шифрам: CCMP(4) — ЕСТЬ (только с RSNA_PSK), BIP(6) — ЕСТЬ (mgmt); GCMP(8) — НЕТ, GCMP_256(9) — НЕТ, CCMP_256(10) — НЕТ, BIP_GMAC_256(12) — НЕТ, TKIP(2), BIP_GMAC_128(11), BIP_CMAC_256(13) — НЕТ.",
  "evidence": "subD_dump5.py, subD_caps_map.json cap_values", "confidence": "high"},
 {"claim": "Таблица диспетчера: (1) group 'task': 16 записей по 0xa8 с базы 0xfc4b0 (type=1 @+0, id @+4, name @+8..0x77, +0x78 служебное, handler @+0x80, доп. указатели @+0x88/+0x90/+0x98). (2) group 'setget': 27 записей по 0x80 с базы 0xfcf30 (type=2 @+0, id @+4, name @+8..0x77, handler @+0x78). Прежний wdi_table.json считал entry_rva = string-0x30 (записи данных сдвинуты на +8/+0x30) и путал handler'ы (напр. OID_WDI_TASK_CONNECT: entry 0xfc6a8, handler 0x1400914a0, а не 0xfc680/+0).",
  "evidence": "0x95ab8..0x95b13 (поиск по id: group1 0xfc4b0+4 stride 0xa8 count 0x10; group2 0xfcf30+4 stride 0x80 count 0x1b), subD_disp2.py, subD_handlers.json", "confidence": "high"},
 {"claim": "Ключевые handler'ы: OID_WDI_GET_ADAPTER_CAPABILITIES id 0xe4400025 -> 0x8e100 (entry 0xfd2b0); OID_WDI_SET_SAE_AUTH_PARAMS 0xe4400087 -> 0x90e80; OID_WDI_SET_ADD_CIPHER_KEYS 0xe440001d -> 0x8eb30; OID_WDI_SET_DELETE_CIPHER_KEYS 0xe440001e -> 0x901d0; OID_WDI_ABORT_TASK 0xe440004b -> 0x8df50; OID_WDI_TASK_CONNECT 0xe4400006 -> 0x914a0; OID_WDI_TASK_START_AP 0xe440000e -> 0x92ad0; OID_WDI_TASK_SCAN 0xe4400004 -> 0x921f0.",
  "evidence": "subD_handlers.json (43 записи), subD_make_handlers.py", "confidence": "high"},
 {"claim": "Реконструирована функция-именователь TLV (0xa54a0..0xa67ac, switch по id): для каждого WDI_TLV_* строки в .rdata ровно 1 rip-rel xref через lea rax в этой функции (напр. WDI_TLV_AUTH_ALGO_LIST 0xdc6e0 <- lea @0xa583b; UNICAST_CIPHER 0xdc720 <- @0xa5829; MULTICAST_CIPHER 0xdc6f8 <- @0xa5832; UNICAST_ALGORITHM_LIST 0xde318 <- @0xa55d0; MULTICAST_DATA 0xde338 <- @0xa55c7; MULTICAST_MGMT 0xde360 <- @0xa55be; STATION_CAPABILITIES 0xde2f8 <- @0xa55e2; INTERFACE_CAPABILITIES 0xde4f0 <- @0xa55f4; FIRMWARE_VERSION 0xde510 <- @0xa61df; BAND_CAPABILITIES 0xde410 <- @0xa5685). Соответствие id<->имя сохранено в subD_tlv_names.json; функции 0xa54a0 нет в functions.tsv (границы в functions.tsv местами неверны).",
  "evidence": "subD_tlvname_func.txt, subD_tlvmap2.py, subD_tlv_names.json, subD_strings_map.txt", "confidence": "high"},
 {"claim": "Список WDI-строк connect/auth/SAE/key/pmkid/owe/power/algo/capab: 130 строк (regex по strings_all.json: содержит WDI|OID|TLV + одно из ключевых слов). 10 строк без rip-rel xref — это имена в записях диспетчера в .data (OID_WDI_TASK_CONNECT 0xfc6b0, OID_WDI_TASK_DISCONNECT 0xfc800, OID_WDI_SET_ADD_CIPHER_KEYS 0xfcf38, OID_WDI_SET_DELETE_CIPHER_KEYS 0xfcfb8, OID_WDI_SET_DEFAULT_KEY_ID 0xfd038, OID_WDI_SET_CONNECTION_QUALITY 0xfd0b8, OID_WDI_GET_AUTO_POWER_SAVE 0xfd138, OID_WDI_GET_ADAPTER_CAPABILITIES 0xfd2b8, OID_WDI_SET_POWER_STATE 0xfd4b8, OID_WDI_SET_SAE_AUTH_PARAMS 0xfdbb8). Остальные привязаны к функциям-обработчикам (полный список с rva, функцией и xref: subD_strings_map.txt).",
  "evidence": "subD_strings_map.py, subD_strings_map.txt, subD_strings_map.json", "confidence": "medium"},
]
files = [
 "subD_caps_disasm.txt", "subD_callee_8d6a8.txt", "subD_callee_8d460.txt",
 "subD_tlv_walker_a44b0.txt", "subD_tlv_write_a4aa0.txt", "subD_tlvname_func.txt",
 "subD_tlvmap2.py", "subD_tlv_names.json", "subD_tables_scan.py", "subD_tables.json",
 "subD_raw_movs.txt", "subD_disp2.py", "subD_handlers.json", "subD_make_handlers.py",
 "subD_strings_map.py", "subD_strings_map.txt", "subD_strings_map.json", "subD_strings_raw.txt",
 "subD_caps_map.json"
]
out = {"findings": findings, "cap_values": cap_values, "handlers": handlers, "files": files}
json.dump(out, open(OUT + "/subD_caps_map.json", "w"), indent=1, ensure_ascii=False)
print("wrote", len(findings), len(cap_values), len(handlers))
