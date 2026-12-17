# S3 — notes (РЕД. 2): карта WDI-строк/обработчиков, connect/auth, гейты и вердикты

Вход: `cabs/cab1/usbwifi_ndis650.sys`, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` (совпадает с установленным в wave-b). Динамика: `out/wave-b/DYNAMIC-FACTS.md`.
Артефакты: `oid_map.json` (524 строки, 50 обработчиков; не содержит capability-чисел, перегенерирован без изменений по смыслу), `gates.json` (14 записей, с `dynamic_confirmation` и `patch_bytes`), `patch_targets.json` (T1/T2 + опциональный T3), `connect_path.md` (ред. 2), `evidence/` (functions.tsv, text_disasm.txt, листинги subA-D, скрипты build_oid_map.py/build_gates2.py, проверка пропатченной копии в scratch).

## Исправления ред. 1 (все проверены по байтам)
- Capability-массивы: counts **22/22/3** (не 6/6/3): `0x8d714 mov r12d,1`; `0x8d75a lea r8d,[r12+0x15]`=22; `0x8d789 lea r11d,[r12+2]`=3; `0x8d832/0x8d840/0x8d847 mov [rbx+0xc0]/[0xd8]/[0xf0]`.
- 22 пары 0xfc090 = 0xfc140 (file 0xfa690/0xfa740): (1,0),(7,4),(1,1),(2,1),(1,5),(2,5),(1,0x101),(2,0x101),(3,2),(4,2),(6,2),(7,2),(3,4),(4,4),(6,4),(0x80000001,1),(0x80000001,5),(0x80000001,2),(0x80000001,4),(0x80000010,0x80000010),(0x80000011,0x80000010),(9,4); mgmt 0xfc1f0: (7,6),(6,6),(9,6). **Полное соответствие netsh**: WPA/WPA2-Enterprise (TKIP/CCMP), WPA3-Personal CCMP, 6 IHV-«Vendor defined»; нет WPA3-Enterprise 192-bit/ENT, OWE, CCMP-256, GCMP-256, BIP-GMAC-256. Вопрос «расхождения статики и динамики» снят.
- `0x8d7bd mov byte [rbx+0x47],r14b` — не SAE, а «cannot support Miracast Sink» (0=поддерживается); SAE = `0x8d779 mov byte [rbx+0x4a],r12b`=1. Естественное выравнивание: caps+0x14 payload INTERFACE_CAPABILITIES; BT coexist u32 по caps+0x40 (0x8d7b9 пишет dword 0), Miracast sink caps+0x47, SAE caps+0x4a=1. Итог: **SAEAuthenticationSupported=1**, capabilities для SAE препятствием НЕ являются. Единственное SAE-поле — в WDI_TLV_INTERFACE_CAPABILITIES; в STATION_CAPABILITIES SAE-флага нет (MFP=1 в [caps+0xa4]=0x10100).
- `0x77044`: 1→0, 2→1, 3→3, 4→0, 6→3, 7→0, 8→4, 9→4, **10→8**, 11→8, >11→8 (для 10: суммарно вычтено 8, edx=2≠1 → `mov [rcx],8`). «10→4» отвергнуто.
- AKM 0xfac01 в crypto-setup отсутствует: 13 вхождений imm 0xfac01 в .text — только WEP/cipher-пути (0x77160, 0x77fe5), mac80211 init 0x38492 и sub/cmp разбора cipher suite; в 0x75968 пишутся только 0xfac02 (0x75c00) и 0xfac08 (0x75bea).

## Обработчики (RVA)
Диспетчер 0x93a08; lookup 0x95ab8; валидатор 0x95a6c; слот 0x95b14; подготовка 0x94b00; TLV-парсер 0x95c14; вызов 0x95860.
Task (база 0xfc4b0): OPEN 0x92150, CLOSE 0x91470, SCAN 0x921f0 (pre 0x92d50), **CONNECT 0x914a0**, DOT11_RESET 0x91fe0, **DISCONNECT 0x91eb0**, SET_RADIO_STATE 0x92a10, CREATE_PORT 0x91af0, DELETE_PORT 0x91d10, START_AP 0x92ad0, STOP_AP 0x92bb0, SEND_AP_ASSOC_RESP 0x927c0, CHANGE_OPMODE 0x91290, ROAM 0x92180, SEND_REQ_ACTION 0x928a0, SEND_RESP_ACTION 0x92990.
Set/get (база 0xfcf30): **ADD_CIPHER_KEYS 0x8eb30**, DELETE_CIPHER_KEYS 0x901d0, DEFAULT_KEY_ID 0x90160, **SET_CONNECTION_QUALITY 0x90040**, GET_AUTO_POWER_SAVE 0x8e2c0, GET_STATISTICS 0x8e590, SET_RECEIVE_PACKET_FILTER 0x90950, **GET_ADAPTER_CAPABILITIES 0x8e100**, SET_NLO 0x90420, SET_RECEIVE_COALESCING 0x908e0, SET_PRIVACY_EXEMPTION_LIST 0x90560, SET_POWER_STATE 0x90490, **ABORT_TASK 0x8df50**, SET_ADD/REMOVE_WOL 0x8f8e0/0x90e10, SET_MULTICAST_LIST 0x902b0, ADD/REMOVE_PM_OFFLOAD 0x92c70/0x92ce0, SET_ADAPTER_CONFIG 0x8ea80, GET_RX_COAL_MATCH 0x8e520, SET_ADV_INFO 0x8f950, IHV_REQUEST 0x8ea10, GET_NEXT_DIALOG_TOKEN 0x8e3a0, GET_BSS_ENTRY_LIST 0x8e330, SET_FBT 0x90240, **SET_SAE_AUTH_PARAMS 0x90e80**, DEVICE_SERVICE 0x8e080.
Прочие: 0x77044 auth-map, 0x7708c cipher-map, 0x75968 IHV_Infra_Set_Connect, 0x756ec IE builder, 0x76910 IE extract, 0x77b4c RSN parser, 0x77168 key-install switch, 0x775ac set control port, 0x58ba4 SAE peer confirmed, 0x8520c SAE FSM, 0x843e8 cfg80211_connect, 0x848e4 connect op.
Строки без rip-rel xref: 43 имени OID_WDI_* в записях диспетчера (table_slots); 6 eapol_* (qword в таблице типов кадров 0xe4bc0 → data_refs); 3 WDI_OID_SET_ADVERTISEMENT_INFORMATION():Additional*; мёртвый резолвер TLV-имён 0xa54a0 (PMKID/OWE/GCMP_256/AUTH_ALGO_LIST/CONNECTION_SETTINGS).

## Вердикты
### (a) WPA2-Enterprise 802.1X — **partially coded but gated** (решающий гейт один: connect-фильтр + отсутствие AKM 0xfac01)
- Capability: (6,2),(6,4),(3,2),(3,4) в 22-парах unicast/multicast — **заявлено**, netsh подтверждает WPA2-Enterprise TKIP/CCMP. IE с AKM1/6 строится в 0x756ec (raw 3/6; MFP=1 → AKM6+caps 0xc0). CCMP-ключи ставятся (0x77168→0x77e40). Port authorized 0x775ac есть. 802.1X-протокола в драйвере нет и не нужно (его ведёт ОС).
- Гейт: 0x75968 @0x75b92 `test eax,0xfffffff3; jne 0x75cdb` + `cmp eax,0xc; je 0x75cdb` пропускает в CCMP-ветке только internal auth {0,4,8}; WDI 6 (RSNA)→0x77044→3 (NETWORK_EAP) → reject 0x75cdb («Unknown UnicastAlgorithm»), крипто-часть нулевая, 0x843e8 всё равно вызывается. Динамика wave-b согласуется: 8000→11000→~4 c→8002, нет 11001/12011.
- Второй пробел: даже при обходе фильтра в S+0x74 пишется только 0xfac02/0xfac08; AKM 0xfac01 (802.1X) в crypto-setup не пишется нигде.
- Патч (patch_targets.json): T1 (0x75b97 file 0x74f97: `0f853e010000`→`0f85e9240300` — jne в cave 0xa8086) + T2 (cave 42/58 CC в 0xa8086/file 0xa7486: cmp eax,3; jne reject; MFP S+0x4c; [rbp-0x1c]=0xfac01; [rbp-0x20]=1; jmp 0x75bb2). Пропатченная копия в scratch дизассемблирована — валидно. Ограничения: TKIP-Enterprise не покрыт; нужен RSN IE из BSS ([rbx+0x154]!=0); подпись слетает.

### (b) WPA3-Enterprise — **absent**
- Capability: нет пар с 8 (WPA3_ENT_192), 11 (WPA3_ENT), 10 (OWE); нет GCMP/GCMP_256/CCMP_256/BIP_GMAC_256 (ни в одном из 3 списков); netsh подтверждает отсутствие WPA3-Enterprise 192-bit/GCMP-256/CCMP-256/BIP-GMAC-256/OWE.
- 0x77044: 8→4 (SAE — неверно), 11→8 (AUTOMATIC→в 0x75968 PSK-путь); 0x756ec для 11 не строит IE (0xc5c00), для 8/9 даёт AKM 8 (SAE) вместо 192-bit AKM; 0x77168 не устанавливает GCMP/GCMP_256/CCMP_256/BIP_GMAC_256 (молча, return 0); 0x75968 не обрабатывает unicast ≠ CCMP/TKIP.
- Итог: нужен новый код (capability-пары, AKM 00-0f-ac-05/12, cipher 9/0xC, key TLV GCMP_256/BIP_GMAC_256, ветки connect/key-install).

### (c) WPA3-Personal SAE — **partially coded, capability present; gated by H2E/groups and unverified dynamically**
- Capability: пара (9,4) WPA3_SAE+CCMP в 22-списке (= netsh «WPA3-Personal CCMP»), mgmt (9,6); SAEAuthenticationSupported=1 (@0x8d779 [caps+0x4a]=1); MFP=1. Гейтов capability НЕТ.
- Connect-путь: WDI auth 9→0x77044→internal 4; 0x756ec raw 9 строит RSN IE с AKM 8 (0x75866-0x7586e); 0x75968 CCMP+auth4 → лог «CCMP with SAE (WPA3-Personal)», S+0x30=4, AKM 0xfac08, n_akm=1; IE 0xd74c8 (AKM PSK+SAE, caps 0xc0, AKM6) или BSS IE.
- SAE-хендлер 0x90e80 (id 0x87): commit/confirm, группы 19/20/21, аллокация+событие/спинлок; входящие кадры 0x58ba4/0x8520c/0x7e754. НО: SAERequestType=4 (H2E) отвергается (0xc000000d), равно как >3; группы только 19-21.
- Динамика: живой SAE-connect в wave-b не тестировался. Главный кандидат отказа у владельца — H2E-only AP (обязателен в WPA3 с 2020) или прошивочный слой; статикой WDI-трансляция SAE не заблокирована.

## Не проверено / открытые вопросы
1. Точная раскладка WDI_TLV_INTERFACE_CAPABILITIES (SAE на caps+0x4a) выведена по MS docs + наблюдениям записей 0x40/0x47/0x4a; подтвердить сериализатором TLV 0x0f (descriptor 0xd9240/0xdae18) при случае.
2. Реальный SAE-connect не снят (нет в wave-b): причина жалобы на WPA3 не воспроизведена; проверить H2E-only AP vs группы vs firmware.
3. 0x843e8/0x848e4 нижележащий mac80211/firmware путь не разобран: не доказано, на каком шаге именно рвётся пустая крипто-часть (ассоциация/4-way/прошивка); статически 0x843e8 не валидирует n_akm.
4. Поле S+0x4c ([rbp-0x44]) в патче заполняется по аналогии с PSK-веткой (MFP 0/2); семантика требует проверки на живом connect.
5. WPA3-Enterprise AKM 00-0f-ac-05/12 полным поиском по .text не проверялись (проверены 0x756ec/0x75968/0x77044 и capability-массивы).
6. PMKID/OWE TLV реально не парсятся (только мёртвый резолвер 0xa54a0); PMKID-кэш OID в бинаре отсутствуют.
7. 0x95ab8/0x95b14 — leaf без .pdata (end_rva = начало следующей функции, помечено).
