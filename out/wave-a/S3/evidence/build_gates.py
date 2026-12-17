import json

OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3"

def fo(rva):
    return rva - 0xc00  # .text

gates = [
 dict(where="rva 0x8d766 (func 0x8d6a8 +0xbe), file 0x8cb66; data rva 0xfc090 (file 0xfa690)",
      instr="14008d766: lea rcx, [rip + 0x6e923] # 0x1400fc090 ; 14008d832: mov dword ptr [rbx + 0xc0], r8d (r8d=6 from 0x8d745 lea r8d,[r12+5]) ; 14008d839: mov qword ptr [rbx + 0xc8], rcx",
      condition="WDI_TLV_UNICAST_ALGORITHM_LIST (nested in WDI_TLV_STATION_ATTRIBUTES) contains only 6 {auth,cipher} u32 pairs at 0xfc090: (1,0),(7,4),(1,1),(2,1),(1,5),(2,5) = OPEN/NONE, RSNA_PSK/CCMP, OPEN/WEP40, SHARED/WEP40, OPEN/WEP104, SHARED/WEP104",
      blocks=["wpa2_ent", "wpa3_ent", "sae"],
      explanation="В списке unicast data-алгоритмов нет пары (6,4) RSNA+CCMP (WPA2-Enterprise), нет (8,*) WPA3_ENT_192, нет (11,*) WPA3_ENT, нет (9,*) WPA3_SAE, нет (10,*) OWE и нет ни одной пары с GCMP(8)/GCMP_256(9)/CCMP_256(0xA)/BIP_GMAC_*. По WDI-модели ОС назначает auth/cipher для connect только из этого списка, т.е. WPA2-Enterprise и WPA3 не предлагаются адаптером."),
 dict(where="rva 0x8d772 (func 0x8d6a8 +0xca), file 0x8cb72; data rva 0xfc140 (file 0xfa740)",
      instr="14008d772: lea rdx, [rip + 0x6e9c7] # 0x1400fc140 ; 14008d840: mov dword ptr [rbx + 0xd8], r8d (6) ; 14008d7c8: mov qword ptr [rbx + 0xe0], rdx",
      condition="WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST = 6 pairs at 0xfc140, byte-identical to unicast list: (1,0),(7,4),(1,1),(2,1),(1,5),(2,5)",
      blocks=["wpa2_ent", "wpa3_ent", "sae"],
      explanation="Та же неполнота, что и в unicast: нет (6,4), нет WPA3/SAE/OWE, нет GCMP/GCMP_256/CCMP_256."),
 dict(where="rva 0x8d7ad (func 0x8d6a8 +0x105), file 0x8cbad; data rva 0xfc1f0 (file 0xfa7f0)",
      instr="14008d7ad: lea rax, [rip + 0x6ea3c] # 0x1400fc1f0 ; 14008d847: mov dword ptr [rbx + 0xf0], r11d (3 from 0x8d789 lea r11d,[r12+2]) ; 14008d7cf: mov qword ptr [rbx + 0xf8], rax",
      condition="WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST = 3 pairs at 0xfc1f0: (7,6),(6,6),(9,6) = RSNA_PSK+BIP, RSNA+BIP, WPA3_SAE+BIP",
      blocks=["wpa3_ent"],
      explanation="RSNA(6), RSNA_PSK(7) и WPA3_SAE(9) есть только в mgmt-списке и только с BIP(6), без данных/ключей CCMP/GCMP; WPA3_ENT(11)/WPA3_ENT_192(8)/OWE(10) и BIP_GMAC_256(0xC) отсутствуют даже здесь."),
 dict(where="rva 0x8d7bd (func 0x8d6a8 +0x115), file 0x8cbbd; struct offset caps+0x47 (WDI_TLV_INTERFACE_CAPABILITIES payload base caps+0x14 + 0x33)",
      instr="14008d7bd: mov byte ptr [rbx + 0x47], r14b ; r14d обнулён в 0x8d78e (xor r14d, r14d)",
      condition="SAEAuthenticationSupported = 0 (поле UINT8 \"Specifies if the device supports SAE authentication\" в WDI_TLV_INTERFACE_CAPABILITIES; раскладка полей по MS docs, нумерация от caps+0x14: MTU@0, mcast@4, backfill@8, MAC@0xa, rates@0x10/0x14, radio_hw@0x18.., SAE@0x33 => caps+0x47)",
      blocks=["sae"],
      explanation="Документация MS \"WPA3-SAE authentication\" требует, чтобы драйвер выставил SAEAuthenticationSupported=1 в WDI_TLV_INTERFACE_ATTRIBUTES (WDI_TLV_INTERFACE_CAPABILITIES) для WPA3-SAE. Драйвер явно пишет 0. Это второй (наряду с алгоритм-листами) capability-гейт для WPA3-Personal."),
 dict(where="rva 0x75b92 (func 0x75968 +0x2a), file 0x74f92",
      instr="140075b8f: mov eax, dword ptr [rbx + 0x38] ; 140075b92: test eax, 0xfffffff3 ; 140075b97: jne 0x140075cdb ; 140075b9d: cmp eax, 0xc ; 140075ba0: je 0x140075cdb ; (ветка когда unicast cipher==0xfac04 CCMP, проверка 0x75b80 cmp edx,r15d; jne 0x75c7a)",
      condition="Для CCMP разрешены только internal auth ∈ {0,4,8} (OPEN, SAE, AUTOMATIC); internal auth=3 (NETWORK_EAP, получается в 0x77044 из WDI auth 3 WPA и 6 RSNA) не проходит test 0xfffffff3 и уходит в 0x75cdb. 0x75cdb: лог 0xc5da0 '===> Unknown UnicastAlgorithm = %d' (0x75ce2), затем n_ciphers_pairwise [S+0x58]=0, n_akm_suites [S+0x70]=0, IE ptr/len=0, privacy=0 и всё равно вызов cfg80211_connect (0x843e8) с пустой крипто-частью.",
      blocks=["wpa2_ent"],
      explanation="Это главный код-гейт WPA2-Enterprise: даже если ОС пришлёт WDI_AUTH_ALGO_RSNA(6) с CCMP, 0x77044 превращает 6→internal 3, а 0x75968 отвергает auth=3 (и 2 SHARED_KEY, и 0xc) — connection идёт без pairwise cipher/AKM и обречён на провал. WPA2-Enterprise через TKIP не отвергается, но молча становится PSK (см. gate TKIP)."),
 dict(where="rva 0x75b80/0x75c7a/0x75c7f/0x75cd9 (func 0x75968), file 0x74f80/0x7507a/0x7507f/0x750d9",
      instr="140075b80: mov r15d, 0xfac04 ; 140075b86: cmp edx, r15d ; 140075b89: jne 0x140075c7a ; ... 140075c7f: cmp edx, 0xfac02 ; 140075c81: jne 0x140075cd9 ; 140075cd9: xor edi, edi ; 140075cdb: ...",
      condition="Обрабатываются только unicast cipher selector 0xfac04 (CCMP) и 0xfac02 (TKIP); любой другой (0xfac08 GCMP, 0xfac09 GCMP_256, 0xfac0a CCMP_256, 0xfac0b..0xfac0d) уходит в 0x75cd9 → 0x75cdb reject-ветку с нулевой крипто-частью.",
      blocks=["wpa3_ent", "sae"],
      explanation="Код connect-трансляции знает только CCMP/TKIP для unicast-части. GCMP/GCMP-256/CCMP-256 (нужные для WPA3-Enterprise, WPA3-Enterprise 192-bit, а для WPA3-SAE если ОС выберет GCMP) не имеют ветки и приводят к connect без cipher/AKM."),
 dict(where="rva 0x77044..0x77072 (функция 0x77044), file 0x76444..0x76472",
      instr="sub edx,1 je 0x77088 (1->0); sub 1 je 0x77081 (2->1); sub 1 je 0x7707a (3->3); sub 1 je 0x77088 (4->0); sub 2 je 0x7707a (6->3); sub 1 je 0x77088 (7->0); sub 1 je 0x77073 (8->4); cmp edx,1 je 0x77073 (9->4); else mov dword [rcx],8 (0,5,10,11,>11 -> 8)",
      condition="WDI_AUTH_ALGORITHM -> nl80211 auth_type: 1->0(OPEN), 2->1(SHARED), 3->3(NETWORK_EAP), 4->0, 5->8(AUTOMATIC), 6->3(NETWORK_EAP), 7->0, 8(WPA3_ENT_192)->4(SAE), 9(WPA3_SAE)->4(SAE), 10(OWE)->8, 11(WPA3_ENT)->8, >11->8. Вызывается из connect-handler 0x914a0 @0x91687.",
      blocks=["wpa3_ent"],
      explanation="WPA3_ENT_192(8) ошибочно трактуется как SAE (internal 4) и далее получит AKM 00-0f-ac-08 (SAE) вместо 192-bit Suite-B AKM; WPA3_ENT(11) уходит в AUTOMATIC(8) и в 0x75968 превращается в PSK-подобный путь (AKM 0xfac02, RSN PSK IE 0xd74b0). Ни один из WPA3-Enterprise алгоритмов не имеет корректного пути."),
 dict(where="rva 0x75774..0x757a7 (func 0x756ec, построитель auth-IE), file 0x74b74..0x74ba7",
      instr="140075770: mov r8d,[rbx+0x48] (сырой WDI auth) ; switch: 3->WPA IE+AKM1, 4->WPA IE+AKM2, 6->RSN IE+AKM1, 7->RSN IE+AKM2, 8/9->RSN IE+AKM2 (при internal auth==4 @0x75866 AKM перезаписывается на 8=SAE); иначе 0x757a7: lea rcx,0xc5c00 'the auth algo no need fill ie, auth=%d' ; 0x757be memset IE ; 0x757c3 jmp 0x758c6 (early exit)",
      condition="Для сырых WDI auth 0,1,2,5,10(OWE),11(WPA3_ENT) и >11 IE не строится (лог и early exit без ошибки); поддержаны только 3,4,6,7,8,9.",
      blocks=["wpa3_ent"],
      explanation="WPA3_ENT(11) и OWE(10) не получают RSN IE; WPA3_ENT_192(8) и WPA3_SAE(9) строят одинаковый RSN IE с AKM 8 (SAE) при internal auth==4 — 192-bit AKM/GCMP-256 не формируется."),
 dict(where="rva 0x77198..0x771bf (func 0x77168, диспетчер установки ключа; вызывается из 0x8eb30 @0x8f6d2), file 0x76598..0x765bf",
      instr="sub r10d,1 je 0x771c1 (algo 1 WEP40 -> 0x77f58); sub 1 je 0x77268 (algo 2 TKIP -> 0x77d34); sub 2 je 0x77243 (algo 4 CCMP -> 0x77e40); sub 1 je 0x771c1 (algo 5 WEP104); cmp r10d,0xfc jne 0x771e1 (algo 0x101 WEP); иначе 0x771e1 (возврат xor eax,eax без установки ключа)",
      condition="В switch по cipherAlgo есть только 1(WEP40), 2(TKIP), 4(CCMP), 5(WEP104), 0x101(WEP). Значения 6(BIP), 8(GCMP), 9(GCMP_256), 0xA(CCMP_256), 0xB(BIP_GMAC_128), 0xC(BIP_GMAC_256), 0xD(BIP_CMAC_256) не имеют метки и проходят мимо установки ключа; функция возвращает STATUS_SUCCESS.",
      blocks=["wpa3_ent", "sae"],
      explanation="Ни один WPA3-шифр (GCMP/GCMP-256/CCMP-256/BIP-GMAC-256) не устанавливается в прошивку: ключ от ОС принимается с успехом и молча теряется. Существующий CCMP-путь (algo 4 -> 0x77e40, лог '===> Sec_Set_Key_Ccmp' 0xc6530) рабочий, но для WPA3-Enterprise 192-bit нужен GCMP-256/BIP-GMAC-256, которых нет."),
 dict(where="rva 0x8eb30..0x8f8da (handler OID_WDI_SET_ADD_CIPHER_KEYS), file 0x8df30..",
      instr="0x8eb60 mov r15,[rdx+0x190]; 0x8f6d2 call 0x77168; ветвление по маске ключевых TLV тестирует только биты 0,1,2,3,5,6,7; для BIP-key (бит 0x40) ошибка 0xc0010015 при длине != 0x10; иных отказов/статусов нет",
      condition="Хендлер не различает GCMP-key TLV и не возвращает ошибку для неподдерживаемых cipherAlgo; при отсутствии распарсенного контекста ([rdx+0x190]==0) логирует 'ParseWdiAddCipherkey FAIL!!' (0xcdac0) и возвращает 0.",
      blocks=["wpa3_ent", "sae"],
      explanation="Подтверждает, что отсутствие GCMP-веток в 0x77168 не компенсируется в хендлере: ключи WPA3-шифров не устанавливаются и ошибка не сигнализируется."),
 dict(where="rva 0x90f05..0x90f25 (func 0x90e80, handler OID_WDI_SET_SAE_AUTH_PARAMS), file 0x90305..0x90325",
      instr="mov ecx,[rdi+0xc]; test ecx,ecx; je 0x91112 (0=COMMIT); sub ecx,1; je 0x9108a (1=CONFIRM); sub ecx,1; je 0x9103b (2=FAILURE -> лог 0xceac0 + 0xc0000001); cmp ecx,1; je 0x90fe9 (3=SUCCESS -> лог 0xceb00, статус 0, буфер не формируется); иначе (>3, включая 4=COMMIT_REQUEST_H2E) -> лог 0xceb30 + 0xc000000d",
      condition="SAERequestType принимает только 0 (COMMIT_REQUEST) и 1 (CONFIRM_REQUEST); 2 и >=4 — ошибки; 3 — успех без обработки.",
      blocks=["sae"],
      explanation="Базовая WPA3-SAE (commit/confirm) реализована, но H2E (тип 4) не поддерживается, а в SAE-пути нет проверки auth==WPA3_SAE (handler не знает auth). Гейт не блокирует классический SAE, но ограничивает совместимость (H2E-only AP не подключатся)."),
 dict(where="rva 0x9114c..0x91289 (func 0x90e80, COMMIT_REQUEST branch), file 0x9054c..0x90689",
      instr="switch по FINITE_CYCLIC_GROUP ([rdi+0x14]): sub ecx,0x13 je (GROUP 19 -> scalar<=0x42, element<=0x85); sub 1 je (GROUP 20 -> 0x80/0x100); sub 1 je (GROUP 21 -> 0xc0/0x180); иначе лог 0xcea60 '[SAE] Unsupported GroupID: %d' + 0xc000000d",
      condition="Поддерживаются только SAE groups 19,20,21 с жёсткими лимитами длин scalar/element; любой другой GroupID отвергается.",
      blocks=["sae"],
      explanation="Ограничение SAE-групп: группы 25-31 (H2E/новые) и иные не принимаются. Для типового WPA3-Personal AP (group 19) не блокирует."),
 dict(where="rva 0x901d0..0x90233 (handler OID_WDI_SET_DELETE_CIPHER_KEYS), file 0x8f5d0..0x8f633",
      instr="0x901d0 sub rsp,0x28; два условных лог-блока ('WDI_OID_SET_DELETE_CIPHER_KEYS' 0xcdaf0, '%s<========== %s' 0xc48e0); 0x9022c xor eax,eax; ret — обращений к [rdx+0x190]/TLV и вызовов нет",
      condition="OID_WDI_SET_DELETE_CIPHER_KEYS — пустая заглушка (только логи), всегда STATUS_SUCCESS; удаление ключей не выполняется.",
      blocks=["wpa2_ent", "wpa3_ent", "sae"],
      explanation="Не прямой гейт подключения, но отсутствие удаления ключей ломает переустановку/ротацию ключей (rekey, roam, переподключение Enterprise/SAE): старые ключи остаются в драйвере/прошивке."),
 dict(where="rva 0x75c7a..0x75cd4 (func 0x75968, TKIP branch), file 0x7507a..0x750d4",
      instr="140075c7a: mov edi,0xfac02; cmp edx,edi; jne 0x75cd9; ... AKM [S+0x74]=0xfac02 (PSK); IE 0xd74e8 (WPA vendor IE, AKM PSK)",
      condition="Для unicast cipher TKIP (0xfac02) проверка auth отсутствует: любой auth (в т.ч. internal 3 NETWORK_EAP из WDI 6 RSNA / 3 WPA) получает AKM 0xfac02 (PSK) и WPA IE PSK.",
      blocks=["wpa2_ent"],
      explanation="WPA2-Enterprise с TKIP не отвергается, а молча деградирует до PSK (AKM=PSK, IE с AKM2). Это не позволяет подключиться к Enterprise-сети (802.1X не запустится), но и не даёт явной ошибки."),
]

# validate fields
for g in gates:
    assert all(k in g for k in ('where','instr','condition','blocks','explanation')), g
    fs = [x for x in g['blocks'] if x not in ('wpa2_ent','wpa3_ent','sae')]
    assert not fs, fs

json.dump(gates, open(OUT + "/gates.json", "w"), ensure_ascii=False, indent=1)
print("wrote gates.json", len(gates))
for g in gates:
    print(g['where'].split(',')[0], g['blocks'])
