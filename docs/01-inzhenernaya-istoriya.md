# Как мы включили WPA2-Enterprise в USB Wi-Fi 6 адаптер ZT9612

Инженерная история: от жалобы «не подключается к студенческой сети» до пропатченного и работающего драйвера. Всё, что здесь написано, опирается на файлы проекта (`dist\`, `tools\`, `out\wave-a\`, `out\wave-b\`, `out\wave-c\`) и проверено прогонами, если не указано иное.

---

## 1. Коротко: что случилось

- Куплен USB-адаптер Wi-Fi 6 на чипе **ZT9612** (вендор ZTOP Microelectronics, `USB\VID_350B&PID_9612`). К нему шёл установщик `auto_load.exe` с драйвером `usbwifi_ndis650.sys` (Windows 10/11 x64, NDIS 6.50).
- Адаптер подключался к открытым сетям и к WPA2-Personal, но **не подключался к сети университета** `IKBFU-WiFi` — это WPA2-Enterprise (802.1X, PEAP + MSCHAPv2, шифр CCMP).
- Разбор установщика показал: драйвер — это **WDI-минпорт** (современная модель Wi-Fi драйвера в Windows), внутри — порт Linux mac80211/cfg80211 плюс интерфейс к прошивке RivieraWaves (rwnx). В самом бинаре уже были строки про WPA3/SAE/GCMP-256, то есть часть кода «на будущее» существовала.
- Живой опыт (`netsh`, журнал событий Windows) показал неожиданное: драйвер **заявляет** поддержку WPA2-Enterprise CCMP в списке возможностей, но попытка подключения обрывается за ~4 секунды **до** начала 802.1X — на этапе «согласования параметров сети» в коде connect.
- Статический разбор нашёл конкретное место: в функции `IHV_Infra_Set_Connect` (RVA `0x75968`) ветка CCMP содержит фильтр `test eax,0xfffffff3; jne reject`, который не пропускает внутренний тип авторизации `3` (NETWORK_EAP). Плюс отдельная прореха: идентификатор AKM 802.1X (`0xfac01`) не записывается нигде — только PSK и SAE.
- Патч из двух правок (переход в «пещеру» в int3-паддинге и 42 байта кода в ней) включает 802.1X для CCMP-ветки. Пакет собран, подписан тестовым сертификатом, установлен в тестовом режиме Windows. **Владелец подтвердил: адаптер подключается к `IKBFU-WiFi` и работает.**

---

## 2. Мир, в котором живёт Wi-Fi драйвер Windows

Чтобы понять, что мы реверсили, нужно держать в голове четыре понятия: NDIS, Native Wi-Fi, WDI и 802.1X. Ниже — минимально необходимое, с привязкой к нашему случаю.

### 2.1. NDIS и Native Wi-Fi

Windows не работает с Wi-Fi-железом напрямую. Между сетевым стеком и драйвером стоит прослойка **NDIS** (Network Driver Interface Specification). Драйвер, который представляется системе как сетевой адаптер, называется **минпортом**; он загружается через группу NDIS, импортирует `Ndis*` из `NDIS.SYS` и регистрируется в NDIS при старте. Наш `usbwifi_ndis650.sys` импортирует ровно это: `NDIS.SYS` (32 функции), `ntoskrnl.exe` (58), `NETIO.SYS` (2), `HAL.dll` (1), `WDFLDR.SYS` (4 — KMDF 1.15).

Исторически Wi-Fi драйверы для Windows писались по спецификации **Native 802.11** (OID_DOT11_*, `NATIVE_OID_*`). В нашем пакете такая ветка тоже есть, но она старая: `usbwifi_ndis620.sys` (NDIS 6.20, для Windows 7/8) использует именно Native 802.11. А современный драйвер `usbwifi_ndis650.sys` (NDIS 6.50) регистрируется как **WDI-минпорт** через `NdisMRegisterWdiMiniportDriver`. В `netsh wlan show drivers` оба выглядят как «Native Wi-Fi Driver», но внутри это разные миры.

### 2.2. Что такое WDI и кто делает что

**WDI** (WLAN Device Driver Interface) делит Wi-Fi на две части:

- **UE** — пользовательское расширение Microsoft: компонент `WdiWiFi.sys`. Реализует стандартные интерфейсы Wi-Fi, отвечает за обмен командами WLAN-подсистемы ОС с драйвером.
- **LE** — расширение IHV (вендора): это и есть наш `usbwifi_ndis650.sys`.

Команды от ОС к драйверу идут в виде задач и OID (наборов параметров), а параметры внутри них — в виде **TLV** (Type-Length-Value). Обратно драйвер присылает **индикации** (indications) — события: результат ассоциации, разъединение, начало роуминга и прочее.

По архитектуре WDI:

| Кто | Что делает |
|---|---|
| Минпорт (наш драйвер) | Сканирование, аутентификация и ассоциация в 802.11 (MLME), роуминг, передача кадров EAPOL как обычных данных, установка/удаление ключей, отчёты о состоянии |
| ОС (WLAN AutoConfig + supplicant) | Выбор сети, профиль, запуск 802.1X (EAPOL), EAP-методы (PEAP, MSCHAPv2, TLS), обработка учётных данных, решение «сеть авторизована» |
| Прошивка чипа | MAC/PHY нижних уровней, шифрование/расшифровка кадров, формирование 802.11-кадров, часть 4-way handshake |

Отсюда важное следствие: **802.1X как протокол в драйвере писать не нужно** — EAPOL-кадры (EtherType 0x888E) проходят через драйвер как данные, а EAP-диалог с сервером RADIUS ведёт Windows. Драйверу нужно лишь правильно построить параметры подключения (RSN IE с нужным AKM, тип авторизации) и корректно поставить ключи, полученные в результате handshake.

### 2.3. Что такое capabilities и почему это главное при отладке

При инициализации ОС спрашивает драйвер: «какие сочетания (аутентификация, шифр) ты умеешь?» Ответ на `OID_WDI_GET_ADAPTER_CAPABILITIES` содержит три списка пар `WDI_ALGO_PAIRS`:

- `WDI_TLV_UNICAST_ALGORITHM_LIST` (TLV id 0x13) — для одноадресных кадров;
- `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` (0x14) — для многоадресных данных;
- `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` (0x15) — для групповых управляющих кадров.

Именно эти списки Windows печатает в `netsh wlan show drivers` как «Поддерживаемые методы проверки подлинности и шифрования в режиме инфраструктуры». Если пары (RSNA, CCMP) там нет, ОС просто не предложит подключение к такой сети. В нашем случае пары были — и это сразу перевело задачу из разряда «дописать capabilities» в «найти, где ломается connect».

### 2.4. WPA2-Personal и WPA2-Enterprise: одна математика, разные ворота

И WPA2-Personal (PSK), и WPA2-Enterprise (802.1X) используют один и тот же аутентификатор 802.11: **RSNA** (WDI: `WDI_AUTH_ALGO_RSNA = 6` для Enterprise, `WDI_AUTH_ALGO_RSNA_PSK = 7` для Personal), один и тот же шифр CCMP-128, один и тот же 4-way handshake.

Разница в двух вещах:

1. **Откуда берётся PMK** (Pairwise Master Key). Для Personal это `PBKDF2(пароль, SSID)`. Для Enterprise — результат 802.1X-аутентификации (EAP-диалог с RADIUS), которая даёт MSK, а из него — PMK.
2. **AKM-идентификатор в RSN IE** ассоциационного запроса. В нотации IEEE 802.11 AKM — это OUI 00-0F-AC плюс число: `2` — PSK, `1` — 802.1X. В Enterprise ассоциационный запрос объявляет AKM 1; после ассоциации ОС запускает EAPOL, получает PMK и отдаёт драйверу ключи (через `OID_WDI_SET_ADD_CIPHER_KEYS`).

То есть «включить Enterprise» — это: (а) capabilities уже заявлены; (б) внутри connect-кода внутренний тип авторизации «сеть + EAP» должен попадать в правильную ветку, а не в ветку отказа; (в) RSN IE должен объявлять AKM 1; (г) установка ключей должна работать (CCMP она и так умеет). Ровно этих двух не хватало.

### 2.5. WPA3 — это уже другая криптография

- **WPA3-Personal** = SAE (Simultaneous Authentication of Equals): вместо 4-way handshake с PSK — обмен commit/confirm производящими группами (в новых версиях — ещё и H2E, hash-to-element, чтобы убрать утечки). Требует поддержки в драйвере/прошивке, MFP обязателен. В нашем бинаре WDI-путь SAE есть (`WDI_AUTH_ALGO_WPA3_SAE = 9`, хендлер `WDI_OID_SET_SAE_AUTH_PARAMS`), но H2E-запросы отвергаются, а поддерживаемые группы — только 19, 20, 21.
- **WPA3-Enterprise** (обычный и 192-bit Suite-B) требует AKM 00-0F-AC:5 и :8/9, шифров CCMP-256/GCMP-256 и BIP-GMAC-256 и новых ключевых TLV. В бинаре этого нет совсем: ни пар в capabilities, ни веток обработки, ни записей AKM в RSN IE.

---

## 3. Что лежало в установщике

`auto_load.exe` (1.9 МБ, PE32 GUI) — это не просто архив, а инсталлятор ZTOPMICRO с пятью встроенными CAB-архивами (результат поиска сигнатуры `MSCF`). CAB распаковались встроенной Windows-утилитой `expand`. Внутри:

| CAB | Содержимое | Зачем |
|---|---|---|
| cab0 | `zt9612_fw.bin` (219 076 Б), `rwnx_settings.ini`, `Ztopusbswsrvc.exe`, `Auto_eject.exe`, `uninstall.exe` | Прошивка, конфиг радио, пользовательский сервис, виртуальный CD-эжектор |
| cab1 | `usbwifi_ndis650.sys` x64 (1 091 048 Б), `.inf`, `.cat` | **Наш драйвер**, NDIS 6.50 (Win10/11 x64) |
| cab2 | `usbwifi_ndis650.sys` x86 | 32-битная версия |
| cab3 | `usbwifi_ndis620.sys` x64 | NDIS 6.20 (Win7/8), классический Native 802.11 |
| cab4 | `usbwifi_ndis620.sys` x86 | 32-битная старая |

Интересные факты из INF `cab1`:

- `Provider = ZTOP Microelectronics Corporation`, `DriverVer = 06/11/2026,22.52.6.815`, `PnpLockdown = 1`, KMDF 1.15.
- Аппаратные ID: `USB\VID_350B&PID_9612&REV_0200`, `USB\VID_350B&PID_9612&MI_02`, а также варианты с `PID_6126`.
- Драйвер подключается к виртуальной шине через `Include = netvwifibus.inf` / `Needs = VWiFiBus.*` — это штатный способ, которым Wi-Fi минпорт становится «сетевым устройством» с интерфейсом для ОС.
- Параметры драйвера в реестре: `USBMode` (USB 2.0 / 3.0 / Auto), `WirelessMode_24G`, `WirelessMode_5G`, `HeMcsMap`, `Vht24gOn`, `TraceSwitch`.

### 3.1. Инвентарь бинаря (PE)

`usbwifi_ndis650.sys`:

- PE32+ x64, компилятор MSVC 14.29, TimeDateStamp 2026-06-11 14:53:53Z, `ImageBase = 0x140000000`, `SizeOfImage = 0x219000`, `EntryRVA = 0xa7b00`, Control Flow Guard включён (`DllCharacteristics = 0x4160`).
- Секции: `.text` (RVA 0x1000), `.rdata` (0xd3000), `.data` (0xe4000), `.pdata` (0x20e000), PAGE (0x215000), INIT (0x216000), `.reloc` (0x217000).
- В отладочной директории — CodeView RSDS с путём PDB: `D:\jenkins\workspace\aceV100_win_daily_build\wifi_driver\src\os\windows\ndis\ndis650\usbwifi_ndis650\x64\Release\usbwifi_ndis650.pdb`. Из строк в бинаре видны пути вида `...\wifi_driver\src\mac80211\mac80211_windows\wpa.c` — то есть код — это **порт Linux mac80211/cfg80211 на Windows WDI**, плюс интерфейс к прошивке в стиле rwnx (RivieraWaves).
- Версии в PE нет (VS_VERSIONINFO отсутствует) — версия берётся из INF.
- Подпись: Authenticode PE-хэш бинаря `0d4fd355…` совпал с членом родного каталога `.cat` — значит подмена файла не выявлена и оригинальный пакет WHQL.

Смещения: в `.text` файловое смещение = RVA − 0xC00; в `.rdata`/`.data` = RVA − 0x1A00. Это пригодится, когда говорим о байтах патча.

### 3.2. Прошивка и сервис

- `zt9612_fw.bin` начинается с сигнатуры `ZT` (0x545A); анализ показал: одна секция, XOR-маска `A9 9A 9C BE`, внутри — образ RISC-V (rv32) rwnx LMAC (Lower MAC). Строк/логики SAE, WPA3, 802.1X, GCMP, EAPOL в прошивке нет, есть имена команд `MM_KEY_ADD`/`MM_KEY_DEL`.
- `rwnx_settings.ini` — только радио-параметры (LED, TPC, ширина канала); ничего про WPA.
- `Ztopusbswsrvc.exe` — обычное пользовательское приложение (I386), клиент `wlanapi.dll`, а не часть WDI-стекa.

Вывод: вся логика авторизации и SAE живёт в драйвере (порт mac80211 и WDI-обработчики), прошивка занимается MAC/PHY и ключами. Значит патчить нужно драйвер, а не прошивку.

---

## 4. Первые факты из строк: где уже лежит WPA3

В бинаре 489 строк с `WDI_`, 343 имени `WDI_TLV_*`, 43 имени `OID_WDI_*`, 49 `WDI_OID_*`. Нашлись строки про SAE (`WDI_OID_SET_SAE_AUTH_PARAMS`, `WDI_TLV_SAE_COMMIT_REQUEST/CONFIRM_REQUEST`, «WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)», «SAE peer confirmed»), про `WDI_TLV_CIPHER_KEY_GCMP_256_KEY`, `WDI_TLV_PMKID`, `WDI_TLV_OWE_DH_IE`, EAPOL-фазы (`eapol_1_4`…`4_4`), `set control port failed authorized %d`, «Unknown UnicastAlgorithm».

Такой набор строк сразу говорит: «WPA3 кто-то уже начинал», и надо проверить, что из этого действительно подключено к обработчикам, а что — мёртвые имена (например, резолвер TLV-имён `0xa54a0`, где встречаются PMKID/OWE/GCMP_256/AUTH_ALGO_LIST, оказался нигде не вызываемым). Это типичный признак драйвера-конструктора, где код собирали из общего шаблона под конкретный чип/позиционирование.

---

## 5. Живой эксперимент: где именно рвётся связь

### 5.1. Что показала система

Владелец поставил штатный драйвер (владелец — админ). Первой проверкой было убедиться, что работающий файл — тот самый: `C:\Windows\System32\drivers\usbwifi_ndis650.sys`, sha256 `b2c49fb3…034f4` = `cabs\cab1\usbwifi_ndis650.sys`.

`netsh wlan show drivers` для адаптера `USB 802.11AX Wireless Adapter` (интерфейс «Беспроводная сеть 2») показал, кроме прочего:

```
Type : Native Wi-Fi Driver
Radio types supported : 802.11n 802.11g 802.11b 802.11ac 802.11ax 802.11n 802.11a
FIPS 140 mode supported : Yes
802.11w Management Frame Protection supported : Yes
Authentication and cipher supported in infrastructure mode:
   Open None; Open WEP-40bit; Open WEP-104bit; Open WEP
   WPA-Enterprise TKIP; WPA-Personal TKIP; WPA2-Enterprise TKIP; WPA2-Personal TKIP
   WPA-Enterprise CCMP; WPA-Personal CCMP; WPA2-Enterprise CCMP; WPA2-Personal CCMP
   Vendor defined WEP-40bit; Vendor defined WEP-104bit; Vendor defined TKIP; Vendor defined CCMP;
   Vendor defined Vendor defined; Vendor defined Vendor defined
   WPA3-Personal CCMP
```

Для сравнения, Intel AX201 в том же выводе показывает ещё `WPA3-Enterprise, 192-bit GCMP-256` и `OWE CCMP`. У ZTOP их нет, а вот WPA2-Enterprise CCMP — **есть**. Это ключевая точка: список возможностей не является причиной отказа. Заявленные в драйвере 6 строк «Vendor defined» позже объяснились IHV-значениями auth (0x80000001 × 4 шифра, 0x80000010, 0x80000011).

### 5.2. Профиль сети и лог событий

Профиль `IKBFU-WiFi` экспортирован командой `netsh wlan export profile`: WPA2 + AES + `useOneX=true`, PEAP (EAP type 25) с внутренним MSCHAPv2 (type 26), вход по логину, `PMKCacheMode enabled`, проверка сервера по 4 корневым CA.

Важная деталь Windows: **профили привязаны к имени интерфейса**. Экспортированный профиль «Беспроводная сеть» не действует на «Беспроводная сеть 2» — для опытов его надо добавить:

```powershell
netsh wlan add profile filename=...\IKBFU-WiFi.xml interface="Беспроводная сеть 2" user=current
netsh wlan connect name=IKBFU-WiFi ssid=IKBFU-WiFi interface="Беспроводная сеть 2"
```

Далее читаем журнал `Microsoft-Windows-WLAN-AutoConfig/Operational` (Get-WinEvent). Номера событий (русская локаль):

| ID | Смысл | Что видим |
|---|---|---|
| 8000 | AutoConfig начал подключение | есть |
| 11000 | Параметры связи: OR, SSID, авторизация, шифр, 802.1X | есть |
| 11001 | Связь с сетью запущена | **нет** при отказе |
| 11010 | Проверка безопасности запущена | **нет** при отказе |
| 12011 | 802.1X начат | нет |
| 12014 | 802.1X перезапуск (кэш) | нет |
| 12012 | 802.1X успешен | нет |
| 11005 | Проверка безопасности завершена успешно | нет |
| 8001 | Успешное подключение | нет |
| 8002 | Ошибка подключения с «Причиной сбоя» | **есть** |

Успешные пути:

- `IKBFU-Free` (Open) на ZTOP: 8000 → 11000 → 11001 → 11010 → 11005 → 8001 — все за одну секунду. Ассоциация и драйвер работают.
- `sugoma` (WPA2-Personal) на ZTOP: подключился, PHY 802.11ac, шифр AES-CCMP.
- Intel AX201 + `IKBFU-WiFi`: 8000 → 11000 → 11001 → 11010 → 12011 → 12014 → 12012 → 11005 → 8001, 802.11n, AES-CCMP, `802.1x включено: Yes`.

Провал ZTOP + `IKBFU-WiFi`:

```
15:41:49 8000  старт подключения
15:41:49 11000 WPA2-Enterprise, 802.1X Yes
15:41:53 8002  Ошибка. Причина сбоя: «Драйвер отключен при согласовании параметров сети». RSSI: 255
```

Ни одного 11001/11010/12011. Ошибка повторяется на каждой попытке (24, 34, 49…). Ранее, до добавления профиля на интерфейс, встречалась другая причина — «Указанная сеть недоступна» (тоже сразу после 11000). Состояние интерфейса прыгает: disconnected → associating (через ~32 с) → disconnected.

Смысл фразы «Драйвер отключен при согласовании параметров сети»: ОС передала драйверу задачу на подключение, а драйвер **сам** вернул отказ/разрыв соединения на этапе согласования параметров, не доведя до начала ассоциации и 802.1X. Это указывает прямо на код `WDI_TASK_CONNECT` (и его обработчики), а не на RADIUS, сертификаты или учётные данные.

### 5.3. Что этот опыт доказал и чего не доказал

- Доказано: capabilities WPA2-Enterprise заявлены; сканирование сети и ассоциация работают; PSK и Open работают; отказ происходит в драйвере до старта 802.1X.
- Не проверено на этом этапе: поведение WPA3-Personal (нет WPA3-сети под рукой), а также где именно внутри connect-кода — статикой это делается точнее.

---

## 6. Статический разбор: как устроен драйвер и где гейт

### 6.1. Инструменты и приёмы

- `llvm-objdump` (LLVM из PATH): дизассемблирование x86-64, Intel-синтаксис, адреса — виртуальные RVA + `0x140000000` (`--adjust-vma`).
- Python-окружение `.venv` (capstone 5.0.9, pefile 2024.8.26): разбор PE, перебор инструкций, поиск RIP-relative ссылок (xref).
- Функции: в x64 PE их границы лежат в секции `.pdata` — таблица `RUNTIME_FUNCTION { begin_rva, end_rva, unwind_rva }` (для всех нелистовых функций; Microsoft Learn «x64 exception handling»). Это даёт карту функций в стрипнутом ядре без символов.
- Строки искали python-регексом (ASCII и UTF-16LE) — утилиты `strings` на хосте нет.
- Разведка велась как многопоточная многозадачность субагентов (инвентарь; capabilities; connect/auth; прошивка+веб; независимая перепроверка), а числа перепроверялись байтами.

### 6.2. Диспетчер WDI

Обработчики WDI — это таблицы записей, индексируемые по id команды. Диспетчер: `0x93a08` → lookup `0x95ab8`; в нём две таблицы:

- **TASK**: база `0xfc4b0`, шаг 0xa8, 16 записей, указатель обработчика по смещению +0x80 (например, `WDI_TASK_CONNECT`: id `0xe4400006` → `0x914a0`; `WDI_TASK_DISCONNECT` → `0x91eb0`; scan `0x921f0`).
- **SET/GET OID**: база `0xfcf30`, шаг 0x80, 27 записей, обработчик по +0x78 (`OID_WDI_GET_ADAPTER_CAPABILITIES`: id `0xe4400025` → `0x8e100`; `SET_ADD_CIPHER_KEYS` → `0x8eb30`; `OID_WDI_SET_SAE_AUTH_PARAMS`: id `0xe4400087` → `0x90e80`; `SET_CONNECTION_QUALITY` → `0x90040`; `ABORT_TASK` → `0x8df50`).

Всего — 43 записи с именами и указателями (карта — `out/wave-a/S3/oid_map.json`, 524 строки, 50 обработчиков; `S1/wdi_cmd_table_analysis.md`).

### 6.3. Capabilities: три массива

Цепочка: `0x8e100` (`OID_WDI_GET_ADAPTER_CAPABILITIES`) вызывает `0x8d6a8` — тот заполняет 0x348-байтный агрегат на стеке, — а затем `0xa2fc8` (сериализатор TLV по дескриптору `0x1400dae18`: 15 записей, запись `WDI_TLV_STATION_ATTRIBUTES` (0x22) с поддескриптором `0x1400d8fc0`, где записи 0x13/0x14/0x15 — это три списка алгоритмов).

Три массива в `.data`, элемент — 8 байт (u32 auth, u32 cipher), в проводе TLV пары UINT8×2:

| TLV | RVA | Файл | count | Что лежит |
|---|---|---|---|---|
| `WDI_TLV_UNICAST_ALGORITHM_LIST` | 0xfc090 | 0xfa690 | 22 | см. ниже |
| `WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` | 0xfc140 | 0xfa740 | 22 | байт-в-байт копия unicast |
| `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` | 0xfc1f0 | 0xfa7f0 | 3 | (7,6) RSNA_PSK/BIP; (6,6) RSNA/BIP; (9,6) WPA3_SAE/BIP |

Содержимое unicast-списка (декодировано с enum-значениями из dot11wificxtypes.h; подтверждено `netsh`):

```
(1,0)   Open, None
(7,4)   RSNA_PSK, CCMP
(1,1)   Open, WEP40
(2,1)   SharedKey, WEP40
(1,5)   Open, WEP104
(2,5)   SharedKey, WEP104
(1,0x101),(2,0x101)  Open/Shared, WEP (vendor)
(3,2)   WPA, TKIP
(4,2)   WPA_PSK, TKIP
(6,2)   RSNA, TKIP
(7,2)   RSNA_PSK, TKIP
(3,4)   WPA, CCMP
(4,4)   WPA_PSK, CCMP
(6,4)   RSNA, CCMP
(0x80000001,1),(0x80000001,5),(0x80000001,2),(0x80000001,4)  IHV-пары
(0x80000010,0x80000010),(0x80000011,0x80000010)               IHV-пары
(9,4)   WPA3_SAE, CCMP
```

Итого 13 именованных пар + 6 «Vendor defined» (IHV) + 3 пары с auth=2 (SharedKey), которые netsh не печатает = 22. Отдельно: `SAEAuthenticationSupported = 1` в TLV интерфейсных возможностей (`0x8d779 mov byte [rbx+0x4a], r12b`), MFP = 1.

Независимая перепроверка (субагент S5, метод «поиск сигнатур пар в данных» против исходного метода «обход дескриптора TLV») дала **0 расхождений** по трём массивам, RVA, count, raw_hex и 8 булевым ответам (`out/wave-a/S5/comparison.json`). Я как оркестратор дополнительно прочитал байты по смещениям 0xfa690/0xfa740/0xfa7f0 своим скриптом (`tools/orch_accept_a.py`) — пары совпали со списком `netsh` один в один.

### 6.4. Путь connect: `IHV_Infra_Set_Connect` и фильтр

Connect-задача приходит в `0x914a0`. Ниже по пути работает функция `0x75968` (внутри — `IHV_Infra_Set_Connect`). В ней есть разбор `auth`-значения:

1. Сначала маппинг WDI auth в «внутренний тип» (`0x77044`, свитч): `1→0, 2→1, 3→3, 4→0, 6→3, 7→0, 8→4, 9→4, 10→8, 11→8, иначе → 8`. Напомним: WDI 6 = RSNA (Enterprise) → внутренний **3** (NETWORK_EAP); WDI 9 = WPA3_SAE → 4; WDI 11 (WPA3-Enterprise) → 8 (AUTOMATIC).
2. В ветке `unicast cipher == CCMP` (`0x75b80`–`0x75bb2`) стоит проверка:

```
140075b8f: mov  eax, dword ptr [rbx + 0x38]      ; внутренний auth (из [rbx+0x38])
140075b92: test eax, 0xfffffff3
140075b97: jne  0x75cdb                          ; всё, кроме 0,4,8,12 — в отказ
140075b9d: cmp  eax, 0xc
140075ba0: je   0x75cdb
```

`test eax, 0xfffffff3` оставляет только биты 2 и 3 (значения 0, 4, 8, 12) — то есть Open (0), SAE (4), WPA3-Ent-192? (8 — по коду это «AUTOMATIC») и ещё 12. Внутренний **3 (NETWORK_EAP) попадает в `0x75cdb` — reject**. Там же пишется строка «===> Unknown UnicastAlgorithm» и крипто-часть (AKM/число AKM) остаётся пустой: в итоге нижележащий `0x843e8` вызывается с `n_akm = 0` и пустым IE, а результат — та самая ошибка «Драйвер отключен при согласовании параметров сети».

3. Второй пробел: даже если фильтр обойти, в структуре connect-параметров (S+0x74) AKM пишется только для PSK (`0xfac02`) и SAE (`0xfac08`). AKM `0xfac01` (00-0F-AC:01, 802.1X) **не пишется нигде** (проверено: 13 вхождений иммедиата 0xfac01 в .text — все в WEP/cipher-путях и разборе RSN).

Вспомогательные кирпичи, которые уже есть:

- Построитель RSN IE `0x756ec`: умеет raw auth 3/6 (AKM 1) и raw 9 (AKM 8 = SAE), с MFP (caps 0xc0 + AKM 6) и без.
- Установка ключей `0x77168`: ставит CCMP (cipher 4), TKIP (2), WEP; молча пропускает 6/8/9/0xA/0xB/0xC/0xD (GCMP-256, CCMP-256, BIP-GMAC-256 и т.п. — их нет).
- Port authorization `0x775ac` (eapol_*/«set control port»): установка authorized-флага вызывается из `0x8f6a8` и deauth/disassoc.
- Строки EAPOL (`eapol_1_4`…`4_4`) — это имена в таблице статистики; протокола 802.1X в драйвере нет, и он не нужен: EAPOL ведёт Windows.

### 6.5. Вердикт по каждому сценарию (Wave A)

| Сценарий | Capabilities | Код connect/auth | Вердикт |
|---|---|---|---|
| WPA2-Enterprise 802.1X (CCMP) | Да: (6,2),(6,4),(3,2),(3,4), mgmt (6,6) | Заблокирован одним фильтром `0x75b92`, AKM 1 не пишется | partially coded but gated → **чинится патчем** |
| WPA2-Enterprise с TKIP | Да: (6,2),(3,2) | Ветка TKIP (`0x75c7a`) деградирует в PSK | не покрыт патчем (T3 опционально) |
| WPA3-Enterprise / 192-bit | Нет пар с auth 8/10/11, нет cipher 9/0xA/0xB/0xC | 11 → AUTOMATIC→PSK; 8 → SAE; IE для 11 не строится; key-install молча пропускает GCMP/CCMP-256/BIP-GMAC-256 | absent (нужен новый код) |
| WPA3-Personal SAE | Да: (9,4), SAE flag=1, MFP=1 | WDI 9 → internal 4 → AKM 0xfac08; хендлер `0x90e80`; но H2E (тип 4) отвергается, группы только 19–21 | partially coded; живой SAE не проверялся |
| OWE | Нет (10) | 10 → 8 (AUTOMATIC) | absent |

---

## 7. Патч: две правки и «пещера» в int3-паддинге

Почему не «просто поменять байт»: `jne 0x75cdb` — это 6-байтовая инструкция `0f 85 ...`; нам нужно, чтобы при `auth == 3` (внутренний NETWORK_EAP) выполнение пошло правильным путём: выставило AKM `0xfac01`, число AKM = 1, MFP-поле и вернулось в CCMP-ветку на `0x75bb2`. Места для нового кода в самой функции нет, поэтому используется **code cave** — участок выравнивания из 0xCC (int3) в конце функции-джампа (`0xa8080..0xa8086`), 58 байт, из которых занято 42.

**T1** — перенаправить переход в кейв (файловое смещение 0x74f97):

```
было:  0f 85 3e 01 00 00      jne 0x75cdb
стало: 0f 85 e9 24 03 00      jne 0xa8086
```

**T2** — 42 байта кода в `0xa8086` (файл `0xa7486`):

```
83 f8 03                   cmp  eax, 3
0f 85 4c dc fc ff          jne  0x75cdb          ; все остальные недопустимые — по-прежнему в отказ
8a 44 24 51                mov  al, [rsp+0x51]
f6 d8                      neg  al
19 c9                      sbb  ecx, ecx
83 e1 02                   and  ecx, 2           ; MFP-поле: 0 или 2 (как в PSK-ветке)
89 4d bc                   mov  [rbp-0x44], ecx  ; S+0x4c
c7 45 e4 01 ac 0f 00       mov  [rbp-0x1c], 0xfac01  ; AKM 00-0F-AC:01 (802.1X)
c7 45 e0 01 00 00 00       mov  [rbp-0x20], 1    ; n_akm = 1
e9 02 db fc ff             jmp  0x75bb2          ; продолжение CCMP-ветки
```

Что это даёт:
- внутренний auth 3 (WDI 6 = RSNA Enterprise) идёт в наш код, получает AKM `0xfac01` и n_akm=1, и возвращается в CCMP-ветку — той же дорогой, что PSK (auth 0) и SAE (auth 4);
- все прочие недопустимые значения по-прежнему уходят в `0x75cdb`; пути 0/4/8 (Open / WPA2-PSK / WPA3-Personal) не изменены;
- типы auth: `S+0x30 = 3` (тип авторизации) выставляется раньше, в `0x75b38..0x75b44`, так что вниз уходит уже правильный auth_type=3 (NETWORK_EAP).

Результат применения: sha256 пропатченного файла `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d`; патч детерминированный — `tools/apply_patch.py` проверяет sha256 входа, байты в обоих местах и то, что кейв целиком из 0xCC, иначе отказывается (self-test 3/3: чисто → патч; битый вход → отказ; уже пропатченный → отказ).

Ограничения патча:
- покрыт только CCMP-случай (типичный для Enterprise). TKIP-Enterprise остаётся деградировать в PSK — при желании делается отдельным патчем T3;
- нужен RSN/WPA IE, пришедший в OID (для Enterprise так и есть);
- поле MFP воспроизведено по аналогии с PSK-веткой; семантику подтверждает только живой connect;
- capabilities **не меняются**: WPA2-Enterprise там уже заявлен;
- подпись драйвера после патча становится недействительной — отсюда тестовый режим и переподпись (см. ниже).

---

## 8. Сборка пакета и установка (тестовый режим Windows)

### 8.1. Что поменяли в пакете

- `dist\usbwifi_ndis650.sys` — пропатченный (sha256 `e539ccf5…`);
- `dist\usbwifi_ndis650.inf` — из `cab1` с двумя изменениями: `DriverVer = 12/17/2026,22.52.6.816` (чтобы PnP выбрал наш пакет поверх 22.52.6.815) и `CatalogFile = usbwifi_ndis650_patched.cat`; HWID, Provider, KMDF, `PnpLockdown` не тронуты;
- `dist\usbwifi_ndis650_patched.cat` — **новый** каталог: `inf2cat` в системе нет, поэтому создан через `makecat` из CDF с двумя членами (Inf `SPC_CAB_DATA`, Sys `SPC_PE_IMAGE_DATA`), формат CTL v2 / SHA-256; подписывается скриптом;
- `tools\sign_install.ps1` — установка/откат, `tools\apply_patch.py` — патч и самопроверка, `tools\build_dist.py` + `.cdf` — пересборка.

### 8.2. Почему нужен тестовый режим

Windows загружает драйверы ядра только с валидной подписью: либо WHQL-каталог (Microsoft), либо — в **тестовом режиме подписи** (test signing) — подпись любым сертификатом, цепочка которого ведёт к доверенному корню машины. У вендора пакет был подписан WHQL-каталогом; наша правка ломает его хеш, поэтому:

1. создаётся самоподписанный сертификат кода подписи `CN=ZT9612 Test Patch` (KeyUsage DigitalSignature) в `Cert:\CurrentUser\My`;
2. `.cer` импортируется в `Cert:\LocalMachine\Root` и `Cert:\LocalMachine\TrustedPublisher`;
3. `signtool sign /fd sha256` подписывает `.sys` (встраиваемая Authenticode-подпись, `hash = Authenticode PE digest`) и `.cat`; `signtool verify /pa /v` проверяет;
4. `bcdedit /set testsigning on`, нужна перезагрузка; **Secure Boot должен быть выключен** (у нас `UEFISecureBootEnabled = 0`, скрипт это проверяет и остановится, если станет 1);
5. после перезагрузки: `pnputil /add-driver dist\usbwifi_ndis650.inf /install` — Windows ставит наш пакет 22.52.6.816; в `netsh wlan show drivers` версия становится 22.52.6.816.

Скрипт двухфазный: если `testsigning` в текущей загрузке ещё не активен, он включает его, сохраняет состояние «до» в `out\wave-c\prior_state.json` и выходит с кодом 10 («требуется перезагрузка»); второй запуск видит активный режим и устанавливает драйвер (код 0), собирая `pnputil /enum-drivers`, `Get-PnpDevice`, `netsh wlan show drivers` в `out\wave-c\after_install_*.txt`. Подпись идемпотентна: уже подписанные файлы не подписываются дважды; сертификат переиспользуется; `prior_state.json` не перезаписывается.

Откат: `dist\uninstall_patched.ps1` (обёртка над `sign_install.ps1 -Rollback`) — удаляет только пакет с исходным именем `usbwifi_ndis650.inf` и версией 22.52.6.816 (`pnputil /delete-driver … /uninstall /force`), возвращает `testsigning` по сохранённому состоянию, удаляет сертификат по отпечатку из Root/TrustedPublisher/CurrentUser\My; затем перезагрузка. Пакет поставщика `oem150.inf` (22.52.6.815) остаётся в DriverStore — Windows возвращается к нему.

Риски, о которых стоит помнить: в тестовом режиме ядро загружает больше (любой драйвер, подписанный доверенным тестовым сертификатом), в углу появляется водяной знак; Windows Update может подсунуть более новую версию вендорского драйвера; подпись без метки времени, срок сертификата 2 года.

### 8.3. Что проверено моими прогонами (оркестратор)

- `python tools\apply_patch.py --self-test` — 3/3 PASS, exit 0; мой независимый скрипт `tools\orch_accept_a.py` применяет T1/T2 вручную и получает тот же sha256 `e539ccf5…`.
- sha256 `dist\usbwifi_ndis650.sys` = `e539ccf5…`, `.inf` = `eca79bc7…`, `.cat` = `fe90ff49…`; INF отличается от родного ровно двумя строками (`out\wave-c\inf_diff.txt`).
- `sign_install.ps1`: парсинг 0 ошибок в PowerShell 7.5, `-WhatIf` без админа — exit 0 с планом; без админа — отказ exit 2.
- Подпись/проверка (`out\wave-c\sign_test\`): `signtool sign` exit 0 для sys и cat; `SignedCms.CheckSignature` = OK; `signtool verify /pa` без установленного доверия даёт только `CERT_E_UNTRUSTEDROOT` (это ожидаемо до импорта корня владельцем).
- Дизасм пропатченных мест `llvm-objdump` совпал с задумкой (`out\wave-c\disasm_patched_T1.txt`, `disasm_patched_cave.txt`).

### 8.4. Что было доверено владельцу (Wave D)

Привилегированный запуск `sign_install.ps1` (создание сертификата, импорт в LocalMachine, подпись dist, `bcdedit`, `pnputil`) и живое подключение сделал владелец (у агента нет прав администратора и нет доступа к учётным данным сети). Владелец сообщил: **«адаптер работает идеально»** — подключение к `IKBFU-WiFi` проходит. Отдельный лог событий успешного 802.1X-подключения на пропатченном драйвере в этой сессии не снимался; это первое, что стоит записать, если понадобится формальный протокол.

---

## 9. Что осталось за рамками этой работы

1. **WPA3-Enterprise** (и 192-bit): нужны новые пары capability (auth 11/8 с cipher CCMP/GCMP-256/CCMP-256), ветки построения RSN IE с AKM 00-0F-AC:5/8/9, установка ключей GCMP-256/CCMP-256/BIP-GMAC-256 (TLV `WDI_TLV_CIPHER_KEY_GCMP_256_KEY` в бинаре есть как строка, но обработчик `0x77168` эти шифры пропускает) и соответствующая поддержка в mac80211-порте. Это уже не «одна правка», а проект на недели: там меняется крипто-слой.
2. **WPA3-Personal SAE H2E**: хендлер `0x90e80` отвергает `SAERequestType = 4` (H2E) с `0xc000000d`, поддерживаются только группы 19/20/21. Прежде чем что-то править, нужно воспроизвести отказ на живой WPA3-сети (точка доступа с H2E) и снять лог — тогда станет ясно, где именно предел: в драйвере или в прошивке/группах.
3. **WPA2-Enterprise с TKIP** — отдельный опциональный патч (ветка `0x75c7a`).
4. **Android OTG**: для работы адаптера на телефоне нужен драйвер ядра для Android (Android userspace `wpa_supplicant` работает с cfg80211/mac80211, а не с WDI; наш драйвер — Windows-специфичный). В открытых источниках есть один публичный Linux-драйвер под 350b:9612 (`Spkicn/zt9612-linux`, Linux 6.12+, без SAE/AKM/MFP/GCMP-256). Реальный путь — адаптировать его под ядро/GKI телефона, подписать модуль, доставить прошивку `zt9612_fw.bin`; на стоковом устройстве это требует разблокировки загрузчика/прав и, как правило, кастомного ядра. Это отдельный проект на недели-месяцы, а не побочный результат Windows-патча.

---

## 10. Словарь

| Термин | Что это в нашем контексте |
|---|---|
| NDIS | Сетевой интерфейс драйверов Windows; минпорт регистрируется в NDIS |
| Native Wi-Fi | Тип Wi-Fi драйвера в Windows (`*IfType=71`), включает и старые Native 802.11, и WDI-минпорты |
| WDI | WLAN Device Driver Interface: UE `WdiWiFi.sys` + LE (вендорский минпорт) |
| TLV | Type-Length-Value: формат параметров в WDI |
| OID / Task / Indication | Запрос параметров / задача от ОС / событие от драйвера |
| Capabilities | Ответ на `OID_WDI_GET_ADAPTER_CAPABILITIES`: списки пар auth×cipher и прочие флаги |
| Auth algorithm | WDI_AUTH_ALGORITHM: 1 open, 2 shared, 3 WPA, 4 WPA_PSK, 6 RSNA (=802.1X), 7 RSNA_PSK, 8 WPA3_ENT_192, 9 WPA3_SAE, 10 OWE, 11 WPA3_ENT |
| Cipher algorithm | WDI_CIPHER_ALGORITHM: 0 none, 1 WEP40, 2 TKIP, 4 CCMP, 5 WEP104, 6 BIP, 8 GCMP, 9 GCMP_256, 0xA CCMP_256, 0xB BIP_GMAC_128, 0xC BIP_GMAC_256, 0xD BIP_CMAC_256 |
| RSN IE | Information Element ассоциационного запроса: AKM-список, группы шифров, capabilities (MFP) |
| AKM | 00-0F-AC:X: 1 = 802.1X, 2 = PSK, 5 = 802.1X-SHA256, 6 = PSK-SHA256, 8 = Suite-B 192-bit, 4 = FT-802.1X и т.д. |
| EAPOL | Кадры 802.1X (EtherType 0x888E), ходят через драйвер как данные; сессию ведёт ОС |
| PMK / MSK | Ключ-мастер: из PSK (Personal) или из 802.1X (Enterprise) |
| 4-way handshake | Обмен PTK/GTK после ассоциации; ключи ставит драйвер по OID |
| .pdata | Таблица `RUNTIME_FUNCTION {begin, end, unwind}` в x64 PE: границы функций |
| RVA / file offset | Адрес относительно ImageBase / смещение в файле; для `.text`: file = RVA − 0xC00 |
| xref | Ссылка из кода на данные/строку (RIP-relative `lea`/`mov`) |
| Code cave | Свободный участок (int3-паддинг, конец секции) для нового кода с переходом туда |
| WHQL / .cat | Подписанный Microsoft каталог драйвера: перечень файлов и их хеши |
| test signing | Режим Windows, позволяющий загружать драйверы с тестовой (не WHQL) подписью |
| Authenticode PE digest | Хеш PE-файла без учёта области сертификатов; его сверяет `signtool` и каталог |
| Secure Boot | Проверка подписей загрузчика UEFI; при включённом test signing не действует |

---

## 11. Где что лежит

| Путь | Содержимое |
|---|---|
| `FRAME.md`, `SHA256_IN.txt` | Рамка проекта, хеши всех входов |
| `cabs\` | Распакованные CAB из `auto_load.exe` (только чтение) |
| `out\wave-a\REPORT.md` | Отчёт статического разбора, таблицы capabilities/обработчиков, патч-план |
| `out\wave-a\S1..S5\` | Инвентарь PE, TLV/cap-таблица, `oid_map.json`, `gates.json`, `patch_targets.json`, прошивка, установщик, веб-ресёрч, OTG, независимая сверка S5 |
| `out\wave-b\DYNAMIC-FACTS.md` | Живые факты: `netsh`, профиль, лог событий, базовые тесты |
| `out\wave-c\VERIFY.md` | Проверки сборки: self-test, sha256, makecat/signtool, дизасм, журналы |
| `dist\` | Пропатченный пакет, README-RU.md, PATCH-NOTES.md, uninstall_patched.ps1 |
| `tools\` | `apply_patch.py`, `build_dist.py`, `sign_install.ps1`, `.cdf` |
| `docs\` | Эта история и справочники |
| `skill\` | Скилл по реверс-инжинирингу драйверов и прошивок (тот же, что в Hermes) |
