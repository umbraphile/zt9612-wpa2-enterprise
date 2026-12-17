ATTESTATION-README — пакет для аттестационной подписи Microsoft (ZT9612-WPA2E)
================================================================================

Что это
--------
Каталог `C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\` и CAB `ZT9612-WPA2E-attestation.cab` (sha256 `cbae3d8829c30d4c60b7163e8905f060ed514462eb76f0396d32245ea62f627a`, 493775 Б) — заготовка
для отправки в Microsoft Hardware Dev Center (Partner Center) на подпись типа
"attestation signing" (Windows Hardware Compatibility / Attestation). Только Microsoft
может подписать наш патч так, чтобы Windows ставила его БЕЗ тестового режима: подпись
ставится сертификатом Microsoft, а закрытого ключа Microsoft у нас нет.

ВАЖНО: для аттестационной отправки нужен EV-сертификат кода подписи (требование
Hardware Dev Center: с аккаунтом должен быть ассоциирован EV-сертификат; сам CAB перед
отправкой подписывается обычным Authenticode-сертификатом аккаунта, но EV-сертификат
для аккаунта обязателен). Если EV-сертификата нет — этот путь сейчас недоступен;
см. docs/02-podpis-MS-attestation.md, разделы "Почему нельзя переиспользовать
сертификаты вендора" и "Альтернативы".

Состав
------
1. `C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\` (и то же самое внутри CAB, в подпапке `ZT9612WPA2E\`):
   - usbwifi_ndis650.inf            (DriverVer 12/17/2026,22.52.6.816; CatalogFile = usbwifi_ndis650_patched.cat)
   - usbwifi_ndis650.sys            (патч WPA2-Enterprise, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d; встроенная подпись вендора
                                     Microsoft после патча недействительна — Get-AuthenticodeSignature = HashMismatch)
   - usbwifi_ndis650_patched.cat    (каталог makecat, SHA-256, без подписи; Microsoft пересоздаст свой)
   В CAB файлы лежат ТОЛЬКО в подпапке `ZT9612WPA2E\` — в корне CAB файлов нет (требование Microsoft).
   Пути в DDF — абсолютные, с буквой диска (без UNC).
2. `ZT9612-WPA2E-attestation.cab` — этот CAB (собирается из тех же трёх файлов, что лежат в `C:\Users\osakadrift\wifi6-re\dist-ms\ZT9612-WPA2E\`).

Чего НЕТ в пакете
----------------
- **PDB драйвера.** Вендорский PDB (отладочные символы) недоступен: исходников и символов
  ZTOP Microelectronics не публикует, драйвер закрытый. Документация Microsoft для
  attestation-сабмита упоминает .pdb (нужен для автоматического анализа падений в MS).
  Наш CAB собран без PDB. Риск: портал может выдать предупреждение/ошибку об отсутствии PDB.
  Что делать: попробовать отправить как есть (многие пакеты проходят), при требовании
  портала — решать владельцу (приложить фиктивный/пустой PDB НЕ рекомендуется и
  нечестно; можно запросить PDB у вендора письмом). Решение — за владельцем.

Шаг 1. Подписать CAB сертификатом EV (делает держатель EV-сертификата)
----------------------------------------------------------------------
Шаблон команды (signtool из Windows Kits 10; подставьте имя субъекта или отпечаток):

    signtool sign /s MY /n "Company Name" /fd sha256 ^
        /tr http://timestamp.digicert.com /td sha256 /v "ZT9612-WPA2E-attestation.cab"

или через скрипт репозитория (он же проверит подпись):

    powershell -ExecutionPolicy Bypass -File tools\sign_cab_ev.ps1 ^
        -Cab dist-release\ZT9612-WPA2E-attestation.cab -CertSubject "Company Name"

    powershell -ExecutionPolicy Bypass -File tools\sign_cab_ev.ps1 ^
        -Cab dist-release\ZT9612-WPA2E-attestation.cab -CertThumbprint <hex>

Проверка: `signtool verify /pa /v ZT9612-WPA2E-attestation.cab` — код 0.

Шаг 2. Отправить в Microsoft
----------------------------
1. Войти в Partner Center -> Hardware Dev Center (нужен аккаунт Hardware Developer
   Program; к аккаунту привязан EV-сертификат).
2. "Submit new hardware" (Подать новое оборудование).
3. Указать продукт (product name), выбрать тип пакета "Windows 10/11 driver" /
   "Packages and signing properties".
4. Загрузить подписанный `ZT9612-WPA2E-attestation.cab`.
5. Опции тестовой подписи (test signing) НЕ отмечать; "Device signing" /
   "Attestation signing" — оставить как есть по требованиям портала.
6. Submit. Дождаться проверки, скачать подписанный пакет (в нём будут наши .sys/.inf,
   новый .cat от Microsoft и подписи Microsoft).
   Аттестационно подписанные драйверы НЕ публикуются в Windows Update для розницы.

Что сделает Microsoft
----------------------
- добавит встроенную подпись SHA-2 (Microsoft) в бинарники;
- перезапишет вендорские/наши встроенные подписи в бинарниках;
- создаст и подпишет НОВЫЙ каталог (SHA-256) вместо нашего, обновит CatalogFile в INF.

Как проверить результат (после получения подписанного пакета)
-------------------------------------------------------------
    signtool verify /pa /ph /v /d usbwifi_ndis650.sys
    signtool verify /pa /v usbwifi_ndis650_patched.cat

Ожидаемо: у .sys и .cat подпись Microsoft, цепочка до Microsoft Root; sha256 файла .sys
изменится (подпись встроена в PE) — это нормально. Наш установщик
Install-ZT9612-WPA2E.ps1 сам увидит `Get-AuthenticodeSignature files\<CatalogFile>` =
Valid + Subject с "Microsoft" и включит доверенный режим (без bcdedit, без сертификатов,
без тестового режима, без жёсткой проверки sha256 .sys).

Контрольные суммы исходных (чистых) файлов пакета
-------------------------------------------------
sys : e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d  (1091048 Б)
inf : eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9  (6717 Б)
cat : 21b532d312f572936330c693573553de3bce0dcecf2c04f93279de6d31eefd42  (716 Б, makecat, без подписи; у подписанного Microsoft будет другой)

Ссылки
------
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation
- https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs
- Полный разбор (почему нельзя взять подпись вендора, риски PDB, альтернативы, право):
  docs/02-podpis-MS-attestation.md
