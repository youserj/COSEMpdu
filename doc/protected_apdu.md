# Защищённые (ciphered) xDLMS APDU

Реализация обработки защищённых APDU на сервере: **service-specific glo/ded-ciphering**
и **general-glo- / general-ded-ciphering** с использованием AES-GCM. Ссылки: Green Book Ed.10
§9.2.7.2.4 (структуры и AAD), §9.5 (теги), §9.2.3.3.7 (AES-GCM, IV, IC),
§9.2.7.2.4.2 Table 37 (Security Control byte), Table 38 (Plaintext / AAD).

Криптопримитивы — собственные, без внешних крейтов (`server/src/crypto.rs`).
Поддерживается только **security suite 0** (AES-128); компрессия и broadcast
(key-set) не поддерживаются — такие APDU отбрасываются.

## Теги APDU (§9.5)

| APDU | Tag | Направление |
|---|---|---|
| `glo-get-request` / `glo-set-request` / `glo-action-request` | `0xC8` / `0xC9` / `0xCB` | клиент → сервер |
| `glo-get-response` / `glo-set-response` / `glo-action-response` | `0xCC` / `0xCD` / `0xCF` | сервер → клиент |
| `general-glo-ciphering` | `0xDB` | оба |
| `ded-get-request` / `ded-set-request` / `ded-action-request` | `0xD0` / `0xD1` / `0xD3` | клиент → сервер |
| `ded-get-response` / `ded-set-response` / `ded-action-response` | `0xD4` / `0xD5` / `0xD7` | сервер → клиент |
| `general-ded-ciphering` | `0xDC` | оба |

Внимание: `0x21/0x22/0x23` — это **service-specific glo для initiate**
(`glo-initiateRequest [33]` и соседние), они не используются для GET/SET/ACTION.

## Формат (Figure 82 / 83)

Service-specific glo (`<tag><len(ciphered)>…`):

```
<tag> <len> SC IC[4] <payload> [T(12)]
```

`general-glo-ciphering` — `SEQUENCE { system-title, ciphered-content }`
(без внешнего length, т.к. IMPLICIT):

```
0xDB <len(sysT)=8><sysT[8]> <len(ciphered)> SC IC[4] <payload> [T(12)]
```

`system-title` в заголовке — системный заголовок **отправителя** (используется
для IV).

## Dedicated-key ciphering

`ded-*` / `general-ded-ciphering` отличаются от glo только источником **EK**:

- EK = **dedicated key** (`Settings::dedicated_key`, AES-128); клиент передаёт его
  в AARQ (`InitiateRequest.dedicated-key`), причём сам InitiateRequest защищён
  **GUEK** (поэтому при dedicated key он обязан быть auth+enc — см. правило ниже);
- AK = **GAK** (глобальный authentication key) — как и для glo;
- SC `key_set` для ded всегда 0 (broadcast нет);
- `ded-initiate*` (`[65]/[72]`) — initiate под dedicated ключом (для release/RLRQ),
  в AARQ не используется (ключ ещё неизвестен серверу).

Если пришёл `ded-*` / `general-ded-ciphering`, а dedicated key отсутствует или не
AES-128 — кадр отбрасывается.

## Security Control byte (Table 37)

| Бит | Значение |
|---|---|
| 7 | Compression |
| 6 | Key_Set (0 = unicast, 1 = broadcast) |
| 5 | **E** — шифрование |
| 4 | **A** — аутентификация |
| 3..0 | Security_Suite_Id |

SG = `SC ‖ IC` (5 байт). `SC = compression<<7 | key_set<<6 | E<<5 | A<<4 | suite`.

## Защита (Table 38) и криптопримитивы

`EK = GUEK`, `AK = GAK`, `IV = Sys-T отправителя ‖ IC` (12 байт).

| A | E | Plaintext `P` | AAD `A` | Примитив |
|---|---|---|---|---|
| 0 | 0 | — (нет защиты) | — | — |
| 1 | 0 | `P` = открытый APDU | `SC‖AK‖P` | `gmac_concat` (GMAC по конкатенации) |
| 0 | 1 | `P` | — | `gcm_ctr_in_place` (AES-CTR) |
| 1 | 1 | `C = AES-CTR(P)` | `SC‖AK` | `gcm_encrypt_in_place` / `gcm_decrypt_in_place` |

Важно: для **A=1, E=0** AAD = `SC‖AK‖P` — это `SC‖AK` (17 байт) **склеенное**
с `P` как единый битстринг без выравнивания на границе блоков; поэтому
`gmac_concat` хэширует `prefix‖data` потоком, а не два независимых куска
(`gmac_trunc`/`ghash` выравнивают каждый аргумент по 16 байт).

## IV и Invocation Counter (§9.2.3.3.7.3)

- `IV` = 8 байт системного заголовка отправителя ‖ 4 байта IC.
- Для записей (клиент→сервер) — Sys-T клиента; для ответов — Sys-T сервера
  (как и в HLS GMAC, Table 43: каждая сторона использует свой Sys-T).
- Входящий IC проверяется по правилу §9.2.3.3.7.3: **отдельный счётчик на каждый
  ключ EK**.
  - GUEK (`glo-*` / `general-glo-*`): пара `SecuritySetupState::glo_client_ic` (lowest
    acceptable) / `glo_server_ic` (исходящий), монотонна сквозь AA; слот setup
    выбирается по `security_setup_reference` (attr 9) текущей AA. Тот же
    входящий счётчик проверяется и для `glo-initiateRequest` в AARQ.
  - dedicated key (`ded-*` / `general-ded-*`): пара `Settings::client_ded_ic` /
    `Settings::server_ded_ic` — dedicated key это session key на AA (GB 3.2.62),
    счётчики живут в `Settings` и стартуют с 0 при установлении нового ключа.
    По Blue Book 6.2.36 такие счётчики — Data-объекты `0-b-43-1-e-255`
    (“Invocation counter”, ранее “Frame counter”); стандартный объект хранит IC из
    IV, **пришедшего от клиента**, проектный — исходящий счётчик сервера.
    Наш сервер ведёт счётчик **per-key** (GB 9.2.3.3.7.3), а не per-channel:
    любой `b` в `0-b-43-1-e-255` резолвится по `e` в тот же setup-слот, поэтому
    дополнительные каналы не добавляют состояния (это просто алиасы OBIS).
    Пара GUEK персистится.
- При `IC < lowest acceptable` или ошибке расшифровки сервер отвечает по Table 89
  (`exception-response`: `service-not-allowed` + `invocation-counter-error(lowest)` /
  `deciphering-error`), а не молчит.
- Исходящий IC: GUEK — `SecuritySetupState::glo_server_ic`; dedicated — `Settings::server_ded_ic`.

### NVM

Ключи Security setup и пара GUEK сохраняются через `server::Nvm` в **двух
независимых регионах** (hot IC / cold keys):
- `LogicalDevice::set_nvm_ic(nvm, ic_offset)` (hot: счётчики) +
  `set_nvm_keys(nvm, key_offset)` (cold: ключи); при старте
  `set_security_keys` (RAM-дефолты) → `set_nvm_ic`/`set_nvm_keys` →
  `load_security_keys()` → `load_invocation_counters()`;
- ключи — 68 байт (`magic "KEY1"` + `KEK`+`GUEK`+`GBEK`+`GAK`, 16 Б каждый) на слот:
  адрес `key_offset + slot*NVM_KEY_LEN`; пишутся после `key_transfer`/
  `set_security_keys` (best effort);
- IC — 12 байт (`magic "KIC1"` + `glo_server_reserved` (high-water mark) +
  `glo_client_ic`, BE) на слот: адрес `ic_offset + slot*NVM_IC_LEN`.
  `server_glo_ic` резервируется вперёд на `SERVER_IC_RESERVE_WINDOW` (1024),
  поэтому hot-регион пишется ~раз в 1024 кадра; резерв durable до использования
  IV (иначе fail-closed). Клиентский IC — bounded replay window ≤ окна; точные
  значения пишет `persist_invocation_counters()` на shutdown.
- порядок записи при смене ключа: сначала ключи, затем IC; с `commit()`;
- демо `tcp-pc-server` — два файла: `NVM_IC_PATH` (`cosem-ic.bin`) и
  `NVM_KEYS_PATH` (`cosem-keys.bin`), `NVM_PATH=none` — отключить; фичи
  `pc-fast` (in-RAM, дефолт) / `pc-nor` (эмулятор NOR). Объект `0.0.43.1.1.255`
  (IC от клиента; в дефолтном каталоге под `hls-gmac`) читается как
  `double-long-unsigned`.

> Счётчики dedicated key не персистятся — умирают вместе с AA;
> счётчики — на Security setup (слот), а не на пару (EK, Sys-T клиента) —
> конкурентные ciphered-клиенты одного setup пока не поддерживаются (как и единый HLS scratch).

## Ассоциация (AARQ/AARE)

При `LN_WITH_CIPHERING` (`application-context ... 08 01 03`) user-information уже
защищён:

- AARQ `user-information` = `glo-initiateRequest` (`0x21`): `<tag><len> SC IC[4] <cipher> [T]`;
- AARE `user-information` = `glo-initiateResponse` (`0x28`), защищённый так же
  (зеркалит A/E/suite запроса, свежий IC, Sys-T сервера).

Реализация:
- `LogicalDevice::decipher_initiate_request` — расшифровка в AARQ (EK=GUEK, IV = Sys-T
  клиента ‖ IC); IC сверяется с `glo_client_ic` (тот же счётчик GUEK, §9.2.3.3.7.3),
  поэтому повтор `glo-initiateRequest` с прежним IC = отказ AARQ; затем парсится
  обычный `InitiateRequest`;
- `LogicalDevice::build_aare_user_information` — сборка user-information: обычный
  `InitiateResponse` (`0x08`) или защищённый `glo-initiateResponse` (`0x28`);
- `UserInformation::Raw` — вставка уже закодированных байт в AARE.

Тест: `process_request_handles_ciphered_aarq` (AARQ `0x21` E=1/A=0 → AARE `0x28`),
`process_request_accepts_real_ciphered_aarq` (реальные байты GXDLMSDirector),
`process_request_rejects_real_aarq_with_unauthenticated_dedicated_key` (реальный
AARQ с `dedicated_key` внутри шифртекста при `SC=0x20` → отказ),
`process_request_accepts_real_aarq_with_authenticated_dedicated_key` (тот же
ключ при `SC=0x30` → принят),
`process_request_enforces_initiate_protection`,
`process_request_rejects_ciphering_without_security_setup`.

### Шифрование требует Security setup

`LN_WITH_CIPHERING` на ассоциации без разрешимого `security_setup_reference`
(attr 9, например дефолтная public-ассоциация) отклоняется: у такой AA нет
security-контекста (Green Book 4.5.5, Blue Book 6.2.36 — каждый AA ссылается
на свой Security setup). Ответ — AARE `rejected-permanent` +
`acse-service-user: application-context-name-not-supported`.

### Правила защиты InitiateRequest (Green Book 9.1.4.4)

Сервер (`LogicalDevice::check_initiate_protection`) отклоняет AARQ, если:
1. в `InitiateRequest` присутствует **`dedicated_key`**, а InitiateRequest не
   защищён **одновременно** authenticated и encrypted (`A=1` и `E=1`).
   Green Book 9.1.4.4: «When the dedicated key is present, the xDLMS
   InitiateRequest APDU shall be authenticated and encrypted using the AES-GCM-128
   / 256 algorithm, the global unicast encryption key and – if in use – the
   authentication key»; Annex 12.2 кодирует его как `SC-AE = 0x30`. Нарушение =
   отказ (AARE `rejected-permanent` + `authentication-failure`), даже если клиент
   прислал только шифрование (`SC=0x20`);
2. `security_policy` (Table 34) требует `authenticated request` (бит 2) или
   `encrypted request` (бит 3), а InitiateRequest пришёл с меньшей защитой.

Политика берётся из `security_policy` (attr 2) того же Security setup; `0` = без
требований. Атрибут теперь `Persistent` (RAM-слот 1), меняется только методом
`security_activate` (BB 4.4.7; только усиление).
При нарушении — AARE `rejected-permanent` + `acse-service-user: authentication-failure`.

Бит 4 (`digitally signed request`) пока не поддержан: при требовании политики
AARQ отклоняется (**fail-closed**), а не принимается без подписи.

### Политика для всех xDLMS APDU (Green Book 9.2.2.4, 9.2.7.2.2)

Требование к защите = `max(security_policy, access rights)`. Сервер применяет к
каждому входящему APDU:

- **Защищённый APDU** (`process_protected`): после разбора `SC` проверяет минимум
  политики — `authenticated request` (бит 2) требует `A=1`, `encrypted request`
  (бит 3) — `E=1`, `digitally signed request` (бит 4) — fail-closed (не поддержано).
  Меньшая защита → `exception-response` (`service-not-allowed` /
  `deciphering-error`).
- **Открытый (plain) APDU**: если политика требует хоть какую-то защиту
  (биты 2–7), запрос отклоняется тем же exception — клиент должен использовать
  `glo-`/`general-*-ciphering`.
- **Ответ**: `A/E` зеркалит запрос, но **усиливается** минимумом политики для
  ответа (биты 5/6). `digitally signed response` (бит 7) не поддержан → fail-closed.

Директива «больше защиты всегда допустимо, меньше — отклоняется». Биты защиты
в `access_rights` (Table 35) пока не смоделированы (`Access` — только read/write);
при их добавлении проверка внутри `process_get/set/action` должна OR-ить их в этот
минимум (TODO в `dispatch`).

## Защищённое освобождение (RLRQ/RLRE)

Green Book 9.3.3, 9.4.5.2. Для AA с шифрованием COSEM-RELEASE можно защитить:
клиент кладёт в `user-information` RLRQ `glo-initiateRequest` (`0x21`), защищённый
так же, как в AARQ (EK=GUEK, IV = Sys-T клиента ‖ IC, SC зеркалит A/E/suite).
Тогда сервер **обязан** вернуть в `user-information` RLRE `glo-initiateResponse`
(`0x28`) — тот же согласованный xDLMS context, что в AARE, с свежим серверным IC
и server system title.

Реализация: `LogicalDevice::release_user_information` (в `release_service.rs`) —
возвращает `ReleaseUi::{Plain, Ciphered(len), Discard}`:
- `user-information` нет → `Plain` (RLRE без `user-information`);
- `user-information` есть, но AA **не** ciphered → `Discard` (по 9.3.3
  `Proposed_xDLMS_Context` допустим только для ciphered AA);
- `user-information` есть и расшифровывается → `Ciphered` (RLRE зеркалит
  `glo-initiateResponse`);
- `user-information` есть, но не расшифровывается (или не `InitiateRequest`
  `0x01`) → `Discard`:
  RLRQ **молча отбросить**, AA остаётся `Associated`. Отправка plain RLRE в этом
  случае запрещена: это подтвердило бы release без аутентификации (DoS-защита).

Тесты: `process_request_confirms_secured_release`,
`process_request_discards_unverifiable_secured_release`.

## Поток обработки (`LogicalDevice::process_protected`)

1. `dispatch` распознаёт теги `0xC8/0xC9/0xCB/0xDB` в состоянии `Associated`.
2. Разбирается обрамление (`parse_protected_framing`) и security header.
3. Проверяется `IC` выбранного ключа (§9.2.3.3.7.3), затем проверка/расшифровка
   **на месте** (`rx: &mut [u8]` — экономия RAM, без scratch-буфера).
   Счётчик привязан к EK, не к AA: `glo_client_ic` для GUEK продолжается между AA
   (клиент, рестартующий IC с 0, non-conformant — AARQ будет отклонён по проверке IC),
   а `Settings::client_ded_ic`/`Settings::server_ded_ic` стартуют с 0 при новом
   dedicated key.
4. Внутренний APDU диспетчеризуется обычным путём (`dispatch` рекурсивно):
   ответ пишется в `tx` сразу после транспортного заголовка.
5. Ответ оборачивается: тег ответа (`0xCC/0xCD/0xCF` или `0xDB`), свежий `IC`,
   `SC` зеркалит A/E/suite запроса, полезная нагрузка шифруется/подписывается.
   Если обёртка не помещается в `TX_BUF` — APDU отбрасывается (`None`).

## Ограничения и TODO

- Расшифровка идёт **на месте** в `rx`. С фичей `wipe-rx` (по умолчанию
  выключена) `Session::clear_rx` зануляет `rx[..pos]` volatile-записью до
  сброса курсора, а `Drop for Session` добивает неочищенные байты на
  error-путях — plaintext не остаётся в RAM. Без фичи — намеренно не зануляем
  (CPU-затраты).
- Временные секреты (round keys AES, `SecurityKeys`/`HlsChallenge`/
  `HlsHandshake`/`DedicatedKey`, буферы `key_transfer`, локальный `stoc`)
  зануляются через `server/src/wipe.rs::secure_wipe`
  (`write_volatile` + `compiler_fence`, `#[inline(never)]`): при освобождении
  слотов пулов, в `Drop` для `Aes128` и на error-путях. См. `doc/server.md`.
- Только suite 0 (AES-128); suite 2 (AES-256) и compression — не реализованы.
- Dedicated-key ciphering (`ded-*`, `general-ded-ciphering`) — реализовано для
  AES-128 dedicated key (EK = dedicated, AK = GAK); AES-256 — нет.
- Ciphered AARQ/AARE (`glo-initiateRequest 0x21` / `glo-initiateResponse 0x28`)
  реализован для GMAC (механизм 5).
- **ECDSA + ciphering** (механизм 7 при `LN_WITH_CIPHERING`) не связан: AARE
  будет без `glo-initiateResponse` (см. TODO в `start_hls_handshake`).
- Полная end-to-end проверка с реальным клиентом (GMAC pass 3/4 + защищённые
  GET/SET/ACTION) зависит от настройки клиента: `LN with ciphering` + security
  policy authenticated/encrypted.
- Interop-нюанс: IV ответа строится на Sys-T **сервера** (по §9.2.3.3.7.3 и
  аналогии с HLS GMAC). Если реальный клиент ожидает Sys-T клиента в обе стороны,
  это место придётся скорректировать.
- **Размер TX-буфера**: ciphered AARE (`LN_WITH_CIPHERING`) ≈ 95 байт. Демо
  `tcp-pc-server` использует маленький `TX_BUF = 120` (фича `tx-buf-120`, под APDU
  112 байт) — AARE влезает, крупные ответы идут через datablock. Меньше ~103 байт
  (напр. 100) — AARE не помещается (в debug срабатывает `debug_assert`, в release
  кадр отбрасывается). `--no-default-features` — полноразмерный TX.
- **Service-specific block transfer + ciphering**: overhead защиты теперь резервируется в `LogicalDevice::tx_available`
  (29 B worst-case для glo/general-glo), поэтому datablock подбирается так, чтобы
  защищённый ответ поместился в `TX_BUF`. Резерв консервативный (при E=1/A=0 реальный
  overhead меньше), блоки просто чуть меньше — нужно больше обменов.

## Тесты

`server/src/crypto.rs`:
- `gcm_encrypt_nist_tc2` — NIST SP 800-38D TC2 (CTR + тег);
- `gcm_protection_roundtrip` — encrypt/decrypt in-place, `gmac_concat`, tamper.

`server/src/lib.rs` (`mod wrapper_tests`):
- `process_request_handles_protected_glo_get_auth_only` — A=1,E=0 + replay →
  `invocation-counter-error`;
- `process_request_handles_protected_glo_get_encrypted` — A=1,E=1;
- `process_request_handles_general_glo_ciphering` — `0xDB`;
- `process_request_answers_tampered_protected` — испорченный тег → `deciphering-error`;
- `process_request_answers_ded_without_key` — `ded-*` без ключа → `deciphering-error`;
- `client_invocation_counter_is_monotonic_across_associations` — IC GUEK продолжается
  сквозь AA (IC=0→1, 2→3), повтор IC → `invocation-counter-error`, повтор AARQ IC=0
  отклоняется;
- `process_request_accepts_real_aarq_with_authenticated_dedicated_key` — счётчик
  dedicated key после AARQ стартует с 0 независимо от GUEK.
