# TODO

Дальнейшие шаги для сервера DLMS/COSEM (крейт `server`).

## Ближайшие шаги

- [x] **NVM-бэкенд для `Persistent`.** `set_nvm_persistent(nvm, offset, slot_len)` +
      `load_persistent`/`flush_persistent(scratch)`: запись фиксированным
      слотом `magic|len|crc32|payload`, dirty-битмап по RAM-слотам, батч
      `save` → один `commit`. Пустой/битый (CRC) записи оставляют заводской
      дефолт. Подключено в `tcp-pc-server` (`cosem-attrs.bin`, flush после
      каждого запроса и на Ctrl-C).
- [x] **NVM для ключей.** `SecurityKeys` (`KEK`/`GUEK`/`GBEK`/`GAK`) персистятся
      per-slot (`set_nvm_keys` + `save/load_security_keys`); IC — per-slot
      (`offset + i*NVM_IC_LEN`).
- [x] **Батчинг invocation counters.** Forward window (`SERVER_IC_RESERVE_WINDOW`)
      пишет hot-регион ~раз в 1024 кадра; резерв durable до использования IV,
      иначе fail-closed. Клиентский IC — bounded replay window; точные значения
      пишет `persist_invocation_counters()` на shutdown.
- [ ] **Асинхронный NVM.** `load`/`save`/`commit` → `async fn` (Tokio на desktop,
      Embassy на embedded).
- [x] **PC-бэкенды (feature).** `pc-fast` (по умолчанию): RAM-образ, `commit`
      пишет только изменённые страницы 4 КиБ. `pc-nor`: эмулятор W25Q16JL
      (2 МиБ, сектор 4 КиБ, program 1→0, wear) — **A/B-снимок** всего региона
      (сохраняет холодные ключи). Выбор: `--features pc-fast` /
      `--no-default-features --features "pc-nor tx-buf-120"`.
- [x] **Политика flush в демо.** `NVM_FLUSH=request` (по умолчанию): `commit`
      до ответа; при ошибке `Set/Action-Response` → `temporary-failure`.
      `NVM_FLUSH=batch`: батч по `NVM_FLUSH_EVERY` запросам + фоновый
      `NVM_FLUSH_MS` + flush при закрытии соединения. Финал — на Ctrl-C.
- [ ] **(подумать) compile-time feature `nvm-flush-batch`.** Сейчас политика
      flush — runtime (env). Можно добавить feature, меняющий только
      `FlushConfig::default()` на `Batch` (env остаётся override). Не делаем
      пока: один бинарник удобнее и env покрывает оба режима.
- [x] **Масштабирование `Persistent` под ~200 слотов.** Dirty-битмап
      `[u64; 4]` (256 бит) вместо `u64`; индексы `>= 256` по-прежнему дают
      полную перезапись (fail-safe). Тест `persistent_dirty_bitmap_tracks_many_slots`.
- [ ] **(низкий приоритет) ProfileGeneric.buffer.** Отдельный append-log на
      профиль (не через `Persistent`): фикс. слот/кольцо, `entries_in_use`
      из `seq`, чтение по требованию (block transfer); плюс PC-эмуляция
      (`RecordLog`).

## Безопасность и корректность

- [x] **CSPRNG для HLS StoC.** Случайность вынесена из `LogicalDevice`:
      `pub type Rng = fn(&mut [u8]) -> bool` + `Pools::set_rng` (общий источник
      на физическое устройство, Green Book 9.2.3.5). `StoC` GMAC/ECDSA берётся
      только оттуда; при отсутствии источника или его ошибке HLS-AARQ
      отклоняется `rejected-transient` (fail-closed). PC-пример — `getrandom`,
      embedded — аппаратный ИГСЧ (BSP-функция с тем же контрактом).
- [x] **Зануление plaintext в `rx`.** Фича `wipe-rx` (по умолчанию выключена):
      `Session::clear_rx` зануляет `rx[..pos]` volatile-записью
      (`secure_wipe`) перед сбросом `pos`; `Drop for Session` — safety net для
      error-путей. Покрывает расшифрованный plaintext ciphering-APDU и LLS-секреты.
- [x] **Зануление временных секретов.** `server/src/wipe.rs::secure_wipe`
      (`write_volatile` + `compiler_fence`, `#[inline(never)]`) применяется к
      `SecurityKeys`/`HlsChallenge`/`HlsHandshake`/`DedicatedKey`, при освобождении
      слотов `DedicatedPool`/`HlsPool`, к round keys `Aes128` (`impl Drop`), к
      временным буферам `key_transfer` и локальным `stoc` в `open_service`.
      `change_HLS_secret` пишет сразу в слот атрибута — секрет под `wipe-rx`.
- [x] **Кросс-AA SET во время блочной передачи.** `process_set` проверяет
      дескриптор по всем ячейкам общего пула `Pools::blocks` (`BlockPool::is_in_flight`),
      а не только по своей AA: `temporary-failure` для SET из любой ассоциации
      устройства.
- [x] **`security_activate`** (Security setup method 1) и `security_policy`
      как `Persistent`. `security_policy` — RAM-слот 1 (`AttrKind::Persistent(1)`,
      инициализируется в `init_mutable_defaults`), read-only для SET; метод
      `security_activate` (configurator, аутентифицированный) усиливает политику:
      `new ⊇ current`, биты 0/1 = 0, иначе `read-write-denied`/`type-unmatched`.
      Изменение помечается dirty и персистится обычным flush; применяется к
      следующему AARQ (`check_initiate_protection`).
- [x] **Политика защиты для всех APDU.** `process_protected` проверяет `SC`
      входящего кадра против `security_policy` (биты 2/3 — `A=1`/`E=1`; бит 4 —
      fail-closed, подпись не поддержана); открытые xDLMS APDU отклоняются, если
      политика требует любую защиту (биты 2–7); ответ усиливается битами 5/6.
      Меньшая защита → `exception-response` (`service-not-allowed` /
      `deciphering-error`).
- [x] **Per-object защита для Association LN ver.1.** В ver.1 единственная
      «защитная» градация — `access_mode` 4–6 (`Authenticated*`), т.е. Table 35
      бит 2; она уже выражается enum'ом и проверяется через `can_read`/`can_write`/
      `can_call(authenticated)`. Биты encryption/signing — только ver.3, поэтому
      `Access` намеренно остаётся `[T; COUNT]` без дополнительного поля
      (анонс и проверка совпадают).
- [ ] **Association LN ver.3 (`access_rights` bit-string).** Отдельный модуль/файл,
      выбираемый cargo-feature (одновременно живёт только одна версия). Кодирование
      `object_list`/`access_rights` битовой строкой по Table 35, чтобы биты защиты
      были *видны* клиенту, а не только проверялись на сервере. Тогда `Access`
      станет честной проекцией для анонса. Для ver.1 текущая модель — финальная.
- [ ] **General signing** — `digitally-signed InitiateRequest` (бит 4); политика
      должна fail-closed.
- [ ] **Конкурентный HLS (опционально).** HLS-состояние теперь в общем пуле
      `Pools::hls` (индекс — `Settings::hls_slot`, глубина `H` на устройство),
      поэтому зависший handshake не блокирует другие соединения. Но GMAC/ECDSA
      без dedicated key упирается в `guek_owner`: одновременно GUEK одного
      Security setup может использовать только одна AA. Каналы `b` в
      `0-b-43-1-e-255` — не решение (они алиасы того же setup по `e`); нужны
      per-AA dedicated key или осознанное ограничение «один GUEK-владелец на setup».

## Несколько серверов на одном входе (фазы 2–3)

- [x] **Фаза 1: общие пулы.** `Pools<D, BT, H>` (`DedicatedPool`/`BlockPool`/
      `HlsPool`) вынесены из `LogicalDevice<N>`, передаются в `process_request`,
      `handle_get`/`handle_get_next`, `on_disconnect_session`. `server_sap` —
      обязательный параметр конструктора.
- [x] **Фаза 2: привязка соединения (B2).** `TransportRef::Unbound`,
      `Session::server_sap` (+ `NO_SERVER_SAP`), `LogicalDevice::attach(session, dest, client)`;
      маршрутизация по `destination wPort` первого WPDU. `on_connect` остался
      сахаром (unbound + attach к своему SAP).
- [x] **Фаза 3: `Dispatcher`.** Новый тип в крейте `server`
      (`server/src/dispatcher.rs`, `pub use dispatcher::Dispatcher`): общий
      вход + несколько `LogicalDevice` + один `Pools`; `bind_and_process` (маршрутизация
      по `destination wPort` + `attach`), `process`, `close` (освобождает слоты и
      отвязывает сессию). Дубли `server_sap` — `Error::DuplicateServerSap`.
      `tcp-pc-server` переведён на `Dispatcher` (пока один сервер).
- [ ] **TODO(hdlc): несколько серверов на одной шине** — нужна таблица сессий
      по адресу кадра; привязка по первому кадру = один сервер на optical-порт.
- [ ] **TODO(view): `PoolsView<'_>`** из трёх `&mut [Option<T>]` вместо трёх
      const-параметров — уберёт cfg-заглушку `H`.

## Протокол / фичи

- [x] **Derived per-AA conformance.** `offered_conformance_table(attrs, methods)`
      (const fn) вычисляет `get`/`set`/`action` по фактическому `Access`/`MethodAccess`
      для `(client_sap × authenticated)`; таблица `Conformances` хранится в
      `LogicalDevice`, а `offered_conformance(&Conformances, &Settings)` применяет её
      плюс ciphering-гейт `general_protection`. Следствие: уровень без write-access
      не получает `set` в согласованном блоке (и dispatch его отклоняет), без методов
      — не получает `action`.
- [ ] **GBT как optional `gbt` feature** (низкий приоритет). План — в TODO у
      `SERVER_CONFORMANCE`/`offered_conformance` (`server/src/lib.rs`): блок в `rx`/`tx`,
      `GBT_MAX_APDU`, сначала исходящие GET; ciphering — потоковый GCM или GBT
      только на нешифрованных AA.
- [ ] **(низкий приоритет) Server-originated / unsolicited services.** Сейчас сервер
      отвечает только на клиентские запросы; для push нужны исходящие APDU:
      - **EventNotification** (GB 9.3.11, 9.4.6.8): `event-notification-request` = `0xC2`
        (`glo` 0xCA / `ded` 0xD2), unconfirmed, без `Invoke_Id`,
        `{ time?, cosem-attribute-descriptor, attribute-value }`. Допустим **вне AA (IDLE)**:
        тогда с `Application_Addresses` (по умолчанию Management LD ↔ Management AP);
        внутри AA — без адресов. Для HDLC/PLC-профилей — pending-кадр +
        `TriggerEventNotificationSending` (9.3.12); в TCP/UDP не нужен. Длинные значения —
        через GBT. Нужен исходящий путь отправки вне обработки запроса.
      - **DataNotification** (GB 9.3.10, 9.4.6.7): `data-notification`/`-confirm`
        (`[15]`/`[16]`), `Long_Invoke_Id`, confirmed или unconfirmed, тело — push-данные
        (Push setup). **Требует установленной AA** (в IDLE не используется) — в отличие от
        EventNotification.
- [ ] **AES-256 (suite 2), compression, AES-256 dedicated key.**
- [ ] **ECDSA + ciphering (mechanism 7)** — AARE без `glo-initiateResponse`.
- [ ] **Conformance-биты 12/13/14/21** — после реализации SET/ACTION datablock,
      multiple references, selective access.
