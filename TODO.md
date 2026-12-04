# TODO

Дальнейшие шаги для сервера DLMS/COSEM (крейт `server`).

## Ближайшие шаги

- [ ] **NVM-бэкенд для `Persistent`.** Трейт `Nvm` (`load`/`save`/`commit`) уже
      есть; нужны dirty-трекинг, `flush()`/фоновая задача (`put` → `save`
      батчем → один `commit`), загрузка `Persistent` на старте и восстановление
      из заводского дефолта.
- [ ] **NVM для ключей.** `SecurityKeys` (`KEK`/`GUEK`/`GBEK`/`GAK`) сейчас
      RAM-only: persist после успешного `key_transfer`, restore на старте через
      `set_security_keys`. Решить: один набор на устройство или на каждый
      Security setup.
- [ ] **Батчинг invocation counters.** Писать `server_glo_ic`/`client_glo_ic`
      в NVM окном вперёд (commit каждые N) — ради ресурса flash.
- [ ] **Асинхронный NVM.** `load`/`save`/`commit` → `async fn` (Tokio на desktop,
      Embassy на embedded).

## Безопасность и корректность

- [ ] **CSPRNG для HLS StoC.** Сейчас xorshift32 с публичным seed; нужен hardware
      entropy через `set_entropy` (Green Book 9.2.3.5).
- [ ] **Зануление plaintext в `rx`** после обработки ciphering-APDU
      (`clear_rx` сбрасывает только `pos`).
- [ ] **Кросс-AA SET во время блочной передачи.** Пул `Pools::blocks` общий;
      проверять дескрипторы всех активных передач, а не только своей AA.
- [ ] **`security_activate`** (Security setup method 1) и `security_policy`
      как `Persistent` вместо `Static(0)`.
- [ ] **General signing** — `digitally-signed InitiateRequest` (бит 4); политика
      должна fail-closed.
- [ ] **Конкурентный HLS.** HLS-состояние теперь в общем пуле `Pools::hls`
      (индекс — `Settings::hls_slot`, глубина `H` на устройство), поэтому зависший
      handshake не блокирует другие соединения. Но GMAC/ECDSA без dedicated key
      упирается в глобальный `guek_owner`: для двух одновременных HLS нужны
      per-client IC (или dedicated key на каждую AA).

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

- [ ] **Conformance по `Settings.client_sap`.** Сейчас
      `LogicalDevice::supported_conformance()` одинакова для всех ассоциаций
      (свойство сборки). Нужно сделать её зависимой от уровня клиента
      (`client_sap`: public/reader/configurator) — принимать `client_sap`/`&Settings`
      и использовать в пересечении с `req.proposed_conformance` в `process_aarq`.
- [ ] **GBT как optional `gbt` feature** (низкий приоритет). План — в TODO у
      `LogicalDevice::supported_conformance()` (`server/src/lib.rs`): блок в `rx`/`tx`,
      `GBT_MAX_APDU`, сначала исходящие GET; ciphering — потоковый GCM или GBT
      только на нешифрованных AA.
- [ ] **AES-256 (suite 2), compression, AES-256 dedicated key.**
- [ ] **ECDSA + ciphering (mechanism 7)** — AARE без `glo-initiateResponse`.
- [ ] **Conformance-биты 12/13/14/21** — после реализации SET/ACTION datablock,
      multiple references, selective access.
