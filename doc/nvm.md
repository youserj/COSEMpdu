# Энергонезависимая память (NVM) сервера

Сервер не знает носитель: всё общение идёт через трейт `server::Nvm`
(`load`/`save`/`commit`). `LogicalDevice` держит **два независимых региона**,
подключаемых разными backend'ами:

| Регион | Что | Частота записи | API |
|---|---|---|---|
| **hot** | GUEK invocation counters | редко (окно) | `set_nvm_ic(nvm, offset)` |
| **cold** | ключи Security setup (`KEK`/`GUEK`/`GBEK`/`GAK`) | провижининг / `key_transfer` | `set_nvm_keys(nvm, offset)` |
| **attrs** | значения `Persistent`-атрибутов | SET, батчем на `flush` | `set_nvm_persistent(nvm, offset, slot_len)` |

Разделение нужно, чтобы частая перезапись IC не изнашивала сектор с ключами и
не разделяла с ним окно энергонезависимости.

Стратегии записи именно горячего региона (in-place, forward window, ring, A/B,
batching, wear leveling, hardware counter) разобраны отдельно —
[`hot_nvm.md`](hot_nvm.md).

## Форматы записей

- IC (12 Б): `"KIC1"` + `glo_server_reserved` (u32 BE) + `glo_client_ic` (u32 BE);
  на слот: `ic_offset + slot * NVM_IC_LEN`.
- Ключи (68 Б): `"KEY1"` + `KEK` + `GUEK` + `GBEK` + `GAK` (по 16 Б);
  на слот: `key_offset + slot * NVM_KEY_LEN`.
- Атрибуты (`slot_len` Б, фиксированный шаг): `"ATR1"` + длина payload
  (u16 BE) + CRC-32 payload (u32 BE) + A-XDR значения (до `slot_len - 10`).
  Хвост — нули. На RAM-слот: `attr_offset + slot * slot_len`. Битый CRC/
  неверный magic/размер — запись игнорируется, остаётся заводской дефолт.

## Forward window для hot IC

`server_glo_ic` выбирает сам сервер, поэтому его можно **резервировать вперёд**:
на каждой записи сохраняется `next + SERVER_IC_RESERVE_WINDOW` (1024), а после
ребута счётчик стартует с сохранённого значения. Пропуск вперёд не даёт повтора
IV (Green Book 9.2.3.3.7.3) и сокращает запись hot-региона примерно в 1024 раза.

Важно: резерв должен быть **надёжно записан до использования IV**. Если
`save`/`commit` не удались, `next_glo_ic` возвращает `None` (fail-closed) и
шифрование не выполняется — иначе после сбоя можно загрузить старую метку и
повторить IV.

`client_glo_ic` задаёт клиент, резервировать его вперёд нельзя. Он сохраняется с
той же частотой (при продлении серверного резерва), поэтому после сбоя возможен
**bounded replay window** ≤ `SERVER_IC_RESERVE_WINDOW` кадров. На graceful
shutdown вызовите `LogicalDevice::persist_invocation_counters()` — она пишет
точные значения.

## Варианты носителя

### Fast (PC, по умолчанию) — in-place в RAM-образе

- Идеальная байт-адресуемая среда (как FRAM): запись по любому офсету, без
  стирания и износа. Образ целиком в RAM; `save`/`load` без syscall, `commit`
  пишет только изменённые страницы 4 КБ и делает `fsync`.
- На железе ей соответствует FRAM/EEPROM (там — `in-place` + A/B для атомарности).
- Демо: `--features pc-fast` (по умолчанию; `pc-fast::FastNvm`).

### NOR flash (PC-эмулятор) — A/B-снимок

- Модель W25Q16JL: 2 МиБ, сектор стирания 4 КиБ, страница program 256 Б;
  program только `1 -> 0`, перед записью нужно стирание; счётчики стираний и
  лимит ресурса (100 000 по умолчанию).
- Стратегия — **A/B-снимок**: `save` обновляет RAM-карту `key=offset → value`,
  `commit` сериализует весь снимок в неактивный банк (1 МиБ), стирая нужные
  секторы: заголовок `magic|gen|used|crc` + записи `key|len|crc32|data`.
  Загрузка выбирает валидный банк с большим `gen`. Это сохраняет **холодные**
  ключи (не перезаписанные давно) — глобальное кольцо теряло бы их при
  переиспользовании сектора.
- Стоимость: каждый `commit` перезаписывает весь live-набор (для ~200×10 Б
  атрибутов это единицы КБ и 1–2 сектора на банк).
- Демо: `--no-default-features --features "pc-nor tx-buf-120"`
  (`pc_nor::NorNvm`).

## Порядок старта и выключения

```
set_security_keys(defaults)      // RAM-дефолты
set_nvm_ic(..) / set_nvm_keys(..) / set_nvm_persistent(..)
load_security_keys()             // cold
load_invocation_counters()       // hot: старт с reserved (пропуск вперёд)
load_persistent(scratch)         // attrs: поверх заводских дефолтов
...
flush_persistent(scratch)        // SET: только dirty-слоты, один commit
persist_invocation_counters()    // graceful shutdown: точные IC
```

## Атрибуты `Persistent` (attrs)

`Attribute` с `AttrKind::Persistent(slot)` меняет только внешний SET, его значение
лежит в RAM-слоте `mutable[slot]`. При успешном SET слот помечается dirty
(битмап `[u64; 4]` — 256 слотов; индексы `>= 256` — полная перезапись).
`flush_persistent` кодирует только dirty-слоты, пишет их и делает **один**
`commit`; без dirty-слотов не пишет ничего. `load_persistent` восстанавливает
значения на старте.

Заводской дефолт — кодек, заполненный при построении каталога (например, LLS-секрет
`ABCDEFGH`); пустая/битая запись оставляет его. `slot_len` выбирает приложение
(≥ `10 + max(encoded)`) и задаёт адрес слота; но `save` пишет только фактическую
длину `10 + len` (хвост не нужен — длина есть в заголовке), что снижает
write amplification и износ flash.

### Dirty-битмап

`flush_persistent` не переписывает все слоты: он пишет только «грязные» с того
момента, как был успешно закоммичен предыдущий батч. Карта — фиксированный
битмап в RAM (heap не нужен):

```rust
const NVM_DIRTY_WORDS: usize = 4;              // 4 × 64 = 256 бит
const NVM_DIRTY_BITS: usize = NVM_DIRTY_WORDS * 64;

attrs_dirty: [u64; 4],   // бит = индекс RAM-слота (u16 из AttrKind::Persistent)
attrs_dirty_all: bool,   // fallback: индекс слота >= 256
```

Стоимость — 32 байта на всё, независимо от числа атрибутов (до 256). В демо: 200
слотов → 4 слова; если понадобится больше — увеличьте `NVM_DIRTY_WORDS`
(8 → 512 слотов = 64 байта).

Отображение слот → (слово, бит): `word = slot / 64`, `bit = slot % 64`.

| слот | слово | бит |
|---|---|---|
| 0 | 0 | 0 |
| 63 | 0 | 63 |
| 64 | 1 | 0 |
| 100 | 1 | 36 |
| 199 | 3 | 7 |
| 255 | 3 | 63 |
| ≥ 256 | — | `attrs_dirty_all = true` |

Жизненный цикл:

1. **Установка.** `SET` помечает слот: `stream_set` (ветка `RomKind::Persistent`,
   перед декодированием) и `change_HLS_secret` (метод пишет в атрибут в обход
   `stream_set`, поэтому делает это сам после успешной записи). Если декодирование
   потом не удалось, бит остаётся — лишняя перезапись того же значения безвредна.
2. **Накопление.** Между коммитами биты копятся (важно для `NVM_FLUSH=batch`;
   в `request`-режиме обычно один бит на запрос).
3. **Проверка.** `flush_persistent`: ранний выход, если ни один бит не установлен
   (`any_persistent_dirty`); в цикле пропускает слоты без dirty-бита. Дополнительно
   слот должен быть объявлен `Persistent` в `attrs` (`is_persistent_slot`).
4. **Запись.** Для dirty-слотов кодируется значение, пишется `save` на слот;
   затем **один** `Nvm::commit` на устройство.
5. **Сброс.** `clear_persistent_dirty()` — **только после успешного `commit`**.
   При ошибке `save`/`commit` биты сохраняются — следующий flush повторит.
6. **Загрузка.** `load_persistent` тоже чистит битмап после восстановления:
   RAM снова совпадает с NVM, писать нечего.

Почему битмап, а не массив `bool`/множество:

| вариант | память | set/test | heap |
|---|---|---|---|
| `[u64; 4]` (сейчас) | 32 Б | O(1) | нет |
| `[bool; slots]` | 200 Б | O(1) | нет |
| `HashSet<u16>` | heap | O(1) | да (запрещено) |

Битмап — RAM-only, не персистится; при старте нулевой. Потокобезопасность не нужна
на уровне карты: `LogicalDevice` обслуживается под мьютексом, биты — обычные поля.

## Демо `tcp-pc-server`: параметры через env

Все параметры читаются **один раз при старте** (изменение — только перезапуском).
Пути — отдельные файлы на регион; `NVM_PATH=none` отключает персист целиком.

| Переменная | По умолчанию | Что меняет |
|---|---|---|
| `NVM_PATH` | — | `none` — отключить всю персистентность |
| `NVM_IC_PATH` | `cosem-ic.bin` | файл **hot**-региона (invocation counters) |
| `NVM_KEYS_PATH` | `cosem-keys.bin` | файл **cold**-региона (ключи Security setup) |
| `NVM_ATTR_PATH` | `cosem-attrs.bin` | файл `Persistent`-атрибутов |
| `NVM_FLUSH` | `request` | политика flush: `request` (commit до ответа) / `batch` |
| `NVM_FLUSH_EVERY` | `64` | в `batch`: commit раз в N запросов (`0` — только таймер) |
| `NVM_FLUSH_MS` | `1000` | в `batch`: период фонового flush, мс |

Примеры:

```sh
# по умолчанию: быстрый backend, commit до ответа
cargo run -p tcp-pc-server

# эмулятор NOR + свои файлы + батч по 128 запросам и 2 с
NVM_FLUSH=batch NVM_FLUSH_EVERY=128 NVM_FLUSH_MS=2000 \
NVM_ATTR_PATH=/tmp/attrs.bin NVM_IC_PATH=/tmp/ic.bin NVM_KEYS_PATH=/tmp/keys.bin \
cargo run -p tcp-pc-server --no-default-features --features "pc-nor tx-buf-120"

# без персиста
NVM_PATH=none cargo run -p tcp-pc-server
```

Фичи сборки: `pc-fast` (дефолт) / `pc-nor` (эмулятор NOR); `tx-buf-120`;
`wipe-rx`.

### Политика flush (`NVM_FLUSH`)

- `NVM_FLUSH=request` (по умолчанию): `commit` выполняется **до отправки
  ответа**. Если `commit` упал, ответ `Set-Response-Normal` /
  `Action-Response-Normal` переписывается в `temporary-failure` — клиент не
  считает изменение применённым; dirty-биты сохраняются для повтора.
- `NVM_FLUSH=batch`: `commit` откладывается — раз в `NVM_FLUSH_EVERY` запросов
  (по умолчанию 64), по фоновому таймеру `NVM_FLUSH_MS` (по умолчанию 1000 мс)
  и при закрытии соединения. Дешевле по `fsync`, но появляется окно потери
  (до `NVM_FLUSH_MS`/N запросов/закрытия); ошибки логируются, данные остаются
  dirty до следующего flush. На shutdown (Ctrl-C) — финальный flush.
