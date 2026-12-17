# Service-specific block transfer: `get-response-with-datablock` — состояния и алгоритм

Это **service-specific** механизм (conformance bit 11
`block-transfer-with-get-or-read`), а не GBT (bit 2 `general-block-transfer`).
GBT — отдельные `general-block-transfer` APDU, переносящие любой xDLMS APDU
(Green Book 9.4.6.13); они не реализованы.

Бит 11 заявляется при включённой Cargo-фиче `block_transfer_with_get_or_read`;
фича требует непустой блок-пул (`BT > 0`, проверяется в `Dispatcher::new`), иначе
длинный GET нечем было бы отслеживать.

Отдача длинного значения по блокам в профиле LN (Green Book 9.4.6.2 / 9.4.6.3):

- первый ответ — `Get-Response-With-Datablock` (блок 0);
- продолжение — `Get-Request-Next` → следующий `Get-Response-With-Datablock`;
- последний блок помечен `last-block = TRUE` и клиентом **не** подтверждается.

Используется, когда значение не влезает в `TX_BUF`/согласованный `tx_max`:
для `Computed`-атрибутов и для обычных кодеков с оконным кодером
(`Codec::put_block`: `OctetString`, `OctetStringSized`, `ArrayOwned`).
Кодеки без оконного кодера отдают `DataAccessError::other-reason` (запрос не рвёт
соединение).

## Константы и формулы

| что | где |
| --- | --- |
| `TX_BUF` — размер буфера ответа (APDU + WPDU header) | `server/src/session.rs` |
| `block_capacity(ctx, buf)` — полезная нагрузка одного блока | `server/src/lib.rs` |
| `offset = block_number * capacity` | `put_computed_block`, `put_codec_block` |

`capacity` стабилен на время передачи: зависит только от размера буфера и
согласованного `tx_max`, которые на AA не меняются.

## Состояние: где и что хранится

Состояние принадлежит **конкретной AA**: `Settings.block_slot` указывает на ячейку
пула `Pools::blocks` (`NO_SLOT`, если передачи нет). Само состояние вынесено из
`Settings`, чтобы не раздувать каждый слот ассоциации:

```rust
pub struct GetBlock {
    pub descriptor: CosemAttributeDescriptor, // что читаем (из исходного Get-Normal)
    pub block_number: u32,                    // номер ПОСЛЕДНЕГО отправленного блока
}
pub struct Settings { ... pub block_slot: u8, ... } // NO_SLOT, если передачи нет
// Pools { blocks: BlockPool<BT> }  // shared device-wide pool
```

Пул общий для всех логических устройств устройства (общий `Pools`). Если свободной ячейки нет, передача не стартует: первый
блок откатывается, клиент получает `Get-Response-Normal` с `temporary-failure`
(временный отказ — повтор запроса возможен, Green Book 9.4.6.3).

- Payload **не** буферизуется. Каждый `Get-Request-Next` заново резолвит атрибут
  (`lookup_value`) и заново кодирует окно `[offset, offset + capacity)`.
- `Get-Request-Next` несёт номер **полученного** клиентом блока (подтверждение),
  сервер отправляет `+1` (Green Book 9.4.6.3).
- На одну AA — не более одной передачи в полёте; новый обычный GET её отменяет.

## Диаграмма состояний

```mermaid
stateDiagram-v2
    [*] --> Idle

    Idle --> Idle: Get-Normal, влезает → normal response
    Idle --> Idle: Get-Next без передачи → last-block err no-long-get-in-progress
    Idle --> InProgress: Get-Normal, не влезает → блок 0 (не last)

    InProgress --> InProgress: Get-Next ack == last → блок next (не last)
    InProgress --> Idle: Get-Next ack == last, next = last → последний блок
    InProgress --> Idle: Get-Next ack != last → last-block err long-get-aborted
    InProgress --> Idle: новый Get-Normal → отмена или рестарт
    InProgress --> Idle: не могу отдать next → last-block err data-block-unavailable

    InProgress --> InProgress: SET того же атрибута → temporary-failure, передача жива
```

## Таблица переходов

| Состояние | Событие | Действие | Новое состояние |
| --- | --- | --- | --- |
| Idle | Get-Normal, значение влезает | `Get-Response-Normal`, `block_slot = NO_SLOT` | Idle |
| Idle | Get-Normal, не влезает, есть ячейка пула | блок 0; `block_slot = <slot>`, `blocks[slot] = {descriptor, 0}` | InProgress или Idle (если блок 0 последний) |
| Idle | Get-Normal, не влезает, пул полон | блок 0 откатан; `Get-Response-Normal` с `temporary-failure` | Idle |
| InProgress | Get-Next, `ack == block_number`, next не последний | блок `ack + 1`; `blocks[slot].block_number = ack + 1` | InProgress |
| InProgress | Get-Next, `ack == block_number`, next последний | последний блок; `block_slot = NO_SLOT` | Idle |
| InProgress | Get-Next, `ack != block_number` | последний блок с `long-get-aborted`, echo `ack`; `block_slot = NO_SLOT` | Idle |
| Idle | Get-Next | последний блок с `no-long-get-in-progress`, echo `ack` | Idle |
| InProgress | SET того же атрибута (любая AA) | `Set-Response` с `temporary-failure`, `blocks[slot]` не меняется | InProgress |
| InProgress | новый Get-Normal | `block_clear(ctx)` (отмена) и обработка нового запроса | по результату |

## Алгоритм: первый блок (`handle_get`)

```mermaid
flowchart TD
    A["Get-Request-Normal"] --> B["lookup_value(descriptor, ctx)"]
    B --> C{"data-access error?"}
    C -->|"да"| E["Get-Response-Normal: DataAccessError"]
    C -->|"нет"| D{"Codec или Computed?"}

    D -->|"Codec"| F["available = tx_available(ctx, buf)"]
    F --> G["Get-Response-Normal с Data(codec)"]
    G --> H{"Ok(n) и n влезает в available?"}
    H -->|"да"| N["готово, block_slot = NO_SLOT"]
    H -->|"нет"| I["buf.set_pos(start); put_codec_block(0)"]
    I --> J{"put_block поддержан?"}
    J -->|"нет"| K["Get-Response-Normal: DataAccessError other-reason"]
    J -->|"да"| L{"last_block?"}
    L -->|"да"| M["готово, block_slot = NO_SLOT"]
    L -->|"нет"| O{"есть ячейка в blocks?"}
    O -->|"да"| O2["block_slot = idx; blocks[idx] = {descriptor, 0}"]
    O -->|"нет"| O3["buf.set_pos(start); Get-Response-Normal temporary-failure"]

    D -->|"Computed"| P{"tx_available хватает на normal?"}
    P -->|"да"| N
    P -->|"нет"| Q["put_computed_block(0)"]
    Q --> L
```

## Алгоритм: следующий блок (`handle_get_next`)

```mermaid
flowchart TD
    A["Get-Request-Next(ack)"] --> B{"block_state(ctx) есть?"}
    B -->|"нет"| C["last-block datablock: no-long-get-in-progress, block = ack"]
    B -->|"да"| D{"ack == block_number?"}
    D -->|"нет"| E["last-block datablock: long-get-aborted, block = ack; сброс"]
    D -->|"да"| F["next = ack + 1"]
    F --> G["lookup_value(descriptor, ctx)"]
    G --> H{"Computed или Codec?"}
    H -->|"Computed"| I["put_computed_block(next)"]
    H -->|"Codec"| J["put_codec_block(next)"]
    H -->|"иное"| K["last-block datablock: long-get-aborted, block = next; сброс"]
    J --> L{"put_block вернул Some?"}
    L -->|"нет"| K
    L -->|"да"| R{"блок сформирован?"}
    I --> R
    R -->|"нет"| S["last-block datablock: data-block-unavailable; сброс"]
    R -->|"да"| M{"last_block?"}
    M -->|"да"| N["block_clear(ctx)"]
    M -->|"нет"| O["blocks[slot].block_number = next"]
```

## Sequence: успешная передача

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server

    C->>S: Get-Request-Normal (descriptor)
    S->>C: Get-Response-With-Datablock (last=0, block=0)
    Note over S: block_slot = idx; blocks[idx] = {descriptor, 0}

    C->>S: Get-Request-Next (block=0)
    Note over S: ack равен 0, next равен 1
    S->>C: Get-Response-With-Datablock (last=0, block=1)
    Note over S: block_number = 1

    C->>S: Get-Request-Next (block=1)
    S->>C: Get-Response-With-Datablock (last=0, block=2)

    C->>S: Get-Request-Next (block=k)
    S->>C: Get-Response-With-Datablock (last=1, block=k+1)
    Note over S: block_clear(ctx), последний блок не подтверждается
```

## Sequence: ошибки

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server

    alt Подтверждён не тот блок
        C->>S: Get-Request-Next (block не равен last sent)
        S->>C: With-Datablock (last=1, block=ack, err long-get-aborted)
        Note over S: передача сброшена
    else Next без активной передачи
        C->>S: Get-Request-Next (block=any)
        S->>C: With-Datablock (last=1, block=ack, err no-long-get-in-progress)
    else Сервер не может дать блок
        C->>S: Get-Request-Next
        S->>C: With-Datablock (last=1, block=next, err data-block-unavailable)
        Note over S: передача сброшена
    end
```

## Откуда берутся данные блока

```mermaid
flowchart LR
    D["GetBlock.descriptor"] --> R["resolve_alias + find_object"]
    R --> A["attr(index, attribute_id)"]
    A --> K{"RomKind"}
    K -->|"Static"| C1["ROM codec: self.codecs[slot]"]
    K -->|"Dynamic, Persistent"| C2["RAM slot: self.mutable[slot]"]
    K -->|"Computed"| C3["ComputedKind по class, attr, obis и ctx"]
    C1 --> W["окно offset .. offset+capacity"]
    C2 --> W
    C3 --> W
    W --> O["put_computed_block: WindowSink или scratch; put_codec_block: Codec::put_block"]
```

- `Computed`: `computed_len` даёт полную длину, `computed_put_range` копирует окно
  (для `object_list` — `WindowSink`, обход каталога с отбрасыванием байтов до `offset`).
- `Codec`: `Codec::put_block(offset, capacity, buf)` — оконное кодирование A-XDR
  (`OctetString`/`OctetStringSized` — срез данных; `ArrayOwned` — перебор элементов
  через скретч 64 B).

## Инварианты и ограничения

- **Значение стабильно** на время передачи: SET того же атрибута отклоняется
  `temporary-failure` — проверка device-wide по всем ячейкам `Pools::blocks`,
  т.е. и SET из **другой** AA того же устройства (`BlockPool::is_in_flight`).
- **`capacity` стабилен**: зависит только от буфера и `tx_max` (не меняются на AA).
- **Мульти-AA**: у каждой AA свой `block_slot`; ячейки пула `Pools::blocks`
  независимы. Глубина пула `B` задаётся отдельно от числа сессий `N`: одна
  сессия может держать несколько AA, поэтому «одна передача на соединение» — не
  инвариант. `B` — настраиваемый лимит (по умолчанию 3); исчерпание пула —
  временное состояние (`temporary-failure`), а не изменение negotiated
  conformance (оно фиксировано на AA, Green Book 9.1.4.7).
- **Память**: `GetBlock` около 16 B на активную передачу (в пуле `Pools::blocks`),
  `Settings` хранит только 1 байт `block_slot`; payload не буферизуется (O(1)).
- **Fallback**: кодек без `put_block` → `Get-Response-Normal` с `other-reason`.
