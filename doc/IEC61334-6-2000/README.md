# IEC 61334-6:2000 — A-XDR encoding rule

Distribution automation using distribution line carrier systems —
**Part 6: A‑XDR encoding rule** (First edition, 2000‑06).

Markdown transcription of the scanned standard `../IEC 61334-6-2000.pdf`,
split into one file per section for retrieval (RAG) and human reading.

> **Notes.**
> - Each file is a self-contained section and starts with YAML front-matter
>   (`source`, `clause`, `section`, `title`) — useful for metadata filters and
>   citations. Chunk with a heading-aware splitter (~300–600 tokens, ~10–20%
>   overlap) and do not split inside ``` ``` blocks or tables.
> - The transcription is faithful but automated — verify against the original
>   where byte-level precision matters. The source scan contains only every
>   other page of the original publication.
> - The *Introduction* (non-normative rationale comparing A‑XDR with BER/PER)
>   was intentionally omitted. The text remains the copyright of the IEC.
> - A machine-readable manifest is available in [`index.yml`](index.yml)
>   (file → clause / section / title) for automated filtering and ingestion.

## Contents

| Clause / part | File |
|---|---|
| Front matter — cover, Contents, Foreword | [00-front-matter.md](00-front-matter.md) |
| 1 Scope and object | [01-general.md](01-general.md) |
| 2 Normative references | [01-general.md](01-general.md) |
| 3 General characteristics of A‑XDR | [01-general.md](01-general.md) |
| 4 Structure of an encoding | [01-general.md](01-general.md) |
| 5 Rules for encoding (5.1 Identifier · 5.2 Length · 5.3 Contents) | [02-rules-for-encoding.md](02-rules-for-encoding.md) |
| 6.1 Encoding of an INTEGER value | [03-01-integer.md](03-01-integer.md) |
| 6.2 Encoding of a BOOLEAN value | [03-02-boolean.md](03-02-boolean.md) |
| 6.3 Encoding of an ENUMERATED value | [03-03-enumerated.md](03-03-enumerated.md) |
| 6.4 Encoding of a BIT STRING value | [03-04-bit-string.md](03-04-bit-string.md) |
| 6.5 Encoding of a BYTE STRING value | [03-05-byte-string.md](03-05-byte-string.md) |
| 6.6 Encoding of a CHOICE value | [03-06-choice.md](03-06-choice.md) |
| 6.7 Tagged types (implicit, explicit and ASN.1 explicit tagging) | [03-07-tagged-types.md](03-07-tagged-types.md) |
| 6.8 OPTIONAL and DEFAULT components | [03-08-optional-default.md](03-08-optional-default.md) |
| 6.9 Encoding of a SEQUENCE value | [03-09-sequence.md](03-09-sequence.md) |
| 6.10 Encoding of a SEQUENCE OF value | [03-10-sequence-of.md](03-10-sequence-of.md) |
| 6.11 Encoding of the VisibleString type | [03-11-visiblestring.md](03-11-visiblestring.md) |
| 6.12 Encoding of the GeneralizedTime type | [03-12-generalizedtime.md](03-12-generalizedtime.md) |
| 6.13 Encoding of the ASN.1 NULL type/value | [03-13-null.md](03-13-null.md) |
| Annex A (informative) — Extensibility | [04-annex-a-extensibility.md](04-annex-a-extensibility.md) |
| Annex B (informative) — ASN.1 types and keywords used in DLMS | [05-annex-b-asn1-types.md](05-annex-b-asn1-types.md) |
| Annex C (informative) — introduction (DLMSpdu CHOICE) | [06-00-annex-c.md](06-00-annex-c.md) |
| Annex C — Example 1: initiateRequest | [06-01-example-1.md](06-01-example-1.md) |
| Annex C — Example 2: initiateResponse | [06-02-example-2.md](06-02-example-2.md) |
| Annex C — Example 3: Confirmed Service Error | [06-03-example-3.md](06-03-example-3.md) |
| Annex C — Example 4: Get Status Request/Response | [06-04-example-4.md](06-04-example-4.md) |
| Annex C — Example 5: Variable Access Services (incl. 5.1) | [06-05-example-5.md](06-05-example-5.md) |

## Figures

| Figure | File |
|---|---|
| Figure 1 – The basic BER structure | [01-general.md](01-general.md) |
| Figure 2 – The structure of a constructed BER encoding | [01-general.md](01-general.md) |
| Figure 3 – The structure of a constructed A‑XDR encoding | [01-general.md](01-general.md) |
| Figure 4 – Structure of the variable-length integer encoding | [03-01-integer.md](03-01-integer.md) |
