# IEC 61334-6:2000 — reference map (clause → Markdown)

Canonical mapping between the standard's clause numbers and the Markdown
transcription in this repository. Code should cite the **clause number** (stable)
and, where it helps, the file path from this table. Do not copy the standard's
text into comments — cite it instead.

- Directory: [`IEC61334-6-2000/`](IEC61334-6-2000/README.md)
- Machine-readable manifest: [`IEC61334-6-2000/index.yml`](IEC61334-6-2000/index.yml)

## Clause map

| Clause | Topic | File |
|---|---|---|
| 1 | Scope and object | [IEC61334-6-2000/01-general.md](IEC61334-6-2000/01-general.md) |
| 2 | Normative references | [IEC61334-6-2000/01-general.md](IEC61334-6-2000/01-general.md) |
| 3 | General characteristics of A‑XDR | [IEC61334-6-2000/01-general.md](IEC61334-6-2000/01-general.md) |
| 4 | Structure of an encoding | [IEC61334-6-2000/01-general.md](IEC61334-6-2000/01-general.md) |
| 5 | Rules for encoding (Identifier / Length / Contents) | [IEC61334-6-2000/02-rules-for-encoding.md](IEC61334-6-2000/02-rules-for-encoding.md) |
| 5.1 | The Identifier field | [IEC61334-6-2000/02-rules-for-encoding.md](IEC61334-6-2000/02-rules-for-encoding.md) |
| 5.2 | The Length field | [IEC61334-6-2000/02-rules-for-encoding.md](IEC61334-6-2000/02-rules-for-encoding.md) |
| 5.3 | The Contents field | [IEC61334-6-2000/02-rules-for-encoding.md](IEC61334-6-2000/02-rules-for-encoding.md) |
| 6.1 | INTEGER (6.1.1 fixed-length, 6.1.2 variable-length) | [IEC61334-6-2000/03-01-integer.md](IEC61334-6-2000/03-01-integer.md) |
| 6.2 | BOOLEAN | [IEC61334-6-2000/03-02-boolean.md](IEC61334-6-2000/03-02-boolean.md) |
| 6.3 | ENUMERATED | [IEC61334-6-2000/03-03-enumerated.md](IEC61334-6-2000/03-03-enumerated.md) |
| 6.4 | BIT STRING (6.4.1 fixed, 6.4.2 variable) | [IEC61334-6-2000/03-04-bit-string.md](IEC61334-6-2000/03-04-bit-string.md) |
| 6.5 | BYTE STRING / OCTET STRING (6.5.1 fixed, 6.5.2 variable) | [IEC61334-6-2000/03-05-byte-string.md](IEC61334-6-2000/03-05-byte-string.md) |
| 6.6 | CHOICE | [IEC61334-6-2000/03-06-choice.md](IEC61334-6-2000/03-06-choice.md) |
| 6.7 | Tagged types (implicit / explicit / ASN.1 explicit) | [IEC61334-6-2000/03-07-tagged-types.md](IEC61334-6-2000/03-07-tagged-types.md) |
| 6.8 | OPTIONAL and DEFAULT components (presence flag / BOOLEAN) | [IEC61334-6-2000/03-08-optional-default.md](IEC61334-6-2000/03-08-optional-default.md) |
| 6.9 | SEQUENCE | [IEC61334-6-2000/03-09-sequence.md](IEC61334-6-2000/03-09-sequence.md) |
| 6.10 | SEQUENCE OF (6.10.1 fixed, 6.10.2 variable, 6.10.3 SEQUENCE OF CHOICE) | [IEC61334-6-2000/03-10-sequence-of.md](IEC61334-6-2000/03-10-sequence-of.md) |
| 6.11 | VisibleString | [IEC61334-6-2000/03-11-visiblestring.md](IEC61334-6-2000/03-11-visiblestring.md) |
| 6.12 | GeneralizedTime | [IEC61334-6-2000/03-12-generalizedtime.md](IEC61334-6-2000/03-12-generalizedtime.md) |
| 6.13 | NULL | [IEC61334-6-2000/03-13-null.md](IEC61334-6-2000/03-13-null.md) |
| Annex A | Extensibility | [IEC61334-6-2000/04-annex-a-extensibility.md](IEC61334-6-2000/04-annex-a-extensibility.md) |
| Annex B | ASN.1 types and keywords used in DLMS | [IEC61334-6-2000/05-annex-b-asn1-types.md](IEC61334-6-2000/05-annex-b-asn1-types.md) |
| Annex C | Examples of A‑XDR encoding for DLMS PDUs | [IEC61334-6-2000/06-00-annex-c.md](IEC61334-6-2000/06-00-annex-c.md) |

## Citing from code

Recommended doc-comment pattern (brief, self-contained, clause-cited):

```rust
/// <What the code does and the key invariant>.
/// IEC 61334-6:2000 §6.8 — doc/IEC61334-6-2000/03-08-optional-default.md
```

- Cite the **clause number** first (stable across file moves); the path is a
  convenience for full text.
- Keep it short; the standard's wording lives in the Markdown, not in comments.
