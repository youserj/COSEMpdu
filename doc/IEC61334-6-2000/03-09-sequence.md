---
source: "IEC 61334-6:2000"
clause: "6.9"
section: "6 Encoding procedures"
title: "6.9 Encoding of a SEQUENCE value"
---

# IEC 61334-6:2000

## 6.9 Encoding of a SEQUENCE value

Like the CHOICE type, the ASN.1 SEQUENCE type is also defined in terms of a collection of component types, all distinct, but contrary to the CHOICE type, each value of a SEQUENCE type contains a value of **each** of the component types<sup>16)</sup>. The order in which the component values should appear in the encoding is fixed: it is the same order in which the component types appear in the definition.

A-XDR encoding of a SEQUENCE value shall be the A-XDR encoding of one data value from each of the types listed in the ASN.1 definition of the SEQUENCE type, in the order of their appearance in the definition, unless the type was referenced with the keyword "OPTIONAL" or the keyword "DEFAULT".

Tags of explicitly tagged components of a SEQUENCE value represent redundant information, therefore are not encoded: A-XDR encoding of an explicit tagged component value is the A-XDR encoding of the component value.

When the encoding of an OPTIONAL or DEFAULT data value is present, it shall appear (encoded as specified in 6.8) in the encoding at the point corresponding to the appearance of the type in the ASN.1 definition.

Examples

Taking the following ASN.1 definition:

```
Dummy_PDU ::= SEQUENCE {
    a       INTEGER(0..127),
    b       BYTE STRING(SIZE(4)) OPTIONAL,
    c       [1] BOOLEAN DEFAULT TRUE
}
```

**Footnotes**

16) Except for component types marked OPTIONAL or DEFAULT (see 6.7 and 6.8).


- A-XDR encoding of the value of that SEQUENCE type when a = 37, b is present and b = "ABCD" and c = FALSE is as follows:

```
            1st byte          2nd byte       3rd 4th 5th 6th       7th byte          8th byte

      8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1                     8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
    +-----------------+-----------------+---------------------+-----------------+-----------------+
    | 0 0 1 0 0 1 0 1 | 0 0 0 0 0 0 0 1 | 0x41 0x42 0x43 0x44 | 0 0 0 0 0 0 0 1 | 0 0 0 0 0 0 0 0 |
    +-----------------+-----------------+---------------------+-----------------+-----------------+
    | Encoding of a   | Usage flag for b| Encoding of the     | Usage flag for c| Encoding of c   |
    |  ( 37 = 0x25 )  |  TRUE           |  fixed length       |  TRUE           |  (FALSE)        |
    |                 |  meaning        |  BYTE STRING        |  meaning        |                 |
    |                 |  presence       |                     |  presence       |                 |
    |                 |  for OPTIONAL   |                     |  for DEFAULT    |                 |
    +-----------------+-----------------+---------------------+-----------------+-----------------+
    | A value of the  | A value of the second element of the                    | A value of the  |
    | first element   | SEQUENCE                                                | third element of|
    | of the SEQUENCE |                                                         | the sequence    |
```

- A-XDR encoding of the value of that SEQUENCE type when a = 37, b is not present and c = FALSE is as follows:

```
            1st byte          2nd byte          3rd byte          4th byte

      8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
    +-----------------+-----------------+-----------------+-----------------+
    | 0 0 1 0 0 1 0 1 | 0 0 0 0 0 0 0 0 | 0 0 0 0 0 0 0 1 | 0 0 0 0 0 0 0 0 |
    +-----------------+-----------------+-----------------+-----------------+
    | Encoding of a   | Usage flag for b| Usage flag for c| Encoding of c   |
    |  (37 = 0x25)    |  FALSE          |  TRUE           |  (FALSE)        |
    |                 |  meaning non-   |  meaning        |                 |
    |                 |  presence for   |  presence       |                 |
    |                 |  OPTIONAL       |  for DEFAULT    |                 |
```

- A-XDR encoding of the value of that SEQUENCE type when a = 37, b is present and b = "ABCD", c = TRUE (it conveys its default value) is as follows:

```
            1st byte          2nd byte       3rd 4th 5th 6th       7th byte

      8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1                     8 7 6 5 4 3 2 1
    +-----------------+-----------------+---------------------+-----------------+
    | 0 0 1 0 0 1 0 1 | 0 0 0 0 0 0 0 1 | 0x41 0x42 0x43 0x44 | 0 0 0 0 0 0 0 0 |
    +-----------------+-----------------+---------------------+-----------------+
    | Encoding of a   | Usage flag for b| Encoding of the     | Usage flag for b|
    |  (37 = 0x25)    |  TRUE           |  fixed length       |  FALSE          |
    |                 |  meaning        |  BYTE STRING        |  Meaning non-   |
    |                 |  presence       |                     |  presence for   |
    |                 |  for OPTIONAL   |                     |  DEFAULT        |
```
