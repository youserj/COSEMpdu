---
source: "IEC 61334-6:2000"
clause: "6.6"
section: "6 Encoding procedures"
title: "6.6 Encoding of a CHOICE value"
---

# IEC 61334-6:2000

## 6.6 Encoding of a CHOICE value

One of the principal concepts of A-XDR is that, when both the sender and the receiver of a message operate the same abstract syntax, in most cases the Identifier field of a BER encoding conveys redundant information. In these cases, not encoding the Identifier field does not result in unambiguous encoding. Consequently, A-XDR encoding does not systematically encode the identifier for ASN.1 types.

The CHOICE ASN.1 type is defined in terms of a collection of component types, its alternatives, which must all be distinct. Each value of a CHOICE type is a value of just one of the alternatives<sup>13)</sup>. The encoding rules should ensure that the encoded value of any of the alternatives might be unambiguously identified – therefore A-XDR encoding of a value of a CHOICE type shall contain an identifier field.

To ensure unambiguity, all component types of the ASN.1 specification of a CHOICE type should be an explicitly tagged<sup>14)</sup> type. CHOICE types with not explicitly tagged components cannot be encoded in A-XDR.

A-XDR encoding of a CHOICE value shall be the A-XDR encoding of a value of the chosen alternative type preceded by the identifier (tag), encoded in one byte as a fixed-length unsigned integer.

Example

Taking the following ASN.1 CHOICE structure:

```
        Dummy_PDU::= CHOICE {
            a          [0] INTEGER,
            b          [1] BYTE STRING(SIZE(4))
            }
```

**Footnotes**

12) n = size of (Length field in bytes) + size of (Contents field in bytes) = 3 + 347 = 350

13) The ASN.1 CHOICE type is similar to the C UNION type.

14) The term 'tag' will be defined in 6.7.


A-XDR encoding of the value of that CHOICE type when the 'a' alternative is chosen, and a = 3715 is as follows:

```
                     1st byte          2nd byte          3rd byte          4th byte

               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
             +-----------------+-----------------+-----------------+-----------------+
             | 0 0 0 0 0 0 0 0 | 1 0 0 0 0 0 1 0 | 0 0 0 0 1 1 1 0 | 1 0 0 0 0 0 1 1 |
             +-----------------+-----------------+-----------------+-----------------+
             |<-- Identifier -->|<- Length (=2) ->|<----------- Contents ----------->|
                                 ^
                                 |
                          Length is present

               Tag encoding          Variable length INTEGER encoding (3715 = 0xE83)
```

When the 'b' alternative is chosen, with the value of b = "ABCD", A-XDR encoding of the value of the CHOICE type is as follows:

```
                     1st byte          2nd byte          3rd byte          4th byte          5th byte

               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
             +-----------------+-----------------+-----------------+-----------------+-----------------+
             | 0 0 0 0 0 0 0 1 | 0 1 0 0 0 0 0 1 | 0 1 0 0 0 0 1 0 | 0 1 0 0 0 0 1 1 | 0 1 0 0 0 1 0 0 |
             +-----------------+-----------------+-----------------+-----------------+-----------------+
             |<-- Identifier -->|<------------------------------ Contents ---------------------------->|

               Tag encoding                        Fixed length BYTE STRING encoding
```
