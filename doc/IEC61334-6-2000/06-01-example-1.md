---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Example 1 - A-XDR encoding of an initiateRequest DLMS PDU"
---

# IEC 61334-6:2000

## Example 1 – A-XDR encoding of an initiateRequest DLMS PDU

The InitiateRequest type is specified as follows:

```
InitiateRequest :: = SEQUENCE {
    dedicated-key                       BYTE STRING OPTIONAL,
    response-allowed                    BOOLEAN DEFAULT TRUE,
    proposed-quality-of-service         [0] IMPLICIT Integer8 OPTIONAL,
    proposed-dlms-version-number        Unsigned8,
    proposed-conformance                Conformance,
    proposed-max-pdu-size               Unsigned16
    }
```

where Conformance could be as follows:

```
Conformance ::= [APPLICATION 30] IMPLICIT BIT STRING (SIZE(16))
{
    get-data-set-attribute          (0),
    get-ti-attribute                (1),
    get-variable-attribute          (2),
    read                            (3),
    write                           (4),
    unconfirmedWrite                (5),
    change-scope                    (6),
    start                           (7),
    stop-resume                     (8),
    make-usable                     (9),
    data-set-load                   (10),
    selection-in-get-name-list      (11),
    detailed-access-low-bit         (12),
    detailed-access-high-bit        (13),
    multiple-variable-list          (14),
    data-set-upload                 (15)
    }
```


For the purpose of this example, the following values are to be taken first:

```
dedicated-key                    = not present
response-allowed                 = TRUE (default value)
proposed-quality-of-service      = present, the value is 4
proposed-dlms-version-number     = 1
proposed-max-pdu-size            = 134 (= 0x86)
proposed-conformance             = 0x1C00, as shown in the table below:
```

| B0 | B1 | B2 | B3 | B4 | B5 | B6 | B7 | B8 | B9 | B10 | B11 | B12 | B13 | B14 | B15 | |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 0 | 0 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | = 0x1C00<sup>18)</sup> |

A-XDR encoding of the initiateRequest PDU with the above values is as follows:

```
01   tag (explicit tag) of the DLMS PDU CHOICE (InitiateRequest)
00   usage flag for the dedicated-key component (FALSE, not present)
00   usage flag for the response-allowed component (FALSE, default value conveyed)
01   usage flag for the proposed-quality-of-service component (TRUE, present)
04   encoding of the value of the proposed-quality-of-service component (4)
01   encoding of the proposed-dlms-version-number component (1)
5E   encoding of the [APPLICATION 30] tag (ASN.1 explicit tag)        BER encoding
03   length of the 'contents' field in bytes (3)                     of the
00   number of non-used bits in the last byte of the encoding (0)    Conformance
10                                                                   Component
3C   encoding the value of the proposed-conformance component
00
86   encoding of the value of the proposed-max-pdu-size component (0x86)
```

**Footnotes**

18) This value means that the following services are proposed to be supported (besides the mandatory services): read (bit 3), write (bit 4), unconfirmed write (bit 5).
