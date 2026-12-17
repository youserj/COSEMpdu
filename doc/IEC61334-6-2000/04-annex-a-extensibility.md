---
source: "IEC 61334-6:2000"
clause: "Annex A"
section: "Annex A"
title: "Extensibility"
---

# IEC 61334-6:2000


## Annex A

*(informative)*

### Extensibility

As stated in clause 3, contrary to BER, A-XDR encoding rules are not extensible. What does this mean?

Taking the following SEQUENCES:

```
dummy_sequence_1 SEQUENCE
    {
            a       INTEGER,
            b       INTEGER
    }
```

```
dummy_sequence_2 SEQUENCE
    {
            a       INTEGER,
            c       BOOLEAN OPTIONAL,
            b       INTEGER
    }
```

BER encoding of a value of these sequences, when the 'c' OPTIONAL component is not present, is identical. This means that, with BER, extra optional components can be added to sequences in a future version of an application protocol. When these components are omitted, for example, for the purpose of communicating with a process developed according to the old specification, this process will notice no difference. This property of the BER encoding rules is called extensibility.

A-XDR is not extensible in the above way; in fact, as has been discussed, even when 'c' is not present, A-XDR encoding will contain a reference to this OPTIONAL component.

On the other hand, A-XDR is not closed. It is able to encode not only ASN.1 types of the current DLMS specification, but it is also possible to specify A-XDR encoding for other ASN.1 types, like REAL, SET OF, etc. if necessary.<sup>1)</sup>

**Footnotes**

1) Keeping A-XDR updated is the responsibility of working group 9 of IEC technical committee 57.

