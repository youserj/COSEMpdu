---
source: "IEC 61334-6:2000"
clause: "6.12"
section: "6 Encoding procedures"
title: "6.12 Encoding of the GeneralizedTime type"
---

# IEC 61334-6:2000

## 6.12 Encoding of the GeneralizedTime type

The GeneralizedTime is an ASN.1 Useful Type, based on the VisibleString, specified as follows:

```
GeneralizedTime ::= [UNIVERSAL 24] IMPLICIT VisibleString
```

Provided that A-XDR never encodes UNIVERSAL Class ASN.1 tags, A-XDR encoding of the GeneralizedTime is – similarly to the VisibleString encoding – the same as if it were an BYTE STRING type. For the same reason as for the VisibleString, the variable-length BYTE STRING encoding applies for the GeneralizedTime encoding (see 6.5.2).
