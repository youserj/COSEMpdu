---
source: "IEC 61334-6:2000"
clause: "6.11"
section: "6 Encoding procedures"
title: "6.11 Encoding of the VisibleString type"
---

# IEC 61334-6:2000

## 6.11 Encoding of the VisibleString type

The VisibleString ASN.1 type is a restricted character string type. Restricted character strings are special byte strings which may contain characters drawn from a restricted character set. Although ASN.1 specifies eight such types, only the VisibleString type is used in the DLMS specification (see IEC 61334-4-41). Therefore, A-XDR provides support only for this ASN.1 type<sup>17)</sup>.

ASN.1 assigns a Universal Class tag to each specific character string type. These tags, like tags of any other ASN.1 built-in type, are never encoded in A-XDR. Therefore, A-XDR encoding of the VisibleString is the same as if it were an BYTE STRING type. Provided that IEC 61334-4-41 specifies only variable-length VisibleStrings, only the variable length BYTE STRING encoding may be applied (see 6.5.2).

**Footnotes**

17) Nevertheless, the same encoding method may also be applied to the other ASN.1 restricted character string types.


Examples

A-XDR encoding of the IEC value of a VisibleString is as follows:

```
           1st byte          2nd byte          3rd byte          4th byte

       8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
     +-----------------+-----------------+-----------------+-----------------+
     | 0 0 0 0 0 0 1 1 | 0 1 0 0 1 0 0 1 | 0 1 0 0 1 0 0 1 | 0 1 0 0 0 0 1 1 |
     +-----------------+-----------------+-----------------+-----------------+
       ^
       |  Length (= 3)     Contents = bytes of the VisibleString
       |
     Only the value of the Length is encoded
                  on one byte
```
