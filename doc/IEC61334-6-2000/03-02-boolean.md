---
source: "IEC 61334-6:2000"
clause: "6.2"
section: "6 Encoding procedures"
title: "6.2 Encoding of a BOOLEAN value"
---

# IEC 61334-6:2000

## 6.2 Encoding of a BOOLEAN value

A BOOLEAN type may take only two values: it is either TRUE or FALSE. A-XDR encoding of a BOOLEAN value contains only the Contents field, which consists of one byte. If the value to be encoded is FALSE, this byte is zero (all bits are zero), otherwise – when the value is TRUE – this byte can be any non-zero value, as a sender's option.

Example

A-XDR encoding of the FALSE BOOLEAN value is as follows:

```
                 8 7 6 5 4 3 2 1
               +-----------------+
               | 0 0 0 0 0 0 0 0 |
               +-----------------+
```

A valid encoding of the TRUE BOOLEAN value is as follows:

```
                 8 7 6 5 4 3 2 1
               +-----------------+
               | 1 1 1 1 1 1 1 1 |
               +-----------------+
```
