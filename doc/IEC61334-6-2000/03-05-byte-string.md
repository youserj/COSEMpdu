---
source: "IEC 61334-6:2000"
clause: "6.5"
section: "6 Encoding procedures"
title: "6.5 Encoding of a BYTE STRING value"
---

# IEC 61334-6:2000

## 6.5 Encoding of a BYTE STRING value

A-XDR provides two types of encoding for the ASN.1 BYTE STRING type, depending on whether the ASN.1 definition of the BYTE STRING specifies the size of the BYTE STRING or not. *Fixed-length* encoding is provided when the size of the BYTE STRING is specified in the ASN.1 definition, while BYTE STRINGs with no specified size are encoded in *variable-length* manner.


### 6.5.1 Fixed-length encoding for specified size BYTE STRING values

If the size of the BYTE STRING is specified in the ASN.1 description, the A-XDR encoding of that BIT STRING contains only a Contents field. The number of bytes in the Contents field is equal to the specified size.

The bytes in the BYTE STRING, commencing with the first byte and proceeding to the last byte shall simply be placed in the bytes of the Contents field.

Example

A-XDR encoding of the value of "ABCD" BYTE STRING(SIZE(4)) is as follows:

```
                    1st byte          2nd byte          3rd byte          4th byte

              8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
            +-----------------+-----------------+-----------------+-----------------+
            | 0 1 0 0 0 0 0 1 | 0 1 0 0 0 0 1 0 | 0 1 0 0 0 0 1 1 | 0 1 0 0 0 1 0 0 |
            +-----------------+-----------------+-----------------+-----------------+
            |<--------------------- Bytes of the BYTE STRING ---------------------->|
```

### 6.5.2 Variable-length encoding for non-specified size BYTE STRING values

A-XDR encoding of an BYTE STRING value when the size of the BYTE STRING is not specified in the ASN.1 definition contains two fields: a Length field and a Contents field.

The value represented by the Length field is equal to the number of bytes in the Contents field. The Length field itself is encoded exactly in the same way as specified for the Length field encoding of variable-length BIT STRINGs (see 6.4.2).

The Contents field conveys the encoded value of the BYTE STRING. Encoding rules for this field are the same as specified for the fixed-length BYTE STRING values in 6.5.1.

Example

A-XDR encoding of the "ABC" value of an BYTE STRING is as follows:

```
                    1st byte          2nd byte          3rd byte          4th byte

              8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2   8 7 6 5 4 3 2 1
            +-----------------+-----------------+-----------------+-----------------+
            | 0 0 0 0 0 0 1 1 | 0 1 0 0 0 0 0 1 | 0 1 0 0 0 0 1 0 | 0 1 0 0 0 0 1 1 |
            +-----------------+-----------------+-----------------+-----------------+
            ^                   |                                   |
            |                   |<-- Contents = bytes of the BYTE STRING ------------->|
      Length (=3)

      Only the value of the Length is encoded
                   on one byte
```


Example

A-XDR encoding of an BYTE STRING value consisting of 347 bytes:

```
                1st byte        2nd byte        3rd byte        4th byte      Xth byte     n12) byte

              8 7 6 5 4 3 2 1  8 7 6 5 4 3 2 1  8 7 6 5 4 3 2 1  8 7 6 5 4 3 2 1  8 . . 1  8 7 6 5 4 3 2 1
            +----------------+---------------+----------------+---------------+---------+---------------+
            | 1 0 0 0 0 0 1 0| 0 0 0 0 0 0 0 1| 0 1 0 1 1 0 1 1| x x x x x x x x| x . . x | x x x x x x x x|
            +----------------+---------------+----------------+---------------+---------+---------------+
            |                 |                |                                              |
            |  Length of the  |  Encoding of the Length (= 347)       Bytes of the BYTE STRING
            |  Length         |  = 0x015B
            |  encoding (=2)  |                |
            +-----------------+--------------------------------------------------------------+
            |          The Length field of the BYTE STRING          The Contents field of the BYTE STRING
            ^
            |
   The Length information is encoded in more than
                       one byte
```
