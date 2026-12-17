---
source: "IEC 61334-6:2000"
clause: "6.4"
section: "6 Encoding procedures"
title: "6.4 Encoding of a BIT STRING value"
---

# IEC 61334-6:2000

## 6.4 Encoding of a BIT STRING value

A-XDR provides two types of encoding for the ASN.1 BIT STRING type, depending on whether the ASN.1 definition of the BIT STRING specifies the size of the BIT STRING or not. *Fixed-length* encoding is provided when the size of a BIT STRING is specified in the ASN.1 definition, while BIT STRINGs with no specified size are encoded in *variable-length* manner. In both cases, the encoding of a BIT STRING value is aligned on byte boundary by adding 0 value trailing bits.

### 6.4.1 Fixed-length encoding for specified size BIT STRING values

If the size of the BIT STRING is specified in the ASN.1 description, the A-XDR encoding of that BIT STRING contains only a Contents field. The number of bytes in the Contents field is determined by the specified size: it is equal to the minimum number of necessary bytes to convey the number of bits in the BIT STRING.

Example

```
        BIT STRING(SIZE(3)) is encoded in 1 byte
        BIT STRING(SIZE(8)) is encoded in 1 byte
        BIT STRING(SIZE(14)) is encoded in 2 bytes
```

The bits in the BIT STRING, commencing with the first bit and proceeding to the trailing bit(s), shall be placed in bits 8 to 1 of the first subsequent byte, followed by bits 8 to 1 of the second subsequent byte, followed by bits 8 to 1 of each byte in turn, followed by as many bits as are needed of the final subsequent byte, commencing with bit 8.

Each byte of the encoding, with the exception of the last, shall contain eight bits of the BIT STRING. The last byte of the encoding shall contain the remaining bits of the BIT STRING followed by 0 value trailing bits.

Example

A-XDR encoding of the 01100111 01010 value of BIT STRING(SIZE(13)) is as follows:

```
                     1st byte          2nd byte

               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
             +-----------------+-----------------+
             | 0 1 1 0 0 1 1 1 | 0 1 0 1 0 0 0 0 |
             +-----------------+-----------------+
             |<------------- Bits of the BIT STRING ------------>|
                                                       ^
                                                       |
                                                 Trailing bits
```


### 6.4.2 Variable-length encoding for non-specified size BIT STRING values

A-XDR encoding of a BIT STRING value when the size of the BIT STRING is not specified in the ASN.1 definition contains two fields: a Length field and a Contents field.

The value represented by the Length field is equal to the number of bits in the encoded value of the BIT STRING. The Length field itself is encoded similarly to the variable-length integer encoding, except that (because negative values have no meaning for the Length field) integers are encoded as binary numbers and not as two's complement binary numbers. (It is like an encoding for variable-length unsigned integers.)

The Contents field conveys the encoded value of the BIT STRING, and contains an integral number of bytes. Encoding rules for this field are the same as specified for the fixed-length BIT STRING values in 6.4.1.

Example

A-XDR encoding of the 01100111 01010 value of a BIT STRING is as follows:

```
                     1st byte          2nd byte          3rd byte

               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
             +-----------------+-----------------+-----------------+
             | 0 0 0 0 1 1 0 1 | 0 1 1 0 0 1 1 1 | 0 1 0 1 0 0 0 0 |
             +-----------------+-----------------+-----------------+
             ^                   |                                   ^
             |                   |<--- Bits of the BIT STRING ---->  |
             |                                                       |
        Length (=13)                                          Trailing bits

        Only the value of the Length is
           encoded in one byte
```

Example

A-XDR encoding of a BIT STRING value consisting of 131 bits is as follows:

```
                    1st byte          2nd byte          3rd byte          Xth byte          Nth byte

              8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
            +-----------------+-----------------+-----------------+-----------------+-----------------+
            | 1 0 0 0 0 0 0 1 | 1 0 0 0 0 0 1 1 | x x x x x x x x | . . . . . . . . | x x x 0 0 0 0 0 |
            +-----------------+-----------------+-----------------+-----------------+-----------------+
            |                   |                                                       |
            |  Length of the    |  Encoding of the        Bits of the BIT STRING      | Trailing
            |  Length           |  Length (=131)                                        | bits
            |  encoding (=1)    |                                                       |
            +-------------------+-------------------------------------------------------+
            |        The Length field of the BIT STRING             The Contents field of the BIT STRING
            ^
            |
   The Length information is encoded in more
              than one byte
```
