---
source: "IEC 61334-6:2000"
clause: "6.1"
section: "6 Encoding procedures"
title: "6.1 Encoding of an INTEGER value"
---

# IEC 61334-6:2000

## 6.1 Encoding of an INTEGER value

A-XDR provides two types of encoding for the ASN.1 INTEGER type, depending on whether the ASN.1 definition of an INTEGER is value-constrained or not. When an INTEGER is specified to be within a restricted range of values, for example INTEGER(–128..127), it is encoded as a *fixed-length integer*. Otherwise, when no range is specified, the INTEGER is encoded as a *variable-length integer*.

### 6.1.1 Encoding of a fixed-length integer value

Two different encodings are provided by A-XDR for fixed-length integers: integers which are specified to be within a non-negative value range are represented and encoded as *unsigned* binary numbers, while integers which may take negative values are represented and encoded as two's complement binary numbers. In both cases, only the value of the integer is encoded, forming the contents field of the encoding. The aim is to provide minimal-length encoding.

#### 6.1.1.1 Encoding of fixed-length, unsigned integer values

When an INTEGER is specified to be within a non-negative value range, it is encoded as an unsigned binary number. The number of bytes of the encoding is determined by the specified value-range: it is equal to the minimum number of necessary bytes which is required to represent any value within the specified range. The range of a fixed-length unsigned integer is always aligned on byte boundary.

Example

```
        INTEGER(0..255) is encoded in 1 byte
        INTEGER(0..256) is encoded in 2 bytes
        INTEGER(237..256) is encoded in 2 bytes
```

A fixed-length unsigned integer is presented in unsigned binary notation. The encoding is an unsigned binary number equal to the integer value and consists of bits 8 to 1 of the first byte, followed by bits 8 to 1 of the second byte, followed by bits 8 to 1 of each byte in turn, up to and including the last byte of the encoding.

Example

A-XDR encoding of the 61478 value of an INTEGER(0..65535) is as follows:

```
                        1st byte          2nd byte

                     8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
                   +-----------------+-----------------+
                   | 1 1 1 1 0 0 0 0 | 0 0 1 0 0 1 1 0 |
                   +-----------------+-----------------+
```


#### 6.1.1.2 Encoding of fixed-length, signed integer values

When an INTEGER is specified to be within a value range which includes negative values, it is encoded as a two's complement binary number. The number of bytes of the encoding is determined by the specified value-range; it is equal to the minimum number of necessary bytes which is required to represent any value within the specified range. The range of a fixed-length integer is always aligned on byte boundary.

Example

```
        INTEGER(–32768..32767) is encoded in 2 bytes
        INTEGER(–14300..8700) is also encoded in 2 bytes
        INTEGER(–32768..32768) is encoded in 3 bytes
```

The encoding is a two's complement binary number equal to the integer value, and consists of bits 8 to 1 of the first byte, followed by bits 8 to 1 of the second byte, followed by bits 8 to 1 of each byte in turn, up to and including the last byte of the encoding.

Example

A-XDR encoding of the –45783 value of an INTEGER(–50000..1) is as follows:

```
                        1st byte          2nd byte          3rd byte

                     8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
                   +-----------------+-----------------+-----------------+
                   | 1 1 1 1 1 1 1 1 | 0 1 0 0 1 1 0 1 | 0 0 1 0 1 0 0 1 |
                   +-----------------+-----------------+-----------------+
```

### 6.1.2 Encoding of a variable-length integer value

When the range of values of an INTEGER is not specified, that INTEGER is encoded as a variable-length integer. Encoding of a variable-length integer may be given in two forms, depending on the value to be encoded.

When the value of a non-constrained INTEGER is between 0 and 127 (0 ≤ value < 128), only the value is encoded as a single byte. Bit 8 of this byte is obviously 0 (zero).

Example

A-XDR encoding of the INTEGER value 123 (= 0x7B) is as follows:

```
                     8 7 6 5 4 3 2 1
                   +-----------------+
                   | 0 1 1 1 1 0 1 1 |
                   +-----------------+
```


Encoding of a non-constrained INTEGER value when it is out of the above 0 ≤ value < 128 range contains two fields: the first, fixed-length field – Length – represents the length of the second, variable-length field, in bytes. This second, variable-length field – Contents – conveys the encoded value, and contains an integral number of bytes.

The Length field is encoded in one byte<sup>11)</sup>, with bit 8 set to 1 (indicating the presence of the Length field). The remaining seven bits are encoded as a fixed-length, unsigned integer, the value of which represents the number of bytes in the contents field.

The number of bytes of the encoding is determined by the value to be encoded: it is equal to the minimum number of necessary bytes which is required to represent the given value.

The encoding of the value is a two's complement binary number equal to the integer value, and consists of bits 8 to 1 of the first byte, followed by bits 8 to 1 of the second byte, followed by bits 8 to 1 of each byte in turn, up to and including the last byte of the encoding – as specified also for fixed-length, signed integers (6.1.1.2). The structure of a variable length integer encoding is shown in figure 4.

```
                             1st byte of value       jth byte of value       nth byte of value

               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1               8 7 6 5 4 3 2 1
             +-----------------+-----------------+-------------+-----------------+
             | 1 x x x x x x x | x x x x x x x x |    . . .    | x x x x x x x x |
             +-----------------+-----------------+-------------+-----------------+
             |<-- Length (=n) -->|<------------------ Contents ------------------>|
             ^
             |
       Length is present
```

**Figure 4 – Structure of the variable-length integer encoding**

Examples of A-XDR encoding of variable-length integers

a) Encoding of the 0 (zero) value is as follows:

```
                 8 7 6 5 4 3 2 1
               +-----------------+
               | 0 0 0 0 0 0 0 0 |
               +-----------------+
                       ^
                       |
              No Length is present
```

b) Encoding of the –1 value is as follows:

```
               8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
             +-----------------+-----------------+
             | 1 0 0 0 0 0 0 1 | 1 1 1 1 1 1 1 1 |
             +-----------------+-----------------+
             |<-- Length (=1) -->|<---- Contents --->|
             ^
             |
       Length is present
```

**Footnotes**

11) The value of the Length field thus can be any value between 0..127, which allows the encoding of INTEGERS represented in maximum 1016 bits.


c) Encoding of the 128 value is as follows:

```
                              1st byte of value   2nd byte of value

              8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
            +-----------------+-----------------+-----------------+
            | 1 0 0 0 0 0 1 0 | 0 0 0 0 0 0 0 0 | 1 0 0 0 0 0 0 0 |
            +-----------------+-----------------+-----------------+
            |<-- Length (=2) -->|<----------- Contents ------------>|
            ^
            |
      Length is present
```

d) Encoding of the –128 value is as follows:

```
                              1st byte of value   2nd byte of value

              8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
            +-----------------+-----------------+-----------------+
            | 1 0 0 0 0 0 1 0 | 1 1 1 1 1 1 1 1 | 1 0 0 0 0 0 0 0 |
            +-----------------+-----------------+-----------------+
            |<-- Length (=2) -->|<----------- Contents ------------>|
            ^
            |
      Length is present
```
