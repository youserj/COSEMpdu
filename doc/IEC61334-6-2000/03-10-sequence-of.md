---
source: "IEC 61334-6:2000"
clause: "6.10"
section: "6 Encoding procedures"
title: "6.10 Encoding of a SEQUENCE OF value"
---

# IEC 61334-6:2000

## 6.10 Encoding of a SEQUENCE OF value

The ASN.1 SEQUENCE OF type is defined in terms of a single component type, and its values are the ordered collections of values of the component type.

A-XDR provides two types of encoding for the ASN.1 SEQUENCE OF type, depending on whether the ASN.1 definition of the SEQUENCE OF specifies the size of the SEQUENCE OF or not. *Fixed-length* encoding is provided when the size of a SEQUENCE OF is specified in the ASN.1 definition, while SEQUENCE OF values with no specified size are encoded in *variable-length* manner.


### 6.10.1 Fixed-length encoding for specified size SEQUENCE OF values

If the size of the SEQUENCE OF is specified in the ASN.1 description, the A-XDR encoding of that SEQUENCE OF value contains only a Contents field. The bytes of this field shall consist of the A-XDR encoding of N data values from the type listed in the ASN.1 definition, where N is the specified size. The order of the encoding of the data values shall be the same as the order of the data values in the SEQUENCE OF value to be encoded.

Example

Taking the following ASN.1 type definition:

```
Dummy_List ::= SEQUENCE (SIZE(2)) OF BIT STRING
```

the component BIT STRINGs to be encoded are as follows:

```
      first BIT STRING :       0 0 1 0 1
      second BIT STRING :      1 1 0 1 0 0 1 0 1 0 0 0
```

A-XDR encoding of the above value of this SEQUENCE OF type is as follows:

```
                1st byte          2nd byte           3rd byte          4th byte          5th byte

          8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
        +-----------------+-----------------+-----------------+-----------------+-----------------+
        | 0 0 0 0 0 1 0 1 | 0 0 1 0 1 0 0 0 | 0 0 0 0 1 1 0 0 | 1 1 0 1 0 0 1 0 | 1 0 0 0 0 0 0 0 |
        +-----------------+-----------------+-----------------+-----------------+-----------------+
        |<- Length (=5) ->|<- Bits of the -->|<- Length (=12)->|<-Bits of the second BIT STRING ->|
        |  Length of the  |   first BIT     |  Length of the  |   Bits of the second BIT STRING   |
        |  first BIT      |   STRING        |  second BIT     |            Trailing bits          |
        |  STRING (=5)    |   Trailing bits |  STRING (=12)   |                                   |
          ^                                     ^
          |                                     |
          Only the value of the Length           Only the value of the Length
          is encoded in one byte                 is encoded in one byte

        |<------------- A-XDR encoding of the first BIT STRING value ------------->|
                                                |<------ A-XDR encoding of the second BIT STRING value ------>|
```

### 6.10.2 Variable-length encoding for not specified size SEQUENCE OF values

A-XDR encoding of a SEQUENCE OF value when the size of the SEQUENCE OF is not specified in the ASN.1 definition contains two fields: a Length field and a Contents field.

The value represented by the Length field is equal to the number of components in the encoded value of the SEQUENCE OF type. The Length field itself is encoded exactly in the same way as specified for the Length field encoding of variable-length BIT STRINGs (6.4.2).

The Contents field shall consist of the A-XDR encoding of N data values from the type listed in the ASN.1 definition, where N is the value represented by the Length field. The order of the encoding of the data values shall be the same as the order of the data values in the SEQUENCE OF value to be encoded.


Example

Taking the following ASN.1 type definition:

```
Dummy_List ::= SEQUENCE OF INTEGER(0..4000)
```

there are two components to be encoded as follows:

```
Integer 1 = 1956
Integer 2 = 3624
```

A-XDR encoding of the above value of this SEQUENCE OF type is as follows:

```
           1st byte          2nd byte          3rd byte          4th byte          5th byte

       8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1   8 7 6 5 4 3 2 1
     +-----------------+-----------------+-----------------+-----------------+-----------------+
     | 0 0 0 0 0 0 1 0 | 0 0 0 0 0 1 1 1 | 1 0 1 0 0 1 0 0 | 0 0 0 0 1 1 1 0 | 0 0 1 0 1 0 0 0 |
     +-----------------+-----------------+-----------------+-----------------+-----------------+
     |  Length (= 2    | Encoding of the first component    | Encoding of the second component  |
     |  components)    | (fixed-length, unsigned Integer    | (fixed-length, unsigned Integer   |
     |                 |  1956 = 07A4)                      |  3624 = 0x0E28)                   |
```

### 6.10.3 Encoding of the special SEQUENCE OF CHOICE type

The SEQUENCE OF CHOICE is a special case. Although the SEQUENCE OF type is defined in terms of a single component type, elements of a SEQUENCE OF CHOICE construction may have different types – the different alternatives of the CHOICE type.

The SEQUENCE OF CHOICE type will be encoded in the same manner, as described in 6.10.1 and 6.10.2, except that the encoding for each component in this SEQUENCE OF type will begin with the encoding of the tag of the selected CHOICE component.

Example 5 of annex C shows examples for SEQUENCE OF CHOICE encoding.
