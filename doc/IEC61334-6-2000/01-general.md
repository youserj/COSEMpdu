---
source: "IEC 61334-6:2000"
clause: "1-4"
section: "General"
title: "Scope, normative references, general characteristics, structure of an encoding"
---

# IEC 61334-6:2000


**DISTRIBUTION AUTOMATION
USING DISTRIBUTION LINE CARRIER SYSTEMS –**

**Part 6: A-XDR encoding rule**

## 1 Scope and object

This part of IEC 61334 defines a set of encoding rules – the A-XDR<sup>3)</sup> encoding rules – that may be used to derive the specification of a transfer syntax for values of types defined in the DLMS core standard using the ASN.1 notation (see IEC 61334-4-41). These A-XDR encoding rules are also to be applied for decoding such a transfer syntax in order to identify the data values being transferred.

The A-XDR encoding rules

- are used at the time of communication;
- provide optimal<sup>4)</sup> encoding for DLMS PDUs.

NOTE Provided that A-XDR ensures optimal encoding for DLMS PDUs, it is intended to be the default encoding rule for DLMS-based communication protocols. Nevertheless, the default – and also the possibly usable optional – encoding rules will be specified in the Application Layer document of the given protocol (for example, IEC 61334-4-42), as part of the Application context.

## 2 Normative references

The following normative documents contain provisions which, through reference in this text, constitute provisions of this part of IEC 61334. For dated references, subsequent amendments to, or revisions of, any of these publications do not apply. However, parties to agreements based on this part of IEC 61334 are encouraged to investigate the possibility of applying the most recent editions of the normative documents indicated below. For undated references, the latest edition of the normative document referred to applies. Members of ISO and IEC maintain registers of currently valid International Standards.

IEC 61334-4-41:1996, *Distribution automation using distribution line carrier systems – Part 4: Data communication protocols – Section 41: Application protocols – Distribution line message specification*

IEC 61334-4-42:1996, *Distribution automation using distribution line carrier systems – Part 4: Data communication protocols – Section 42: Application protocols – Application layer*

ISO/IEC 8825-2:1997, *Information technology – ASN.1 Encoding rules: Specification of packed encoding rules (PER)*

ITU-T Recommendation X.208:1988, *Specification of Abstract Syntax Notation One (ASN.1)*

ITU-T Recommendation X.209:1988, *Specification of basic encoding rules for Abstract Syntax Notation One (ASN.1)*

**Footnotes**

3) A-XDR stands for Adapted XDR. In fact, these encoding rules are derived from a proven and *de facto* standard of the Unix world, called XDR (eXternal Data Representation, rfc1014).

4) See footnote 2 of the introduction.


## 3 General characteristics of A-XDR

A-XDR specifies encoding rules which can be used to encode and decode the values of an abstract syntax defined as the values of a single ASN.1 type (the outermost type). This single ASN.1 type is either a simple type or a composite type. A component of a composite type may be a simple type or a composite type itself.

The A-XDR encoding rules exploit the fact that the sender and the receiver of a DLMS PDU are operating exactly the same specification of the abstract syntax. While with BER the encoding of every value of any type of abstract syntax is constructed in type-length-value (TLV) style, A-XDR encodes the type and the length of the value only when this information is necessary. This implies that without knowledge of the type of value encoded it is not possible to determine the structure of the encoding.

NOTE This encoding method gives the result that A-XDR encoding rules are not extensible (see annex A).

In order to keep A-XDR as simple as possible, some restrictions apply with respect to the abstract syntax to be encoded as follows:

- no encoding support is provided for ASN.1 types which are not used in DLMS<sup>5)</sup>;
- the CHOICE ASN.1 type should contain only explicitly<sup>6)</sup> tagged components.

A-XDR specifies byte-oriented encoding rules. This means that each part of the encoding – and therefore also the encoding of the whole – is an integral number of bytes.

## 4 Structure of an encoding

The basis of BER encoding (see ITU-T Recommendation X.209) is a structure, made up of three parts: type, length and value, as shown in figure 1. In BER, these three parts are termed identifier (I), length (L) and contents (C). The identifier part identifies the type, the length part allows the end of the contents<sup>7)</sup> to be found, and the contents part conveys one of the possible values of that type.

```
+------------+--------+----------------------------------------------------------+
| Identifier | Length |                        Contents                          |
+------------+--------+----------------------------------------------------------+
```

*IEC 730/2000*

**Figure 1 – The basic BER structure**

The contents field can be simply a series of bytes<sup>8)</sup> (primitive encoding) or a series of nested encoding (constructed encoding), as shown in figure 2.

**Footnotes**

5) Annex B enumerates the ASN.1 types and keywords which are used in the DLMS specification.

6) The terms "explicit tagging" and "implicit tagging" have a slightly different meaning in A-XDR than that specified for ASN.1 and BER. Subclause 6.7 deals with these notions and also introduces the new "ASN.1 explicit tagging" term.

7) In fact, for BER, the length field does not always literally represent the length of the contents. BER specifies two forms (definite and indefinite) of the length field. Although, when the definite form is used, the length field effectively represents the number of bytes in the contents field, for the indefinite form the length field indicates that the contents are terminated by end-of-contents bytes.

8) Zero or more.


```
+----------------------------------------------------------------------------------------------+
| +-----+-----+  +----+----+----+----+----+----+----+----+  +----+----+----+  +----+----+----+ |
| | I1  | L1  |  | I2 | L2 | I3 | L3 | C3 | I4 | L4 | C4 |  | I5 | L5 | C5 |  | I6 | L6 | C6 | |
| +-----+-----+  +----+----+----+----+----+----+----+----+  +----+----+----+  +----+----+----+ |
+----------------------------------------------------------------------------------------------+
                           |------------ C2 -------------|
              |------------------------------------- C1 --------------------------------------|

                                                                                   IEC 731/2000
```

**Figure 2 – The structure of a constructed BER encoding**

The nesting can be as deep as needed and stops either with a primitive encoding or with a constructed encoding with empty contents.

A-XDR is based upon the same encoding structure, but in order to benefit from the fact that the sender and the receiver of a DLMS PDU are operating exactly the same specification of the abstract syntax, A-XDR does not encode the Identifier (I) and/or the Length (L) fields when those fields convey redundant information (when not to encode one or both of these fields does not result in uninterpretable, ambiguous encoding). A constructed A-XDR encoding therefore results in a structure as shown in figure 3.

```
+----------------------------------------------------------------------------------------------------+
| +-----+-----+  +----+----+----+----+----+----+----+  +----+  +----+----+  +----+  +----+----+----+ |
| | I1  | L1  |  | L2 | C3 | I4 | L4 | C4 | L5 | C5 |  | C6 |  | L7 | C7 |  | C8 |  | I9 | L9 | C9 | |
| +-----+-----+  +----+----+----+----+----+----+----+  +----+  +----+----+  +----+  +----+----+----+ |
+----------------------------------------------------------------------------------------------------+
                           |---------- C2 ----------|
              |---------------------------------------- C1 -----------------------------------------|

                                                                                         IEC 732/2000
```

**Figure 3 – The structure of a constructed A-XDR encoding**


A-XDR encoding rules specify

- encoding rules for the contents fields;
- the conditions when the L field should be present, and the encoding of that field;
- the conditions when the I field should be present, and the encoding of that field.

Example

Taking the following ASN.1 composite type:

```
value ::= SEQUENCE {
        A               Integer16,
        B               Unsigned16
        }
Integer16 ::= INTEGER(–32768..32767)
Unsigned16 ::= INTEGER(0..32767)
```

and supposing that the values to be encoded for A and for B are 0x1234 and 0x5678<sup>9)</sup> respectively, the BER encoding of that sequence may result in the following series of bytes:

```
                              +----+----+----+----+----+----+----+----+----+----+
                              | 30 | 08 | 02 | 02 | 12 | 34 | 02 | 02 | 56 | 78 |
                              +----+----+----+----+----+----+----+----+----+----+
Identifier of the SEQUENCE  ---+
Length of the SEQUENCE      --------+
Identifier of A (INTEGER)   -------------+
Length of A                 ------------------+
Value of A                  --------------------------+
Identifier of B (INTEGER)   ---------------------------------+
Length of B                 --------------------------------------+
Value of B                  ----------------------------------------------+
```

A-XDR encoding of the same sequence is as follows:

```
                                    +-----+   +---------+---------+
                                    :  I  :   | 12   34 | 56   78 |
                                    +-----+   +---------+---------+
Identifier of the SEQUENCE¹⁰) ----------+
Value of A                  ----------------------+
Value of B                  ---------------------------------+
```

**Footnotes**

9) The term 0x... indicates that the following digits represent hexadecimal digits.

10) A-XDR requires encoding identifier only in special cases (for example, when the SEQUENCE of this example is one of the choices of a CHOICE type).

