---
source: "IEC 61334-6:2000"
clause: "6.7"
section: "6 Encoding procedures"
title: "6.7 Tagged types (implicit, explicit and ASN.1 explicit tagging)"
---

# IEC 61334-6:2000

## 6.7 Tagged types (implicit, explicit and ASN.1 explicit tagging)

Coming back to the Dummy_PDU, specified in 6.6:

```
Dummy_PDU::=CHOICE {
    a       [0] INTEGER,
    b       [1] BYTE STRING(SIZE(4))
}
```

The notations [0] INTEGER and [1] BYTE STRING (obtained by preceding the original type notation by a number in square brackets) is the ASN.1 type notation for *tagged types*. Tagging serves to ensure distinctness.

In fact, every ASN.1 type (even the built-in ASN.1 types like INTEGER, BIT STRING, etc.) has a tag<sup>15)</sup>. Four distinct tag classes are specified, and each tag within its class is numbered with a non-negative integer. The four classes are: universal, context-specific, application-wide and private-use. Built-in ASN.1 types have tags in the universal class and are called base types. The tags of all classes other than universal serve to form tagged types.

Every tag is either implicit or explicit. The selection can be made in the tagged type notation by adding the keyword IMPLICIT or EXPLICIT between the "]" and the base type. If neither keyword appears, then the default tag style applies. Note that IMPLICIT and EXPLICIT keywords *qualify the tag* (and not the type) and affect only the encoding.

**Footnotes**

15) Except for CHOICE types, which have a tag for each of their alternatives and the ANY type which has all possible tags.


In BER, the tag class and number is conveyed by the Identifier field. When the tagging is EXPLICIT, the BER encoding of that value carries out two tags: the new one, specified within the square brackets and also the tag of the original, base type. The encoding is always constructed, with exactly one nested encoding, the encoding of the base type.

When IMPLICIT tagging is specified, the BER encoding of the tagged value contains only the new tag: it replaces the tag (class and number) of the original type.

Examples

- BER encoding of the value –19374 (0xB452) of INTEGER type is as follows:

```
                                  02 02 B4 52

       Identifier Field ---------+  |  |
                                 |  |  +------ Contents Field = 0xB452
                                 |  +--------- Length Field = 2

       Tag class for INTEGER = Universal
       Encoding form = Primitive
       Tag number for Integer = 2
```

- BER encoding of the same value, but tagged as [8] INTEGER (explicitly tagged: it is the default tag style in BER) is as follows:

```
                                     A8 04 02 02 B4 52
       Identifier Field -------------+  |  |  |  |
                                     |  |  |  |  +--> Contents Field for INTEGER
                                     |  |  |  +-----> Length Field for INTEGER
                                     |  |  +--------> Identifier Field for INTEGER
                                     |  +-----------> Length Field for the Contents
                                     |                 Field of the value of the
                                     |                 tagged type = 4
                                     +---------------> Contents Field of the tagged
                                                       value

       Tag class for tagged = Context Spec.
       Encoding form = Constructed
       Tag number = 8
```

- BER encoding of the same value, but tagged as [8] IMPLICIT INTEGER (implicitly tagged) is as follows:

```
                                    88 02 B4 52

       Identifier Field -----------+  |  |
                                    |  |  +------ Contents Field
                                    |  +--------- Length Field

       Tag class for tagged = Context Spec.
       Encoding form = Primitive
       Tag number = 8
```


In A-XDR the meaning of EXPLICIT and IMPLICIT tagging is slightly different. Provided that A-XDR does not encode the Identifier field for non-tagged types at all, it has no means of saying that a new tag replaces the old one. Consequently, *implicit tagging* in its BER meaning cannot be applied in A-XDR. On the other hand, two types of explicit tagging may be applied in A-XDR: *explicit tagging* (in terms of A-XDR) and *ASN.1 explicit tagging*.

In A-XDR we call *explicit tagging* the notation, when the tag number is explicitly present in the ASN.1 specification for ensuring distinctness of components in the ASN.1 CHOICE or SEQUENCE types. Encoding of these tagged components depends on their occurrence: tags of CHOICE components are encoded in A-XDR as variable-length integers, representing the value of the tag. On the other hand, tags of SEQUENCE components are not encoded at all. Provided that for these explicitly tagged types A-XDR encoding is the same, whether the IMPLICIT keyword is present in the ASN.1 specification or not, we can say that in A-XDR the IMPLICIT keyword is simply ignored.

The type notation when the class and the number of a tag is explicitly specified in the ASN.1 specification, for example, [APPLICATION 30], is referred to as *ASN.1 explicit tagging* in A-XDR. This type of tagging is allowed only for component members of a SEQUENCE type.

A-XDR encoding of values of ASN.1 explicit tagged types is the same as their BER encoding, except that using the indefinite form in the Length field is not allowed. The aim of this tagging is just to force the length to be encoded, in order to allow, for example, the easy omission of some structures.
