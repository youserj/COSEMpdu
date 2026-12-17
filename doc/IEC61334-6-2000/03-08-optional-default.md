---
source: "IEC 61334-6:2000"
clause: "6.8"
section: "6 Encoding procedures"
title: "6.8 OPTIONAL and DEFAULT components"
---

# IEC 61334-6:2000

## 6.8 OPTIONAL and DEFAULT components

Any ASN.1 composite type may contain components referenced with the ASN.1 keywords OPTIONAL or DEFAULT. In the ASN.1 specification, these keywords can be placed after a component type, and convey a quite intuitive meaning. Components marked OPTIONAL may be omitted – the component value is not always present in the encoding. (The circumstances and the significance of the actual omission of these components should be specified by the designer.)

One reason for making a component optional is to allow it to be omitted when it assumes a particular value – normally that which occurs most frequently. By this means, the explicit sending of that value can be avoided. The ASN.1 DEFAULT keyword designates such a default value for a component.

Note that declaring a component to be OPTIONAL and declaring a DEFAULT value for it are in general very different (they are mutually exclusive in ASN.1). While OPTIONAL components can be completely omitted, DEFAULT components are, in fact, always present, because even their omission is pressed into service to represent a specific value.

A-XDR encoding of an OPTIONAL or DEFAULT component begins with the encoded value of an additional element (additional to the ASN.1 syntax, which does not specify this element), called usage flag. This usage flag is typed BOOLEAN; its value indicates whether the value of the OPTIONAL or DEFAULT component is present in the encoding or not, as follows:

- for OPTIONAL components:

```
      usage flag = TRUE       The component is present in the encoding
      usage flag = FALSE      The component is not present in the encoding
```


- for DEFAULT components:

```
      usage flag = TRUE       The component is present in the encoding
                              (a different value than the DEFAULT value)
      usage flag = FALSE      The component is not present in the encoding
                              (the DEFAULT value is conveyed)
```

When the usage flag indicates that the component in question is present in the encoding, the usage flag is followed by the A-XDR encoding of the value of the OPTIONAL or DEFAULT component. On the other hand, when the usage flag indicates that the component is not present in the encoding, the A-XDR encoding of that component terminates with the encoding of the usage flag – no encoding of the component value will follow.

Subclause 6.9 and annex C show examples of encoding for OPTIONAL and DEFAULT components.
