---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Example 2 - A-XDR encoding of an initiateResponse DLMS PDU"
---

# IEC 61334-6:2000

## Example 2 – A-XDR encoding of an initiateResponse DLMS PDU

The InitiateResponse type is specified as follows:

```
InitiateResponse ::= SEQUENCE

{

    negotiated-quality-of-service      [0] IMPLICIT Integer8 OPTIONAL,
    negotiated-dlms-version-number     Unsigned8,
    negotiated-conformance             Conformance,
    negotiated-max-pdu-size            Unsigned16,
    vaa-name                           ObjectName

}
```

where the Conformance has the same specification as in Example 1 and the ObjectName is specified as

```
ObjectName ::= Integer16
```

In addition, the vaa-name should be a valid vaa-name. This means that the object class value of the vaa-name should be 111 (the least significant three bits of the vaa-name Integer16 should be 111).

Taking the same values for the negotiated-quality-of-service, negotiated-DLMS-version-number, negotiated-conformance and negotiated-max-PDU-size as in Example 1, the value for the vaa-name component 0x0037 has been chosen.

A-XDR encoding of the initiateResponse PDU with these values is as follows:

```
08   tag (explicit tag) of the DLMS PDU CHOICE (InitiateResponse)
01   usage flag for the negotiated-quality-of-service component (TRUE, present)
04   encoding of the value of the negotiated-quality-of-service component (4)
01   encoding of the negotiated-dlms-version-number component (1)
5E   encoding of the [APPLICATION 30] tag (ASN.1 explicit tag)     BER encoding
03   length of the 'contents' field in bytes (3)                   of the
00   number of non-used bits in the last byte of the encoding (0)  Conformance
1C                                                                 Component
00   encoding the value of the negotiated-conformance component
00
86   encoding of the value of the negotiated-max-PDU-size component (0x86)
00
37   encoding of the value of the vaa-name (0x0037)
```
