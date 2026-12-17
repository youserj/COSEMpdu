---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Example 4 - A-XDR encoding of Get Status Request/Get Status Response PDUs"
---

# IEC 61334-6:2000

## Example 4 – A-XDR encoding of Get Status Request/Get Status Response PDUs

This example shows A-XDR encoding of a Get Status Request PDU and its response, with the following conditions:

- The request does not ask for conditional parameters (Identify = FALSE).
- The VDE instance which receives this request is specified as follows:

```
Dummy_VDE ::= VDE

{
    VDE-handler                  ,    -- VDE-handler to be defined elsewhere
    VDE-type            0x0001,       -- VDE type value (to be defined elsewhere)
    Serial-Number       "1234" ,      -- to be defined elsewhere
    Vendor-Name                  ,    -- to be defined by the manufacturer
    Model                        ,    -- to be defined by the manufacturer
    Version-Number               ,    -- to be defined by the manufacturer
    Resources                    ,    -- to be defined elsewhere
    List-of-vaa      (7,15,23),       -- list of VAAs within this VDE
    Status                 READY
}
```

GetStatusRequest is specified as follows:

```
    GetStatusRequest ::= Identify
```

where

```
    Identify ::= BOOLEAN
```

Therefore, A-XDR encoding of the GetStatusRequest PDU with the above conditions is as follows:

```
02   tag (explicit) of the DLMS PDU CHOICE (GetStatusRequest = 2)
00   A-XDR encoding of the Identify BOOLEAN
     (FALSE = include only mandatory parameters in the response)
```


The GetStatusResponse is specified as follows:

```
GetStatusResponse ::=      SEQUENCE

{
    vde-type            Integer16,
    serial-number       BYTE STRING,
    status              ENUMERATED
        {
            ready               (0),
            nochange            (1),
            inoperable          (2)
        } DEFAULT ready,
    list-of-vaa         SEQUENCE OF ObjectName,
    identify            SEQUENCE
        {
            resources           VisibleString,
            vendor-name         VisibleString,
            model               VisibleString,
            version-number      Unsigned8
        } OPTIONAL

}
```

The A-XDR encoding of the GetStatusResponse PDU responding to the GetStatusRequest request with Identify=FALSE is as follows:

```
09   tag (explicit tag) of the DLMS PDU CHOICE (GetStatusResponse)
00
01   encoding of the value for VDE-Type (Integer16 = 0x0001)
04   length of the Serial-Number (variable length) BYTE STRING (= 4)
31
32
33
34   Contents of the Serial-Number BYTE STRING (= "1234")
00   usage flag for the status component: it is not present in the encoding19)
03   length of the list-of-vaa (variable length) SEQUENCE OF (= 3)
00
07   First VAA-Name of the list (0x0007)
00
0F   Second VAA-Name of the list (15 = 0x000F)
00
17   Third VAA-Name of the list (23 = 0x0017)
00   usage flag for the OPTIONAL Identify SEQUENCE (FALSE – not present)
```

**Footnotes**

19) It is the DEFAULT value (ready) which is conveyed by the PDU.
