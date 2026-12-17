---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Example 3 - A-XDR Encoding of a Confirmed Service Error PDU"
---

# IEC 61334-6:2000

## Example 3 – A-XDR Encoding of a Confirmed Service Error PDU

This example shows A-XDR encoding of a DLMS PDU, which is generated when the InitiateRequest service cannot be accepted by the DLMS server, because the proposed conformance does not fit the service list of the given server.

Confirmed Service Error is specified as follows:

```
ConfirmedServiceError ::= CHOICE

{

    -- tag 0 is reserved
    initiateError                [1]    ServiceError,
    getStatus                    [2]    ServiceError,
    getNameList                  [3]    ServiceError,
    .                             .       .
    .                             .       .
    terminateUpLoad             [19]    ServiceError

}
```

where ServiceError is as follows:

```
ServiceError ::= CHOICE

{

    .                             .       .
    initiate                     [6]    IMPLICIT ENUMERATED
    -- initiate service error
    {
        other                              (0),
        DLMS-version-too-low               (1), -- proposed DLMS version too low
        incompatible-conformance           (2), -- proposed services not sufficient
        PDU-size-too-short                 (3), -- proposed PDU size too long
        refused-by-the-VDE-Handler         (4)  -- vaa creation impossible or not allowed
    }
    .                             .       .
    .                             .       .

}
```

Therefore, A-XDR encoding of the ConfirmedServiceError PDU with the above conditions is as follows:

```
0E   tag (explicit) of the DLMS PDU CHOICE (ConfirmedServiceError = 14)
01   tag (explicit) of ConfirmedServiceError CHOICE (initiateError = 1)
06   tag (explicit) of ServiceError CHOICE (initiate = 6)
02   encoding of the ENUMERATED value (incompatible-conformance = 2)
```
