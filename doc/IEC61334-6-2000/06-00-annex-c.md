---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Examples of A-XDR encoding for DLMS PDUs (introduction)"
---

# IEC 61334-6:2000

## Annex C

*(informative)*

### Examples of A-XDR encoding for DLMS PDUs

The outermost ASN.1 type of a DLMS PDU is CHOICE. Examples are given only for non-ciphered PDUs, which are specified as follows.

```
DLMSpdu ::=  CHOICE {

    confirmedServiceRequest         [0]          ConfirmedServiceRequest,
    initiateRequest                 [1] IMPLICIT  InitiateRequest,
    getStatusRequest                [2] IMPLICIT  GetStatusRequest,
    getNameListRequest              [3] IMPLICIT  GetNameListRequest,
    getVariableAttributeRequest     [4] IMPLICIT  GetVariableAttributeRequest,
    readRequest                     [5] IMPLICIT  ReadRequest,
    writeRequest                    [6] IMPLICIT  WriteRequest,
    confirmedServiceResponse        [7]          ConfirmedServiceResponse,
    initiateResponse                [8] IMPLICIT  InitiateResponse,
    getStatusResponse               [9] IMPLICIT  GetStatusResponse,
    getNameListResponse             [10] IMPLICIT GetNameListResponse,
    getVariableAttributeResponse    [11]         GetVariableAttributeResponse,
    readResponse                    [12] IMPLICIT ReadResponse,
    writeResponse                   [13] IMPLICIT WriteResponse,
    confirmedServiceError           [14]         ConfirmedServiceError,
    unconfirmedServiceRequest       [15]         UnconfirmedServiceRequest,
    abortRequest                    [16] IMPLICIT AbortRequest,
    unconfirmedWriteRequest         [17] IMPLICIT UnconfirmedWriteRequest,
    unsolicitedServiceRequest       [18]         UnsolicitedServiceRequest,
    informationReportRequest        [19] IMPLICIT InformationReportRequest,
```

Other choices correspond to ciphered PDUs

```
    .
    .
    .
    ded-informationReportRequest    [88] IMPLICIT BYTE STRING
    }
```
