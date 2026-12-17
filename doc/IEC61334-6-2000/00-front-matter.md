---
source: "IEC 61334-6:2000"
clause: "Front matter"
title: "Cover, Contents and Foreword"
---

# IEC 61334-6:2000


**INTERNATIONAL STANDARD**

**IEC 61334-6**

First edition
2000-06

---

**Distribution automation using distribution line carrier systems –**

**Part 6: A-XDR encoding rule**

---

IEC

Reference number
CEI/IEC 61334-6:2000


## CONTENTS

| | | Page |
|---|---|---|
| FOREWORD | | 5 |

**Clause**

| Clause | Title | Page |
|---|---|---|
| 1 | Scope and object | 9 |
| 2 | Normative references | 9 |
| 3 | General characteristics of A-XDR | 11 |
| 4 | Structure of an encoding | 11 |
| 5 | Rules for encoding | 17 |
| 5.1 | The Identifier field | 17 |
| 5.2 | The Length field | 19 |
| 5.3 | The Contents field | 19 |
| 6 | Encoding procedures | 21 |
| 6.1 | Encoding of an INTEGER value | 21 |
| 6.2 | Encoding of a BOOLEAN value | 27 |
| 6.3 | Encoding of an ENUMERATED value | 29 |
| 6.4 | Encoding of a BIT STRING value | 29 |
| 6.5 | Encoding of a BYTE STRING value | 31 |
| 6.6 | Encoding of a CHOICE value | 35 |
| 6.7 | Tagged types (implicit, explicit and ASN.1 explicit tagging) | 37 |
| 6.8 | OPTIONAL and DEFAULT components | 41 |
| 6.9 | Encoding of a SEQUENCE value | 43 |
| 6.10 | Encoding of a SEQUENCE OF value | 45 |
| 6.11 | Encoding of the VisibleString type | 49 |
| 6.12 | Encoding of the GeneralizedTime type | 51 |
| 6.13 | Encoding of the ASN.1 NULL type/value | 51 |

| | | Page |
|---|---|---|
| Annex A (informative) Extensibility | | 53 |
| Annex B (informative) ASN.1 types and keywords used in DLMS | | 55 |
| Annex C (informative) Examples of A-XDR encoding for DLMS PDUs | | 57 |

| | | Page |
|---|---|---|
| Figure 1 – The basic BER structure | | 11 |
| Figure 2 – The structure of a constructed BER encoding | | 13 |
| Figure 3 – The structure of a constructed A-XDR encoding | | 13 |
| Figure 4 – Structure of the variable-length integer encoding | | 25 |


**INTERNATIONAL ELECTROTECHNICAL COMMISSION**

---

**DISTRIBUTION AUTOMATION
USING DISTRIBUTION LINE CARRIER SYSTEMS –**

**Part 6: A-XDR encoding rule**

## FOREWORD

1) The IEC (International Electrotechnical Commission) is a worldwide organization for standardization comprising all national electrotechnical committees (IEC National Committees). The object of the IEC is to promote international co-operation on all questions concerning standardization in the electrical and electronic fields. To this end and in addition to other activities, the IEC publishes International Standards. Their preparation is entrusted to technical committees; any IEC National Committee interested in the subject dealt with may participate in this preparatory work. International, governmental and non-governmental organizations liaising with the IEC also participate in this preparation. The IEC collaborates closely with the International Organization for Standardization (ISO) in accordance with conditions determined by agreement between the two organizations.

2) The formal decisions or agreements of the IEC on technical matters express, as nearly as possible, an international consensus of opinion on the relevant subjects since each technical committee has representation from all interested National Committees.

3) The documents produced have the form of recommendations for international use and are published in the form of standards, technical specifications, technical reports or guides and they are accepted by the National Committees in that sense.

4) In order to promote international unification, IEC National Committees undertake to apply IEC International Standards transparently to the maximum extent possible in their national and regional standards. Any divergence between the IEC Standard and the corresponding national or regional standard shall be clearly indicated in the latter.

5) The IEC provides no marking procedure to indicate its approval and cannot be rendered responsible for any equipment declared to be in conformity with one of its standards.

6) Attention is drawn to the possibility that some of the elements of this International Standard may be the subject of patent rights. The IEC shall not be held responsible for identifying any or all such patent rights.

International Standard IEC 61334-6 has been prepared by IEC technical committee 57: Power system control and associated communications.

The text of this standard is based on the following documents:

| FDIS | Report on voting |
|---|---|
| 57/451/FDIS | 57/474/RVD |

Full information on the voting for the approval of this standard can be found in the report on voting indicated in the above table.

This publication has been drafted in accordance with the ISO/IEC Directives, Part 3.

Annexes A, B and C are for information only.

The committee has decided that the contents of this publication will remain unchanged until 2003. At this date, the publication will be

- reconfirmed;
- withdrawn;
- replaced by a revised edition, or
- amended.

