---
source: "IEC 61334-6:2000"
clause: "Annex C"
section: "Annex C"
title: "Example 5 - Variable Access Services"
---

# IEC 61334-6:2000

## Example 5 – Variable Access Services

A DLMS Named Variable is specified as follows:

```
Dummy_NamedVariable ::=  NamedVariable

{
    Variable-Name          0x0010,
    Scope-Of-Access        VDE-specific,
    Scope-May-Change       FALSE,
    Lifetime               VDE,
    Type-Description       Dummy_Type,
    Read-Write Flag        READ-WRITE
    Available              TRUE

}
Dummy_Type ::=  SEQUENCE

{
    Number_Of_Counters  Unsigned8,
    Counter_Values             SEQUENCE OF Unsigned16

}
```

For the purpose of examples for ReadRequest and ReadResponse services, referencing to this Dummy_NamedVariable, we can suppose that we have this variable within our VDE with the following values:

```
        Number_Of_Counters = 2
```

The Counters SEQUENCE OF contains two values as follows:

```
        Counter_Value_1     = 318 (= 0x013E)
        Counter_Value_2     = 715 (= 0x02CB)
```

This Named Variable will be used in the following examples.


### Example 5.1 – Read a Named Variable without detailed access

The ReadRequest Service is specified as follows:

```
    ReadRequest ::=  SEQUENCE OF VariableAccessSpecification
```

where

```
    VariableAccessSpecification ::=  CHOICE

{
    variable-name                [2]    IMPLICIT ObjectName,
    detailed-access              [3]    IMPLICIT SEQUENCE
        {
            variable-name             ObjectName,
            detailed-access           DetailedAccess
        }

}
```

For the moment, the focus is on access without detailed access. A-XDR encoding of the ReadRequest PDU, asking for the value of the Dummy_NamedVariable is, thus, as follows:

```
05   tag (explicit) of the DLMS PDU CHOICE (ReadRequest = 15)
01   length for the (variable length) SEQUENCE OF (=1)
02   tag (explicit) of VariableAccessSpecification CHOICE (variable-name = 2)
00
10   encoding of the variable reference ObjectName (VariableName = 0x0010)
```

The response for this request (when the request can be accepted) is a ReadResponse message. It is specified as follows:

```
ReadResponse ::=      SEQUENCE OF CHOICE {
    data                     [0] Data,
    data-access-error        [1] IMPLICIT  DataAccessError
}
where

Data ::=       CHOICE{
    array                    [1] IMPLICIT   SEQUENCE OF Data,
    structure                [2] IMPLICIT   SEQUENCE OF Data,

    .                         .             .
    unsigned                 [17] IMPLICIT  Unsigned8,
    long-unsigned            [18] IMPLICIT  Unsigned16,}20)
```

**Footnotes**

20) For the moment, we need only these CHOICEs.


A-XDR encoding of the ReadResponse PDU containing the Dummy_NamedVariable with the given values is as follows:

```
0C   tag (explicit tag) of the DLMS PDU CHOICE (ReadResponse = 12)
01   length for the variable length SEQUENCE OF CHOICE of ReadResponse (1)
00   tag (explicit) of the CHOICE (the selected element is [0] Data)
02   tag (explicit) of the CHOICE of Data (the selected element is [2] structure)
02   length for the variable length SEQUENCE OF Data (CHOICE)
     (the structure has two members)
11   tag (explicit) of the first component of the structure ([17] Unsigned8)
02   encoded value of Number_Of_Counters (= 2)
01   tag (explicit) of the second component of the structure ([1], array)
02   length of the array (SEQUENCE OF Data (CHOICE))
     (= 2, there are two Data in the array)
12   tag (explicit) of the first Data ([18] Unsigned16)
01
3E   encoded value of Counter_Value_1 (=0x013E)
12   tag (explicit) of the second Data ([18] Unsigned16)
02
CB   encoded value of Counter_Value_2 (=0x02CB)
```
