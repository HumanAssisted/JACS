# Untitled string in Signature Schema

```txt
https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentDomain
```

Optional bare DNS discovery hostname. Authenticated only by jacs-signature-v2; a discovery hint does not establish an independent identity or trust binding. Legacy signatures do not authenticate this metadata.

| Abstract            | Extensible | Status         | Identifiable            | Custom Properties | Additional Properties | Access Restrictions | Defined In                                                                                                    |
| :------------------ | :--------- | :------------- | :---------------------- | :---------------- | :-------------------- | :------------------ | :------------------------------------------------------------------------------------------------------------ |
| Can be instantiated | No         | Unknown status | Unknown identifiability | Forbidden         | Allowed               | none                | [signature.schema.json\*](../../schemas/components/signature/v1/signature.schema.json "open original schema") |

## agentDomain Type

`string`

## agentDomain Constraints

**maximum length**: the maximum number of characters for this string is: `253`

**minimum length**: the minimum number of characters for this string is: `1`

**hostname**: the string must be a hostname, according to [RFC 1123, section 2.1](https://tools.ietf.org/html/rfc1123 "check the specification")
