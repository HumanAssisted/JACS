# Signature Schema

```txt
https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/jacsSignature
```

SACRED CRYPTOGRAPHIC COMMITMENT: A signature is a permanent, irreversible cryptographic proof binding the signer to document content. Once signed, the signer cannot deny their attestation (non-repudiation). Signatures should only be created after careful review of document content. The signer is forever accountable for what they sign.

| Abstract            | Extensible | Status         | Identifiable | Custom Properties | Additional Properties | Access Restrictions | Defined In                                                                                |
| :------------------ | :--------- | :------------- | :----------- | :---------------- | :-------------------- | :------------------ | :---------------------------------------------------------------------------------------- |
| Can be instantiated | No         | Unknown status | No           | Forbidden         | Forbidden             | none                | [header.schema.json\*](../../schemas/header/v1/header.schema.json "open original schema") |

## jacsSignature Type

`object` ([Signature](header-properties-signature-1.md))

# jacsSignature Properties

| Property                                            | Type      | Required | Nullable       | Defined by                                                                                                                                                              |
| :-------------------------------------------------- | :-------- | :------- | :------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [agentID](#agentid)                                 | `string`  | Required | cannot be null | [Signature](signature-properties-agentid.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentID")                                 |
| [agentDomain](#agentdomain)                         | `string`  | Optional | cannot be null | [Signature](signature-properties-agentdomain.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentDomain")                         |
| [agentVersion](#agentversion)                       | `string`  | Required | cannot be null | [Signature](signature-properties-agentversion.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentVersion")                       |
| [date](#date)                                       | `string`  | Required | cannot be null | [Signature](signature-properties-date.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/date")                                       |
| [iat](#iat)                                         | `integer` | Required | cannot be null | [Signature](signature-properties-iat.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/iat")                                         |
| [jti](#jti)                                         | `string`  | Required | cannot be null | [Signature](signature-properties-jti.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/jti")                                         |
| [signature](#signature)                             | `string`  | Required | cannot be null | [Signature](signature-properties-signature.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signature")                             |
| [publicKeyHash](#publickeyhash)                     | `string`  | Required | cannot be null | [Signature](signature-properties-publickeyhash.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/publicKeyHash")                     |
| [signingAlgorithm](#signingalgorithm)               | `string`  | Optional | cannot be null | [Signature](signature-properties-signingalgorithm.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signingAlgorithm")               |
| [response](#response)                               | `string`  | Optional | cannot be null | [Signature](signature-properties-response.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/response")                               |
| [responseType](#responsetype)                       | `string`  | Optional | cannot be null | [Signature](signature-properties-responsetype.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/responseType")                       |
| [fields](#fields)                                   | `array`   | Required | cannot be null | [Signature](signature-properties-fields.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/fields")                                   |
| [signatureContentVersion](#signaturecontentversion) | `string`  | Optional | cannot be null | [Signature](signature-properties-signaturecontentversion.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signatureContentVersion") |

## agentID

The id of agent that produced signature

`agentID`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-agentid.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentID")

### agentID Type

`string`

### agentID Constraints

**UUID**: the string must be a UUID, according to [RFC 4122](https://tools.ietf.org/html/rfc4122 "check the specification")

## agentDomain

Optional bare DNS discovery hostname. Authenticated only by jacs-signature-v2; a discovery hint does not establish an independent identity or trust binding. Legacy signatures do not authenticate this metadata.

`agentDomain`

* is optional

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-agentdomain.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentDomain")

### agentDomain Type

`string`

### agentDomain Constraints

**maximum length**: the maximum number of characters for this string is: `253`

**minimum length**: the minimum number of characters for this string is: `1`

**hostname**: the string must be a hostname, according to [RFC 1123, section 2.1](https://tools.ietf.org/html/rfc1123 "check the specification")

## agentVersion

Version of the agent

`agentVersion`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-agentversion.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/agentVersion")

### agentVersion Type

`string`

### agentVersion Constraints

**UUID**: the string must be a UUID, according to [RFC 4122](https://tools.ietf.org/html/rfc4122 "check the specification")

## date

Date

`date`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-date.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/date")

### date Type

`string`

### date Constraints

**date time**: the string must be a date time string, according to [RFC 3339, section 5.6](https://tools.ietf.org/html/rfc3339 "check the specification")

## iat

Issued-at timestamp as Unix epoch seconds.

`iat`

* is required

* Type: `integer`

* cannot be null

* defined in: [Signature](signature-properties-iat.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/iat")

### iat Type

`integer`

### iat Constraints

**minimum**: the value of this number must greater than or equal to: `0`

## jti

Unique signature nonce for replay defense.

`jti`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-jti.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/jti")

### jti Type

`string`

### jti Constraints

**minimum length**: the minimum number of characters for this string is: `1`

## signature

The actual signature, made from the docid,

`signature`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-signature.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signature")

### signature Type

`string`

## publicKeyHash

Hash of the public key to verify signature with.

`publicKeyHash`

* is required

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-publickeyhash.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/publicKeyHash")

### publicKeyHash Type

`string`

## signingAlgorithm

The cryptographic algorithm used to create this signature. MUST be verified explicitly during signature verification.

`signingAlgorithm`

* is optional

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-signingalgorithm.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signingAlgorithm")

### signingAlgorithm Type

`string`

### signingAlgorithm Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value                         | Explanation |
| :---------------------------- | :---------- |
| `"ring-Ed25519"`              |             |
| `"ed25519"`                   |             |
| `"pq2025"`                    |             |
| `"es256"`                     |             |
| `"mldsa87-ecdsa-p384-sha512"` |             |

## response

When prompting an agent, is there text provided with the agreement?

`response`

* is optional

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-response.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/response")

### response Type

`string`

## responseType

Optional way to track disagreement, or agreement. Reject means question not understood or considered relevant.

`responseType`

* is optional

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-responsetype.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/responseType")

### responseType Type

`string`

### responseType Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value        | Explanation |
| :----------- | :---------- |
| `"agree"`    |             |
| `"disagree"` |             |
| `"reject"`   |             |

## fields

fields fields from document which were used to generate signature.

`fields`

* is required

* Type: `string[]`

* cannot be null

* defined in: [Signature](signature-properties-fields.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/fields")

### fields Type

`string[]`

## signatureContentVersion

Canonical signature preimage version. New signatures use jacs-signature-v2, which binds signed field names and signature metadata.

`signatureContentVersion`

* is optional

* Type: `string`

* cannot be null

* defined in: [Signature](signature-properties-signaturecontentversion.md "https://hai.ai/schemas/components/signature/v1/signature.schema.json#/properties/signatureContentVersion")

### signatureContentVersion Type

`string`

### signatureContentVersion Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value                 | Explanation |
| :-------------------- | :---------- |
| `"jacs-signature-v2"` |             |
