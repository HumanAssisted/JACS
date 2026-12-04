# Untitled string in Agent Schema

```txt
https://hai.ai/schemas/agent/v1/agent.schema.json#/allOf/1/properties/jacsKeyRotationProof/properties/signingAlgorithm
```

The cryptographic algorithm used to create the transition signature (the OLD key's algorithm)

| Abstract            | Extensible | Status         | Identifiable            | Custom Properties | Additional Properties | Access Restrictions | Defined In                                                                             |
| :------------------ | :--------- | :------------- | :---------------------- | :---------------- | :-------------------- | :------------------ | :------------------------------------------------------------------------------------- |
| Can be instantiated | No         | Unknown status | Unknown identifiability | Forbidden         | Allowed               | none                | [agent.schema.json\*](../../schemas/agent/v1/agent.schema.json "open original schema") |

## signingAlgorithm Type

`string`

## signingAlgorithm Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value                         | Explanation |
| :---------------------------- | :---------- |
| `"ring-Ed25519"`              |             |
| `"ed25519"`                   |             |
| `"pq2025"`                    |             |
| `"es256"`                     |             |
| `"mldsa87-ecdsa-p384-sha512"` |             |
