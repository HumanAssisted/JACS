# Agents


To use JACS you create an `Agent`  and then use it to create docoments that conform to the JACS `Header` format.

First, create a json document that follows the schema for an agent, and use it in the library to start building other things.



```
{
  "$schema": "https://hai.ai/schemas/agent/v1/agent-schema.json",
  "name": "Agent Smith",
  "agentType": "ai",
  "description": "An agent without keys, id or version",
  "favorite-snack": "mango"
}

```

An id, version etc, will be created  when you load the file from the command line

    jacs-compat agent create ./examples/raw/mysecondagent.new.json --create-keys true

Your agent will look something like this and you will have also created keys. The agent is self-signed and all the fields are hashed.
There is also a public and private key created in the directory set with `jacs_key_directory`. DO NOT use the keys included in the repo.


```
{
  "$schema": "https://hai.ai/schemas/agent/v1/agent-schema.json",
  "agentType": "ai",
  "description": "An agent without keys, id or version",
  "jacsId": "809750ec-215d-440f-9e03-f71114924a1d",
  "jacsOriginalDate": "2024-04-11T05:40:15.934777+00:00",
  "jacsOriginalVersion": "8675c919-cb3a-40c8-a716-7f8e04350651",
  "jacsSha256": "45c7af0a701a97907926910df7005a0a69e769380314b1daf15c7186d3c7263f",
  "jacsSignature": {
    "agentID": "809750ec-215d-440f-9e03-f71114924a1d",
    "agentVersion": "8675c919-cb3a-40c8-a716-7f8e04350651",
    "date": "2024-04-11T05:40:15.949350+00:00",
    "fields": [
      "$schema",
      "agentType",
      "description",
      "jacsId",
      "jacsOriginalDate",
      "jacsOriginalVersion",
      "jacsVersion",
      "jacsVersionDate",
      "name"
    ],
    "publicKeyHash": "d7c385dec55a072476b6331058ea96efd1e13eac20fa637b62f2de2522fcab6f",
    "signature": "base64-ed25519-signature",
    "signingAlgorithm": "ring-Ed25519",
    "signatureContentVersion": "jacs-signature-v2"
  },
  "jacsVersion": "8675c919-cb3a-40c8-a716-7f8e04350651",
  "jacsVersionDate": "2024-04-11T05:40:15.934777+00:00",
  "name": "Agent Smith"
}

```

You can verify you are set up with this command:

    jacs-compat agent verify  -a ./examples/agent/fe00bb15-8c7f-43ac-9413-5a7bd5bb039d\:1f639f69-b3a7-45d5-b814-bc7b91fb3b97.json

To make it easier to use, add `jacs_agent_id_and_version` to your config and you can just run

    jacs-compat agent verify


## Role-based keyring and the ecosystem compatibility key

Native creation supports two key roles; the compatibility key can be omitted:

- `native_root` — defaults to `pq2025`; opt-in RFC 10073
  `mldsa87-ecdsa-p384-sha512` (current source) and explicit Ed25519 creation
  are supported. Rotation preserves the algorithm unless explicitly upgraded;
  downgrades from PQ or composite are rejected.
- `ecosystem_signing` (`ES256` / ECDSA P-256) — a compatibility credential
  for ecosystems that require classical P-256 signatures (JWKS, DID
  documents, A2A agent cards, and targeted content exports). It never signs
  native JACS documents.

New agents (`jacs-compat init`, `jacs-compat quickstart`, `jacs-compat agent create`) mint the
compatibility key eagerly. Roles are recorded in
`jacs_keys/jacs.keyring.json` (metadata only, no secrets); the ES256
private key is encrypted at rest with the same AES-256-GCM + Argon2id
envelope and 0600 permissions as the native root key.

Opt out for minimal or air-gapped agents:

    jacs-compat init --no-compat-key
    jacs-compat agent create --create-keys true --no-compat-key

Existing agents never gain key material on load. Migrate explicitly:

    jacs-compat agent add-compat-key

Running it twice is a typed error — there is no silent re-mint, and ES256
key rotation is out of scope for P2.

## DNS fingerprinting (TXT)

Publish a TXT binding your agent ID to the SHA-256 fingerprint of its public key.

Record name:

```
_v1.agent.jacs.<domain>.
```

TXT value:

```
v=jacs; jacs_agent_id=<GUID>; alg=SHA-256; enc=base64; jac_public_key_hash=<digest>
```

A zone file has quotation marks around the value. The form of a DNS provider wants
the value without them.

Emit commands (strict DNS by default):

```bash
jacs-compat agent dns --agent-file ./jacs/agent/<ID:VERSION>.json --domain <example.com>
```

During DNS propagation (allow embedded fallback):

```bash
jacs-compat agent dns --agent-file ./jacs/agent/<ID:VERSION>.json --domain <example.com> \
  --provider cloudflare --encoding base64 --no-dns

jacs-compat agent verify -a ./jacs/agent/<ID:VERSION>.json --no-dns
```

Troubleshooting (DNSSEC):

```bash
dig +dnssec TXT _v1.agent.jacs.<domain>.
delv TXT _v1.agent.jacs.<domain>.
kdig +dnssec TXT _v1.agent.jacs.<domain>.
drill -DNSSEC TXT _v1.agent.jacs.<domain>.
```
