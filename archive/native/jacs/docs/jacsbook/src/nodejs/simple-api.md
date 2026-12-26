# Simplified API

{{#include ../_snippets/node-registry-status.md}}

The simplified API (`@hai.ai/jacs/simple`) provides a streamlined, module-level interface for common JACS operations. It's designed to get you signing and verifying in under 2 minutes.

## Async and synchronous methods

{{#include ../_snippets/node-async-first.md}}

```javascript
// Async (default, recommended -- does not block the event loop)
const signed = await jacs.signMessage({ action: 'approve' });

// Sync (blocks event loop, use in scripts or CLI tools)
const syncSigned = jacs.signMessageSync({ action: 'approve' });
```

## Quick Start

Quickstart creates or loads an identity. Run this example as an ES module
(`.mjs`); `name` and `domain` are required:

```javascript
import * as jacs from '@hai.ai/jacs/simple';

const info = await jacs.quickstart({
  name: 'my-agent',
  domain: 'my-agent.example.com',
});
console.log(info.configPath, info.publicKeyPath, info.privateKeyPath);
const signed = await jacs.signMessage({ action: 'approve', amount: 100 });
const result = await jacs.verify(signed.raw);
console.log(`Valid: ${result.valid}, Signer: ${result.signerId}`);
```

{{#include ../_snippets/quickstart-persistent-agent.md}}
Pass `{ algorithm: 'ed25519' }` to override the default (`pq2025`).

To load an existing agent explicitly, use `load()` instead:

```javascript
const agent = await jacs.load('./jacs.config.json');
const signed = await jacs.signMessage({ action: 'approve', amount: 100 });
```

## When to Use the Simplified API

| Simplified API | JacsAgent Class |
|----------------|-----------------|
| Quick prototyping | Multiple agents in one process |
| Scripts and CLI tools | Complex multi-document workflows |
| MCP tool implementations | Fine-grained control |
| Single-agent applications | Custom error handling |

---

## API Reference

The following operations offer async and explicit synchronous variants:

| Function | Sync Variant | Description |
|----------|-------------|-------------|
| `quickstart(options)` | `quickstartSync(options)` | Create a persistent agent with keys on disk |
| `create(options)` | `createSync(options)` | Create a new agent programmatically |
| `load(configPath)` | `loadSync(configPath)` | Load agent from config file |
| `verifySelf()` | `verifySelfSync()` | Verify agent's own integrity |
| `updateAgent(data)` | `updateAgentSync(data)` | Update agent document |
| `updateDocument(id, data)` | `updateDocumentSync(id, data)` | Update existing document |
| `signMessage(data)` | `signMessageSync(data)` | Sign any JSON data |
| `signFile(path, embed)` | `signFileSync(path, embed)` | Sign a file |
| `verify(doc)` | `verifySync(doc)` | Verify signed document |
| `verifyById(id)` | `verifyByIdSync(id)` | Verify by storage ID |
| `reencryptKey(old, new)` | `reencryptKeySync(old, new)` | Re-encrypt private key |
| `createAgreement(doc, ids, ...)` | `createAgreementSync(doc, ids, ...)` | Create multi-party agreement |
| `signAgreement(doc)` | `signAgreementSync(doc)` | Sign an agreement |
| `checkAgreement(doc)` | `checkAgreementSync(doc)` | Check agreement status |
| `audit(options?)` | `auditSync(options?)` | Run a security audit |

Synchronous helpers (some call the native binding; no suffix is needed):

| Function | Description |
|----------|-------------|
| `verifyStandalone(doc, opts?)` | Verify without loading an agent |
| `getPublicKey()` | Get public key |
| `isLoaded()` | Check if agent is loaded |
| `getDnsRecord(domain, ttl?)` | Get DNS TXT record |
| `getWellKnownJson()` | Get the key document for `/.well-known/jacs-pubkey.json` |
| `trustAgent(json)` | Add agent to trust store |
| `listTrustedAgents()` | List trusted agent IDs |
| `untrustAgent(id)` | Remove from trust store |
| `isTrusted(id)` | Check if agent is trusted |
| `getTrustedAgent(id)` | Get trusted agent's JSON |
| `setKeepKeyUnlocked(keep)` | Keep the [unlocked private key in memory](../advanced/security.md#unlocked-key-in-memory) between signatures; off by default |
| `forgetUnlockedKey()` | Wipe a kept key from memory at once |
| `reset()` | Unload the agent |

---

### quickstart(options)

Create a persistent agent with keys on disk. If `./jacs.config.json` already exists, loads it. Otherwise creates a new agent, saving keys and config to disk. If `JACS_PRIVATE_KEY_PASSWORD` is unset, Node quickstart auto-generates a secure password in-process (`JACS_SAVE_PASSWORD_FILE=true` persists it to `./jacs_keys/.jacs_password`). Call this once before `signMessage()` or `verify()`.

**Parameters:**
- `options` (object, required fields): `{ name: string, domain: string, description?: string, algorithm?: string, configPath?: string }`. Default algorithm: `"pq2025"`. User-facing choices: `"ed25519"`, `"pq2025"`; `"ring-Ed25519"` is accepted as a legacy alias.

**Returns:** `Promise<AgentInfo>` (async) or `AgentInfo` (sync)

```javascript
const info = await jacs.quickstart({
  name: 'my-agent',
  domain: 'my-agent.example.com',
});
console.log(`Agent ID: ${info.agentId}`);
console.log(`Config path: ${info.configPath}`);
console.log(`Public key: ${info.publicKeyPath}`);
console.log(`Private key: ${info.privateKeyPath}`);

// Explicit compatibility identity in a separate config directory
const compatibilityInfo = await jacs.quickstart({
  name: 'my-agent',
  domain: 'my-agent.example.com',
  algorithm: 'ed25519',
  configPath: './compatibility/jacs.config.json',
});

// Sync variant (blocks event loop)
const syncInfo = jacs.quickstartSync({
  name: 'my-agent',
  domain: 'my-agent.example.com',
  algorithm: 'ed25519',
  configPath: './compatibility/jacs.config.json',
});
```

---

### load(configPath?)

Load a persistent agent from a configuration file. Use this instead of `quickstart(options)` when you want to load a specific config file explicitly.

**Parameters:**
- `configPath` (string, optional): Path to jacs.config.json (default: "./jacs.config.json")

**Returns:** `Promise<AgentInfo>` (async) or `AgentInfo` (sync)

```javascript
const info = await jacs.load('./jacs.config.json');
console.log(`Agent ID: ${info.agentId}`);

// Sync variant
const syncInfo = jacs.loadSync('./jacs.config.json');
```

---

### isLoaded()

Check if an agent is currently loaded.

**Returns:** boolean

```javascript
if (!jacs.isLoaded()) {
  await jacs.load('./jacs.config.json');
}
```

---

### getAgentInfo()

Get information about the currently loaded agent.

**Returns:** `AgentInfo` or null if no agent is loaded

```javascript
const info = jacs.getAgentInfo();
if (info) {
  console.log(`Agent: ${info.agentId}`);
}
```

---

### verifySelf()

Verify the loaded agent's own integrity (signature and hash).

**Returns:** `Promise<VerificationResult>` (async) or `VerificationResult` (sync)

**Throws:** Error if no agent is loaded

```javascript
const result = await jacs.verifySelf();
if (result.valid) {
  console.log('Agent integrity verified');
} else {
  console.log('Errors:', result.errors);
}
```

---

### signMessage(data)

Sign arbitrary data as a JACS document.

**Parameters:**
- `data` (any): Object, array, string, or any JSON-serializable value

**Returns:** `Promise<SignedDocument>` (async) or `SignedDocument` (sync)

**Throws:** Error if no agent is loaded

```javascript
// Async (recommended)
const signed = await jacs.signMessage({
  action: 'transfer',
  amount: 500,
  recipient: 'agent-123'
});

// Sync
const syncSigned = jacs.signMessageSync({
  action: 'transfer',
  amount: 500,
  recipient: 'agent-123'
});

console.log(`Document ID: ${signed.documentId}`);
console.log(`Signed by: ${signed.agentId}`);
```

---

### signFile(filePath, embed?)

Sign a file with optional content embedding.

**Parameters:**
- `filePath` (string): Path to the file to sign
- `embed` (boolean, optional): If true, embed file content in the document (default: false)

**Returns:** `Promise<SignedDocument>` (async) or `SignedDocument` (sync)

```javascript
// Reference only (stores hash)
const signed = await jacs.signFile('contract.pdf', false);

// Embed content (creates portable document)
const embedded = await jacs.signFile('contract.pdf', true);
```

Without embedding, `verify()` needs the file in the agent's data directory. An
ephemeral agent can only attach a file with `embed` set to `true`. The call
fails if the file cannot be read.

---

### verify(signedDocument)

Verify a signed document and extract its content.

**Parameters:**
- `signedDocument` (string): The JSON string of the signed document

**Returns:** `Promise<VerificationResult>` (async) or `VerificationResult` (sync)

```javascript
const result = await jacs.verify(signedJson);

if (result.valid) {
  console.log(`Signed by: ${result.signerId}`);
  console.log(`Data: ${JSON.stringify(result.data)}`);
} else {
  console.log(`Invalid: ${result.errors.join(', ')}`);
}
```

---

### verifyStandalone(signedDocument, options?)

Verify a signed document **without** loading an agent. Use when you only need to verify (e.g. a lightweight API). Does not use the global agent.

**Parameters:**
- `signedDocument` (string): The signed JACS document JSON
- `options` (object, optional): `{ keyResolution?, dataDirectory?, keyDirectory? }`

**Returns:** `VerificationResult` (synchronous native verification)

```javascript
const result = jacs.verifyStandalone(signedJson, { keyResolution: 'local', keyDirectory: './keys' });
console.log(result.valid, result.signerId);
```

---

### HTTP protocol helpers (`JacsSimpleAgent` instances)

The module-level async API focuses on durable documents. Request-bound HTTP
auth and signed event methods live on the synchronous instance class:

```javascript
import { JacsSimpleAgent } from '@hai.ai/jacs';

const agent = JacsSimpleAgent.ephemeral('ed25519');
const body = '{"action":"approve"}';
const authorization = agent.buildRequestAuthHeader(
  'POST',
  'https://api.example.com/v1/jobs?mode=strict',
  body,
  'jobs-api',
);

const envelope = agent.signResponse(JSON.stringify({ decision: 'allow' }));
const signerId = JSON.parse(envelope).jacsSignature.agentID;
const keys = JSON.stringify({ [signerId]: agent.getPublicKeyPem() });
const verified = JSON.parse(agent.unwrapSignedEvent(envelope, keys));
if (!authorization.startsWith('JACS v2.') || !verified.verified) {
  throw new Error('protocol verification failed');
}
```

- `buildRequestAuthHeader(method, url, body, audience)` binds the normalized method,
  absolute URL including query, exact UTF-8 body bytes, audience, signer/key,
  issue time, and nonce. Stringify the final request body first and send it
  unchanged.
- `signResponse(payloadJson)` returns a `2.0.0` envelope whose
  `jacs-response-v2` signature covers payload and all metadata.
- `unwrapSignedEvent(eventJson, serverKeysJson)` returns JSON containing
  verified `data`, `signerId`, `timestamp`, `algorithm`, and `documentId`.
  Plain/unsigned input, legacy payload-only envelopes, unknown signers, and any
  mutation throw; it never successfully returns `verified: false`.

The server key map is the application's configured trust decision. Signature
verification proves possession of the corresponding key, not a real-world
identity by itself.

Legacy no-argument `buildAuthHeader()` remains available for compatibility and
emits a WARN. Migrate both peers to v2; strict deployments can reject the
legacy method with `JACS_REJECT_UNBOUND_AUTH_HEADER=true`. See
[Security](../advanced/security.md#request-bound-http-authorization).

---

### signText(path, options?)

Append a YAML-bodied JACS signature block to the end of a markdown or text file. The file content (everything before the first signature block) is preserved byte-for-byte; multi-signer files are unordered. Returns a Promise containing the signing report.

**Parameters:** `path` (string): file to sign in place; `options` may contain
`noBackup?: boolean` (default false).

**Returns:** `Promise<any>` — the native signing report

**Throws:** `MarkerCollision` error if the file contains a column-zero `-----BEGIN JACS SIGNATURE-----` outside a valid block.

```typescript
await jacs.signText('README.md');
```

---

### verifyText(path, options?)

Verify all signature blocks in a text file. Permissive by default — missing signatures are a typed status, not an error.

**Parameters:**
- `path` (string)
- `options` (object, optional): `{ strict?: boolean, keyDir?: string }`. When `strict` is true, the Promise rejects with a `MissingSignature`-bearing error if the file is unsigned. `keyDir` is a directory of `<signer_id>.public.pem` files used in addition to the local trust store.

**Returns:** `Promise<VerifyTextResult>` — `.valid` is `true` when every signature is valid for the text as it is now; `.signatures` lists per-signer outcomes; `.status` is `'signed' | 'hash_mismatch' | 'invalid_signature' | 'missing_signature' | 'malformed'`. Check `.valid` and who signed: [`signed` alone is no proof](../guides/inline-text-signing.md#file-status).

```typescript
const result = await jacs.verifyText('README.md');
console.log(result.valid);  // true
console.log(result.signatures.filter((s) => s.status === 'valid').map((s) => s.signer_id));  // who signed

// Strict — Promise rejects on missing signature
try {
  await jacs.verifyText('UNSIGNED.md', { strict: true });
} catch (err) {
  if (/MissingSignature/.test(err.message)) {
    console.log('not signed');
  } else {
    throw err;
  }
}
```

See the [inline text signing guide](../guides/inline-text-signing.md) for the full feature set.

---

### signImage(path, out, options?)

Embed a JACS signature inside a PNG, JPEG, or WebP image. The signature lives in a metadata chunk (PNG iTXt / JPEG APP11 / WebP XMP).

**Parameters:**
- `path` (string): input image
- `out` (string): output path
- `options` (object, optional): `{ robust?: boolean, refuseOverwrite?: boolean }`. `robust` hides the signature in the pixels of a PNG, where it survives a metadata strip (off by default; a JPEG gets a standard signature and the report says `robust: false`; WebP deferred). `refuseOverwrite` rejects with `AlreadySigned` if the input already carries a signature.

**Returns:** `Promise<any>` — the native signing report

```typescript
await jacs.signImage('photo.png', 'signed.png');
```

---

### verifyImage(path, options?)

Verify the embedded signature on an image. Same permissive / strict model as `verifyText`.

**Parameters:** as for `verifyText`.

**Returns:** `Promise<VerifyImageResult>` — require `.status` to be `'valid'`, and check who signed in `.signer_id`. The other statuses are `'hash_mismatch'`, `'invalid_signature'`, `'key_not_found'`, `'missing_signature'` and `'unsupported_format'`. A malformed signature gives an object with the reason, `{ malformed: string }`, as the status. `.signer_id` is also set for `'key_not_found'`, so it is no proof on its own.

```typescript
const v = await jacs.verifyImage('signed.png');
console.log(v.status, v.signer_id);  // 'valid', and who signed
```

See the [media signing guide](../guides/media-signing.md) for the full feature set.

---

### extractMediaSignature(path, options?)

Extract the embedded signature payload **without verifying** it.

**Parameters:**
- `path` (string)
- `options` (object, optional): `{ rawPayload?: boolean }` — when `true`, returns the base64url wire form instead of decoded JSON.

**Returns:** `Promise<string | null>` — serialized JSON by default, base64url
when `rawPayload: true`, or `null` when no payload is found.

```typescript
const payloadJson = await jacs.extractMediaSignature('signed.png');
if (payloadJson !== null) console.log(JSON.parse(payloadJson));
// Extraction does not verify the signature.
```

---

### audit(options?)

Run a read-only security audit and health checks. Returns an object with `risks`, `health_checks`, `summary`, and `overall_status`. Does not require a loaded agent; does not modify state.

**Parameters:** `options` (object, optional): `{ configPath?, recentN? }`

**Returns:** `Promise<object>` (async) or `object` (sync)

See [Security Model -- Security Audit](../advanced/security.md#security-audit-audit) for full details and options.

```javascript
const result = await jacs.audit();
console.log(`Risks: ${result.risks.length}, Status: ${result.overall_status}`);
```

---

### updateAgent(newAgentData)

Update the agent document with new data and re-sign it.

This function expects a **complete agent document** (not partial updates). Use `exportAgent()` to get the current document, modify it, then pass it here.

**Parameters:**
- `newAgentData` (object|string): Complete agent document as JSON string or object

**Returns:** `Promise<string>` (async) or `string` (sync) -- The updated and re-signed agent document

```javascript
const agentDoc = JSON.parse(jacs.exportAgent());
agentDoc.jacsAgentType = 'hybrid';
const updated = await jacs.updateAgent(agentDoc);
```

---

### updateDocument(documentKey, newDocumentData, attachments?, embed?)

Update an existing document with new data and re-sign it.

**Parameters:**
- `documentKey` (string): Stored document key, `${jacsId}:${jacsVersion}`
- `newDocumentData` (object|string): Updated document as JSON string or object
- `attachments` (string[], optional): Array of file paths to attach
- `embed` (boolean, optional): If true, embed attachment contents

**Returns:** `Promise<SignedDocument>` (async) or `SignedDocument` (sync)

```javascript
const original = await jacs.signMessage({ status: 'pending', amount: 100 });
const doc = JSON.parse(original.raw);
doc.content.status = 'approved';
const documentKey = `${doc.jacsId}:${doc.jacsVersion}`;
const updated = await jacs.updateDocument(documentKey, doc);
```

---

### exportAgent()

Export the current agent document for sharing or inspection.

**Returns:** string -- The agent JSON document (synchronous, no suffix needed)

```javascript
const agentDoc = jacs.exportAgent();
const agent = JSON.parse(agentDoc);
console.log(`Agent type: ${agent.jacsAgentType}`);
```

---

### getDnsRecord(domain, ttl?)

Return the DNS TXT record for the loaded agent as one zone-file line. Synchronous, no suffix needed.

The form of a DNS provider wants the name and the bare value separately.
`getSetupInstructionsSync(domain)` returns them as `dns_owner` and `dns_record_value`.
In the current source, `create()` with a `domain` also returns them, as
`dnsRecordName` and `dnsRecordValue`.

Versions up to 0.17.0 return a line with the wrong digest, which verifiers refuse.
Use `getSetupInstructionsSync()` there.

**Parameters:** `domain` (string, a DNS name such as `agent.example.com`, without scheme, port or path), `ttl` (number, optional, default 3600)

**Returns:** string

---

### getWellKnownJson()

Return the public key document to serve at `/.well-known/jacs-pubkey.json`. Synchronous, no suffix needed.

It describes the current version of the agent, so serve a new copy after every change of the agent, for example a key rotation.

Versions up to 0.17.0 return no `agentVersion` and not the signing algorithm, so verifiers refuse the document.

**Returns:** object with `publicKey` (PEM), `publicKeyHash`, `algorithm` (the signing algorithm), `agentId`, `agentVersion` and `timestamp`

---

### getPublicKey()

Get the loaded agent's public key in PEM format. Synchronous, no suffix needed.

**Returns:** string -- PEM-encoded public key

```javascript
const pem = jacs.getPublicKey();
console.log(pem);
```

---

## Type Definitions

### AgentInfo

```typescript
interface AgentInfo {
  agentId: string;      // Agent's UUID
  name: string;         // Agent name from config
  publicKeyPath: string; // Path to public key file
  configPath: string;   // Path to loaded config
}
```

### SignedDocument

```typescript
interface SignedDocument {
  raw: string;          // Full JSON document with signature
  documentId: string;   // Document's UUID (jacsId)
  agentId: string;      // Signing agent's ID
  timestamp: string;    // ISO 8601 timestamp
}
```

### VerificationResult

```typescript
interface VerificationResult {
  valid: boolean;       // True if signature verified
  data?: any;           // Extracted document content
  signerId: string;     // Agent who signed
  timestamp: string;    // When it was signed
  attachments: Attachment[];  // File attachments
  errors: string[];     // Error messages if invalid
  unsignedSections?: string[];  // Top-level sections that the signature does not cover
}
```

### Attachment

```typescript
interface Attachment {
  filename: string;     // Original filename
  mimeType: string;     // MIME type
  hash: string;         // SHA-256 hash
  embedded: boolean;    // True if content is embedded
  content?: Buffer;     // Embedded content (if available)
}
```

---

## Complete Example

```javascript
import * as jacs from '@hai.ai/jacs/simple';

// Load agent
const agent = await jacs.load('./jacs.config.json');
console.log(`Loaded agent: ${agent.agentId}`);

// Verify agent integrity
const selfCheck = await jacs.verifySelf();
if (!selfCheck.valid) {
  throw new Error('Agent integrity check failed');
}

// Sign a transaction
const transaction = {
  type: 'payment',
  from: agent.agentId,
  to: 'recipient-agent-uuid',
  amount: 250.00,
  currency: 'USD',
  memo: 'Q1 Service Payment'
};

const signed = await jacs.signMessage(transaction);
console.log(`Transaction signed: ${signed.documentId}`);

// Verify the transaction (simulating recipient)
const verification = await jacs.verify(signed.raw);

if (verification.valid) {
  console.log(`Payment verified from: ${verification.signerId}`);
  console.log(`Amount: ${verification.data.amount} ${verification.data.currency}`);
} else {
  console.log(`Verification failed: ${verification.errors.join(', ')}`);
}

// Sign a file
const contractSigned = await jacs.signFile('./contract.pdf', true);
console.log(`Contract signed: ${contractSigned.documentId}`);

// Update agent metadata
const agentDoc = JSON.parse(jacs.exportAgent());
agentDoc.jacsAgentType = 'ai';
const updatedAgent = await jacs.updateAgent(agentDoc);
console.log('Agent metadata updated');

// Share public key
const publicKey = jacs.getPublicKey();
console.log('Share this public key for verification:');
console.log(publicKey);
```

---

## MCP Integration

Use the simplified API inside a real MCP SDK handler. The [MCP chapter](mcp.md)
shows `ListToolsRequestSchema` and `CallToolRequestSchema`, transport setup, and
peer policy. A tool can return `signed.raw` as MCP text content, but signing a
tool result alone does not authenticate the transport or authorize its caller.

---

## Error Handling

```javascript
import * as jacs from '@hai.ai/jacs/simple';

try {
  await jacs.load('./missing-config.json');
} catch (e) {
  console.error('Config not found:', e.message);
}

try {
  // Will fail if no agent loaded
  await jacs.signMessage({ data: 'test' });
} catch (e) {
  console.error('No agent:', e.message);
}

try {
  await jacs.signFile('/nonexistent/file.pdf');
} catch (e) {
  console.error('File not found:', e.message);
}

// With a loaded agent, invalid documents return valid:false; setup failures may throw
const result = await jacs.verify('invalid json');
if (!result.valid) {
  console.error('Verification errors:', result.errors);
}
```

---

## See Also

- [Basic Usage](basic-usage.md) - JacsAgent class usage
- [API Reference](api.md) - Complete JacsAgent API
- [MCP Integration](mcp.md) - Model Context Protocol
