## 0.18.0 (proposed, unreleased)

- Python `JacsClient` (`sign_text`, `verify_text`, `sign_image`, `verify_image`,
  `extract_media_signature`) and the Python MCP tools built on top of it now
  work for persistent agents loaded from disk by sharing the live native
  `Agent` state (identity, generated quickstart passwords, updates, key
  rotations, and unlocked-key policy) via `SimpleAgent::from_shared_agent`,
  instead of failing with `AttributeError` or diverging via a second config load.
- FastAPI `JacsMiddleware` response signing now preserves repeated response
  headers (such as multiple `Set-Cookie` headers) instead of collapsing them
  through `dict(response.headers)`.
- `wasm-pack build --profiling` now keeps function names for readable browser
  stack traces. The browser release build is unchanged.
- `cargo build --profile fast-release` gives contributors an optimized,
  incremental build with file and line numbers in backtraces. See
  [developer commands](docs/developer-commands.md#faster-optimized-rebuilds-with-debug-information).
- Require `fips204` 0.5.1 or later for ML-DSA signing and verification,
  including the ML-DSA component of hybrid signatures. This addresses
  [RUSTSEC-2026-0682](https://github.com/RustSec/advisory-db/blob/main/crates/fips204/RUSTSEC-2026-0682.md).
- The portable CLI adds `jacs a2a mcp` for a dedicated Agent Card session.
  A `pq2025` issuer can sign directly. A hybrid or PQ issuer can provision
  independent encrypted keys scoped to one card URI and an expiration.
  The peer can use ML-DSA-87 or explicitly selected ES256. Check the compiled
  profiles with `jacs a2a capabilities`. Local retirement works even after
  both adapters have been disabled. Existing MCP profiles are unchanged.
- The lifecycle verifier remembers the algorithm for each operation,
  signature profile and purpose. Temporarily unbinding that combination
  cannot authorize a later downgrade. Other profiles retain their own
  policies. Existing key formats and signed bytes are unchanged.
- Callers can opt into `StructuralLifecycleState::genesis_with_hybrid_authority`
  to require a composite root and active status keys, with composite or
  SLH-DSA-SHA2-256s recovery at genesis. Later recovery additions must be
  composite. Store that choice with the trusted anchor and apply it on
  replay. Existing key selection defaults are unchanged.
- Native request authentication can verify an explicit registered algorithm
  alongside the trusted key. The new verifier leaves nonce consumption
  to the host's replay store.
- `make check` now checks the dependencies reachable from `jacs-core` in
  both workspaces for prohibited RSA and TLS providers. Native `jsonschema`
  keeps IDNA validation with its default features off. The native retriever
  preserves the origin of nested HTTP references and checks authorization
  even when a remote schema is cached.
- Raise the `fips204` requirement to 0.5.2 for
  [RUSTSEC-2026-0707](https://rustsec.org/advisories/RUSTSEC-2026-0707). On some
  targets, earlier versions could compile signing into branches on secret
  values. The advisory found none in its x86_64, aarch64 or wasm32 builds. Keys,
  signatures and formats are unchanged. The held SurrealDB adapter moves to
  `ammonia` 4.2.7 for RUSTSEC-2026-0716.
- Release CLI binaries use thin link-time optimization. On Linux x86_64 the
  binary goes from 11.0 MB to 7.7 MB, and most signing and verification is 3 to
  9% faster. `pq2025` signing is about 6% slower than before, because of the
  `fips204` update.
- The Python `dev` extra no longer installs Pillow. Its latest release, 13.0.0,
  has an open advisory (GHSA-rr9w-vmjp-9cg9), and only the image tests used it.
  They now use embedded images. The Node development lockfile moves to
  `es-toolkit` 1.54.0, `hono` 4.13.28 and `semver` 7.8.6 to clear three
  advisories. Published packages don't include those versions.
- The npm release can now publish `@hai.ai/jacs` with one package per platform,
  so that npm downloads only the library for the machine at hand. On macOS arm64
  that is 9.7 MB to download and 23.5 MB installed, compared with 59.6 MB and
  165.6 MB for 0.17.0. The names, versions and imports that an application uses
  stay the same. The layout needs a
  [one-time npm setup](RELEASING.md#one-package-per-platform); until it is
  selected, releases keep the single package with all libraries. Once it is
  selected:
  - `node_modules` that is copied to another operating system or processor, for
    example from a Mac into a container or to AWS Lambda, needs the library of
    that platform. `npm ci --os=linux --cpu=x64 --libc=glibc` installs it.
  - `npm install --omit=optional` leaves the library out. One more command adds
    it. The [README](archive/native/jacsnpm/README.md#native-libraries) has the
    commands for npm, pnpm, Yarn and Bun.
  - A private registry or an allowlist must offer up to six more packages,
    `@hai.ai/jacs-<platform>`.
  - The Node libraries no longer contain the names of internal functions, so
    native profilers and backtraces show addresses. A build from source keeps the
    names. The Python and Go libraries and the CLI and MCP programs are unchanged.
- When the Node package finds no native library for the platform, the error now
  names what is missing and the exact command that adds it. Its code is still
  `MODULE_NOT_FOUND`.
- On Linux, the Node package no longer takes a missing or incomplete process report
  for musl. Embedded runtimes and small glibc containers can have such a report,
  and the package then looked for the wrong library.
- After each npm release, the workflow now requires a verified provenance
  attestation of every published package. `npm audit signatures` alone accepts a
  package that has none.
- JACS now gives the same DNS record and key document everywhere, the ones that
  its verifiers accept: the TXT record `_v1.agent.jacs.<domain>` with the SHA-256
  of the raw public key, and `/.well-known/jacs-pubkey.json`.
  - **Publish again** if you used the record from `get_dns_record()` (Python),
    `getDnsRecord()` (Node.js), `GetDnsRecord()` (Go) or `jacs-compat agent create`,
    or the document from `get_well_known_json()`, `getWellKnownJson()` or the setup
    instructions. The records of the helpers held another hash of the key, and the
    record of `agent create` had no agent ID. The documents lacked the agent version
    and the signing algorithm. JACS verifiers refused them. In Go,
    `GetWellKnownJson()` never returned. Records from the setup instructions, from
    agent creation through a library and from `jacs-compat agent dns` were right and
    stay valid.
  - The setup instructions now contain the complete key document and name its path,
    `/.well-known/jacs-pubkey.json`. The three fields that were there before remain.
    The summary says to serve the document again after every update of the agent
    and every key rotation.
  - `dns_record` of a new agent is still a whole zone-file line. The name and the
    bare value, which the form of a DNS provider wants, are now beside it:
    `dns_record_name` and `dns_record_value` in Python and in the JSON of the
    bindings, `dnsRecordName` and `dnsRecordValue` in Node.js, `DNSRecordName` and
    `DNSRecordValue` in Go, and two methods of `AgentInfo` in Rust. `quickstart()` in
    Python and Node.js also gives them when it creates the agent.
  - In the document of `get_well_known_json()`, `getWellKnownJson()` and
    `GetWellKnownJson()`, `algorithm` is now the signing algorithm, because verifiers
    read it as that. It was always `SHA-256` before. The other fields keep their
    meaning.
  - The portable CLI adds `jacs dns --public-identity FILE --domain DOMAIN [--json]`.
    It shows the name and the value and needs no password. `jacs-core` has the
    builder in `dns_record`.
  - `jacs-compat agent dns` and `jacs-compat agent create` also print the name and
    the value on their own lines. `agent create` prints the record after the agent
    has its ID; before, the record had no agent ID.
  - The Rust DNS functions that take a public key accept PEM text and SPKI DER, the
    form of OpenSSL and other tools, as well as raw bytes. All give the digest of the
    raw key. A record with the digest of the PEM text itself no longer matches a key
    given as PEM. JACS never wrote such records.
  - PEM text or SPKI without a key that JACS supports is now an error in the
    fallible `try_pubkey_digest_b64`, `try_pubkey_digest_hex`, and
    `try_pubkey_digest_sha256_bytes` functions (as well as `build_agent_dns_record`
    and DNS verification). The existing `pubkey_digest_b64`, `pubkey_digest_hex`,
    and `pubkey_digest_sha256_bytes` functions keep their infallible `0.17.0`
    signatures for downstream compatibility while still unwrapping valid PEM/SPKI
    inputs to raw key bytes.
  - The setup instructions, the record helpers and `jacs-compat agent dns` now refuse
    a domain that is not a DNS name, such as `https://agent.example.com` or an empty
    text. Verifiers never accepted the record they gave for it. Use
    `agent.example.com`. The configured domain of an agent may still be an origin or an
    address: the record is then that of the DNS name in it, if there is one. In Go,
    the error of these functions and of `GetWellKnownJson()` now names the reason.
  - `jacs-compat agent dns` ends with an error message if the domain, the agent or its
    public key is missing. Before, it panicked, or it used an empty domain from the configuration.
  - The provider commands of the setup instructions and of `jacs-compat agent dns`
    quote every name and value for the shell. The commands for ordinary records do
    not change. The Azure zone never ends with a dot.
  - JACS and haiai share one [set of test vectors](tests/fixtures/README.md) for
    the record.
- A native agent can keep its private key unlocked between signatures, which
  makes signing much faster. **This is off by default.** As before, an agent
  derives the key from the password for each signature and wipes it afterwards.
  Whoever can read the memory of the process can find a kept key there at any
  time, so switch it on only where that is acceptable:
  - Set `JACS_KEEP_KEY_UNLOCKED=true` for all agents of a process, or call
    `set_keep_key_unlocked(true)` in Rust and Python, `setKeepKeyUnlocked(true)`
    in Node.js or `SetKeepKeyUnlocked(true)` in Go for one agent. Any value other
    than `true` or `1` forbids it for the whole process.
  - `forget_unlocked_key`, `forgetUnlockedKey` or `ForgetUnlockedKey` wipes a kept
    key at once. So does `reset()` of a client, of `jacs.simple` in Python and of
    `@hai.ai/jacs/simple` in Node.js.
  - On a busy 16-core Mac, signing a 1 KB message with `pq2025` takes 1 to 2 ms
    with a kept key. Without it, it takes 15 to 23 ms, about as long as in 0.17.0.
  - The password is still needed for every signature. An agent that has not been
    given one in code asks its source each time, also the OS keychain, so a
    locked keychain stops signing. A kept key is in locked memory that forked
    child processes do not get. Where the system cannot do both, such as on
    Windows, the key is not kept.

  See [Unlocked Key in Memory](archive/native/jacs/docs/jacsbook/src/advanced/security.md#unlocked-key-in-memory).
- A native signing call wipes more of what it leaves in memory: the copies of the
  decrypted key that the signature works on, on the heap and on the stack, the
  key that was derived from the password, and the contents of the password file.
  Loading an agent and the check of a password's strength also leave no copy of
  the password. Where the system allows it, the decrypted key of a running call is
  in locked memory that forked child processes do not get.
- `diagnostics()` of a native agent says in `private_key_in_memory` whether the
  decrypted key is in memory.
- `reset()` of `@hai.ai/jacs/simple` also unloads the agent that signs and checks
  text and image files. They used to go on with the old agent.
- In Python, signing, verifying, creating, loading and network calls release the
  interpreter lock, so other threads go on running. Eight threads with an agent
  each made about 240 `pq2025` signatures a second instead of 55, and about 3,300
  with kept keys. As before, `os.fork()` waits for the native calls of other
  threads, also for slow network calls. Calls that rewrite files, such as key
  rotation, still run one at a time.
- Several threads can call the Python `quickstart()` for the same new agent. One
  creates it, and the others load it.
- In Python and Node.js, a new password for a loaded `JacsAgent` applies to every
  call at once. Response signing, authorization headers, A2A artifacts and
  attestations used the old one until another signing call had run. It also
  applies to an agent that is just being loaded.
- `verify_document_standalone` with its own `key_resolution` no longer changes
  the lookup order for other verifications that run at the same time.
- `sign_batch`, which unlocks the key once for a list of strings, is now
  documented for Python and Rust.

### Stricter checks on what is signed and verified

Genuine documents, files and signatures from 0.17.0 keep verifying, and 0.17.0
verifies new ones. Where a stricter default stops something that 0.17.0 allowed,
the entry names the way to allow it.

**Signing**

- A document with an attachment is signed only if the file can be read. Before,
  a missing file gave a document without it. Paths with `..` now work.
- `jacs-compat sign-text` and `sign-image` stop when the configured agent cannot
  be loaded. Without any configuration they still sign with a temporary key, and
  now say so.
- Every `jacs-compat` command that read only `./jacs.config.json` uses the agent
  that `JACS_CONFIG` names when that file does not exist, `verify-text` and
  `verify-image` included. If both exist, the local file is used, with a warning.
- The MCP file tools in Rust, Node and Python refuse the agent's own keys,
  passwords, configuration and stored data, also as the `.bak` file that signing
  in place writes. On macOS and Linux they compare the files themselves, so a file
  counts as the agent's own under every path that leads to it.
- `jacs_sign_file` in Node still signs every file in a folder. It refuses a folder
  that holds one of the agent's own files, and fails if the path is missing.
- Every signature of `jacs-core` over a document or message states that it signs
  no image (`jacsMediaSignature: false`).

**Verifying**

- Verification answers for the exact document, payload, attestation or agreement
  that it is given, never for a stored copy with the same ID. An attestation is
  looked up by reference only with both `jacsId` and `jacsVersion`.
- Text verification has a new field `valid`: every signature is valid for the text
  as it is now. It is true exactly when `verify-text` exits with 0. For text that
  was changed after signing, `status` is now `hash_mismatch` or
  `invalid_signature`. If a later signer changed the text, `status` stays
  `signed`, `valid` is false, and the entry of the later signer is `valid`. A file
  with text that no signature covers is `malformed`. The MCP tools answer
  `success: false` in these cases, and for an image that was changed or whose
  signer is unknown.
- Results name the top-level sections that a signature leaves out:
  `unsigned_sections`, or `unsignedSections` in Node. The CLIs print one more line
  on stderr.
- The FastAPI middleware verifies a signed body in every character encoding that
  the handler can read, also when it is compressed with gzip or deflate. Decoders
  differ in what they read of the same bytes, so it verifies each document that one
  of them can get.
- The FastAPI middleware refuses what it cannot check. Each refusal names the way
  out: `allow_unverified_passthrough=True` passes such bodies on unchecked.
  - 415: another compression, such as `br` or `zstd`. To accept and check it, add a
    middleware that decodes it after `JacsMiddleware`, so that it runs first. A
    plain JSON object with such a header that was left over is still accepted.
  - 413: more than `JACS_MAX_DOCUMENT_SIZE` after decompression. The middleware now
    reads this variable as the native library does. A value that is no whole number,
    such as `-1`, means the default of 10 MiB.
  - 400: a damaged or too deeply nested body, one that is not compressed as its
    header says, or one with more than 4096 compressed parts.
- `verify_by_id` (Python) and `verifyById` (Node) read the document once, from the
  storage of the agent, and report the signer of exactly the document they verified.
- A merged agreement stays valid if a stored branch has an added `jacsAgreement` or
  `jacsRegistration`, which no signature covers.

**Images**

- A standard signature covers a JPEG, PNG or WebP in full except for the
  signature itself. New image signatures say that they are one
  (`jacsMediaSignature`).
- Robust signatures (PNG) now also cover what a viewer shows besides the pixels:
  the picture size, the colour profile and other colour data, the rotation, and
  the shape of the pixels. Robust signing keeps this data in the signed file.
  Version 0.17.0 removed it, so a photo could lose its colours or its rotation.
  Chunks that only say sRGB are still left out: viewers assume it. A file where such
  data was added or changed after signing does not verify. This includes a picture
  with a linear gamma that another program saved again with other colour data. Sign
  the file which that program wrote, or convert the picture to sRGB first.
- Such data counts only where the PNG specification has it and viewers read it. A
  file with a colour chunk after the palette or the image data, or with a pixel
  density after the image data, is `malformed`. A rotation in XMP, or in EXIF after
  the image data, does not stand for the signed one.
- `verify_image` results have two new lists. `unsigned_display_data` names data of
  the file that a robust signature does not cover. `missing_display_data` names
  signed data that is gone, for example after a metadata strip. The CLI writes a
  note to stderr. With strict, a file with unsigned display data is refused.
- A robust signature needs about 600 pixels more than in 0.17.0 to cover this. A PNG
  that has room for the signature only is signed as 0.17.0 did. The result of
  `sign_image` then names what others can change in `unsigned_display_data`, and the
  CLI writes a note to stderr.
- Robust signatures made by 0.17.0 keep verifying, and their display data is named
  as unsigned. New ones verify in 0.17.0.
- Signing a JPEG with `robust` now gives a standard signature that covers the whole
  file, and the result says `robust: false`. JPEG compression destroyed the robust
  signature that 0.17.0 wrote: it reported success, but the file never verified.

**Storing and running**

- Every call works on the document that it is given, not on what is stored under its
  ID and version. If the stored one has other signed content, loading, updating or
  extracting the given one fails, and the message says what to do. Two copies that
  differ only in `jacsAgreement` or `jacsRegistration`, which no signature covers, do
  not stand in each other's way.
- A document from someone else is stored only if its signature is valid. Until
  then it is kept in `documents/unverified/`, where it can be used by its ID but is
  not listed. `JACS_STORE_UNVERIFIED_DOCUMENTS=true` stores every document, like
  0.17.0. A genuine document replaces a stored one if the key of that one's signer is
  known and its signature is wrong. The replaced one goes to `documents/archive/`.
- Extracting attachments never writes over agents, keys, passwords, the
  configuration, the trust store, stored documents or the document database, under
  whatever path it reaches them, and does not follow a link out of the data directory.
  `JACS_EXTRACT_DIRECTORIES` names folders outside that links may lead to.
- The replay store remembers a nonce for as long as its message is valid, also
  when it is full or the system clock changes. A full store (6,000,000 messages by
  default, up to about 1 GB) refuses new messages. One public key can use at most half
  of it, however a message names that key. `JACS_REPLAY_STORE_MAX_ENTRIES` changes the
  size.
- Go refuses text with a zero byte, and `Close` is safe during other calls.
- Express and Koa keep running when an A2A document cannot be built.
- Messages that shorten long text no longer panic on non-ASCII characters.
- Building the `jacs` crate writes only to its own output folder.
- The Node MCP tools report the signer and the backup path, which were always
  empty. Go's `VerifyImage` says why an image signature is malformed.
- `index.d.ts` of the Node package declares `SignTextOutcome`, `VerifyTextResult`,
  `SignImageOutcome` and `VerifyImageResult`. Before, TypeScript used `any` for
  them, or failed without `skipLibCheck`.

### Stricter defaults for servers

Every use of 0.17.0 stays possible, except for the agent's own files. Where the
default is stricter, one setting gives the earlier use back, and the error message
names it.

| What changes | Why | For the earlier use |
| --- | --- | --- |
| The Node MCP tool `jacs_sign_file` signs files and folders inside the base directory: `JACS_MCP_BASE_DIR`, or the working directory. Links and `..` work if they stay inside. | The operator of a server decides which files its callers get, not the caller. | `JACS_MCP_SIGN_FILE_DIR=/` for any file of the user, or a folder that holds the files. It counts for this tool only |
| `jacs_sign_file` in Node and Python puts the file into the signed document (`embed` is true by default). | Without the file, the document did not verify, unless the file lay in the data directory. | `embed: false` in the call |
| The Node and Python MCP tools do not write into the agent's data directory. They still read the files that you keep there. | JACS trusts what lies there. | `JACS_MCP_ALLOW_DATA_DIR=true` |
| `key_dir` in the Node MCP verify tools needs the operator's permission, and lies inside the base directory. | A caller could bring the key that makes a signature valid. | `JACS_MCP_ALLOW_KEY_DIR=/` for every folder, `true` for those inside the base directory, or one folder that holds the keys. In the data directory it needs `JACS_MCP_ALLOW_DATA_DIR=true`, too |
| A Node or Python MCP server whose working directory is `/` refuses to use files. Some programs start their servers there. | Nobody chose to open the whole disk. | `JACS_MCP_BASE_DIR`, with the folder that the file tools may use, or `/` |
| The Express and Koa middleware answers 401 to every `POST`, `PUT` or `PATCH` that has no verified document, also if the body is empty or was not parsed. | A handler behind the middleware counts on the check. | `unsignedPaths` for uploads, webhooks, forms or a logout. For all paths: `optional: true`, or `verify: false` if the app only signs responses |

- The agent's own files stay closed with every setting: keys, passwords, the
  configuration, stored agents and documents, files in quarantine, and the trust
  store. `key_dir` cannot be one of JACS's own folders in Node and Python, such as
  `jacs_keys` or `jacs_data/public_keys`.
- These settings are variables in the environment of the server, and each opens only
  what its row names. With `JACS_MCP_SIGN_FILE_DIR=/`, `JACS_MCP_ALLOW_DATA_DIR=true`
  and `JACS_MCP_ALLOW_KEY_DIR=/`, one server does everything that it did in 0.17.0.
- `jacs_sign_file` in Python now follows the same rules as in Node, so it also takes
  folders, absolute paths, links and `..`, and `JACS_MCP_SIGN_FILE_DIR`. `key_dir` in
  Python takes every spelling and a folder as permission, too.
- A signed document names a file that was reached through a link as it is called where
  it really lies. Before, Node recorded the name of the link.
- The `signFile` and `sign_file` functions for programs are unchanged.
- The Express and Koa middleware also verifies a request whose method is written in
  lower case, as HTTP/2 allows.
- New option `unsignedPaths` of `jacsMiddleware` and `jacsKoaMiddleware`: path prefixes,
  or a function that returns `true`. Such a request has no `jacsPayload`. See the
  [Express guide](archive/native/jacs/docs/jacsbook/src/nodejs/express.md#unsigned-requests-in-the-same-app).

## 0.17.0

Released 2026-12-10. [Verified artifacts](release/0.17.0-verification.json)

### Hybrid signing with ML-DSA-87 and ECDSA P-384

JACS 0.17.0 adds an opt-in hybrid signature for applications that require
both post-quantum and classical signatures on the same document. It combines
ML-DSA-87 and ECDSA P-384 using a SHA-512 prehash. A verifier accepts the
document only when both signatures verify. [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html#section-3.3)

Post-quantum signing goes back to the first JACS release on crates.io. Version
0.2.2 offered Dilithium in 2024. Today's default for new identities is
`pq2025` (ML-DSA-87). [Original signing options](https://github.com/HumanAssisted/JACS/blob/0.2.2/README.md#L49)

To opt in, pass `--algorithm mldsa87-ecdsa-p384-sha512` to `jacs create` or
`jacs rotate`. The same algorithm is available through MCP, Rust, Node.js,
Python, Go, browser WASM and mobile bindings. Once an identity rotates to a
hybrid key, subsequent rotations must also use hybrid keys.

**Other upgrade notes.** Native inline email V4 signs the sender's own HTML
and inline resources. For native Rust applications that enabled `sqlx-sqlite`,
switch to `RusqliteStorage` with the `sqlite` feature. JACS also rejects RSA
keys across its signing and verification interfaces, including WebAuthn approvals.

The release locks use RustCrypto `ecdsa` 0.17.1 and the native workspace uses
`p521` 0.14.1 to address the P-521 prehash signing advisory. The JACS hybrid
algorithm uses P-384. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0662.html)

### 2026-12-03 — Inline email V4 signs the producer's own HTML

- Native email adds inline template version `v4`. JACS renders nothing for it:
  the signed payload's `body_html` hashes the sender's own HTML part, decoded,
  normalized, with the envelope script emptied
  (`inline_signed_html_preimage`). Verification fails, in Strict and Degraded
  mode, on any change to that HTML. The HTML must be UTF-8 with exactly one
  envelope script, no comment and no parse error. Versions 1 to 3 are unchanged.
- V4 is brand-neutral: JACS adds nothing to the email. There is no logo
  artifact or compact header, and no footer or wording is required. Every
  other MIME part is signed with its `Content-ID`, so inline pictures can't be
  swapped, stripped or added. A sender can tag its email with a brand and a
  template: the `data-jacs-brand` and `data-jacs-template` attributes on
  `<html>` (`inline_email_tags`) are signed as the payload's `brand` and
  `template`, and verification fails if they differ from the HTML's.
  `AttachmentEntry`, `ParsedAttachment` and `EmailSignaturePayload` gain
  optional fields for this, omitted when empty, so earlier documents
  serialize as before.
- V4's markers name no sender: `data-jacs-template-version="v4"` on `<html>`
  and an envelope script marked `data-jacs-envelope="v1"`
  (`JACS_TEMPLATE_VERSION_ATTR`, `JACS_ENVELOPE_MARKER`,
  `inline_envelope_marker`). V1 to V3 keep `data-hai-template-version` and
  `data-hai-jacs-envelope` exactly as published; `v4` under the old name is no
  version, and a V4 document with an old-style envelope script is refused.
- V4 never reads MIME through `mail-parser`. Its only reader is JACS's own
  strict RFC 2045/2046 parser (`extract_v4_email_parts`), which accepts only
  the MIME a conformant sender writes, so JACS and a mail client can't read
  one signed V4 email two ways: one `MIME-Version: 1.0`, an explicit
  `Content-Type` on every part, header folds that carry text, plain unique
  non-empty parameters (UTF-8 allowed in a quoted `name` or `filename`),
  whole-line delimiters for mixed, alternative or related multiparts with
  blank preambles and epilogues, strict 7bit, 8bit, base64 and
  quoted-printable (uppercase hex escapes only), and UTF-8 text parts with
  no NUL or bare CR once decoded. A `Content-ID` names one attachment, whose
  signed entry binds it; no other part has one, and no two parts share one.
  A multipart has no `Content-ID`, `Content-Disposition`, `name` or `start`.
  A `multipart/alternative` holds at most one `text/plain`, then at most one
  `text/html` or `multipart/related`, none attached. A `multipart/related`
  starts with its `text/html`, `text/plain` or `multipart/alternative` root;
  its other parts are inline resources with a `Content-ID`. Signing,
  transport detection, envelope extraction and verification choose it
  themselves; V4 content verification fails unless its parts came from it
  (`ParsedEmailParts::strict_mime`, which replaces `unbindable_mime`). V4
  compares signed address headers by their canonical hashes. V1 to V3 and
  attachment mode still read MIME with `mail-parser`.
- Transport detection routes a V4 email the strict reader refuses inline
  when its HTML holds a V4 envelope and none of its JACS-named files is a
  signature file, so an ordinary `*.jacs.json` it signs no longer makes it
  read as an attachment-signed (and, to callers that skip that path,
  unsigned) email. It fails V4's MIME check.
- The producer budget for a hidden envelope (`HAI_HIDDEN_ENVELOPE_MAX_BYTES`)
  is 32 KiB, up from 8 KiB. With hybrid ML-DSA-87 and ECDSA P-384 keys a V4
  envelope measured 8,965 bytes, and 18,028 bytes countersigned by a second
  hybrid key. The verifier captures up to 64 KiB.
- Presentation normalization now keeps a doctype's public and system
  identifiers and its quirks flag, so a doctype that changes layout no longer
  matches `<!doctype html>`.
- Header `Q` decoding no longer panics on a non-ASCII character after `=`, and
  `=+1` is no longer read as a hex byte.

### 2026-12-03 — Opt-in RFC 10073 hybrid signing (`mldsa87-ecdsa-p384-sha512`)

- **Portable core (`jacs-core`):** Added opt-in IETF RFC 10073 composite signing (`SigningAlgorithm::CompositeMldsa87P384`, canonical wire identifier `mldsa87-ecdsa-p384-sha512`, OID `1.3.6.1.5.5.7.6.49`, aliases `id-MLDSA87-ECDSA-P384-SHA512` / `MLDSA87-ECDSA-P384-SHA512`) combining FIPS 204 ML-DSA-87 + ECDSA P-384 (`secp384r1`) with SHA-512 composite pre-hash (`CompositeMldsa87P384Signer`). `pq2025` remains the default for new identities. Enforces strict boolean AND verification (no fallback), 2,689-byte raw public keys / 2,710-byte X.509 SPKI DER `PUBLIC KEY` PEM / 96-byte raw private keys / 115-byte PKCS#8 v0 DER / 4,635–4,731-byte signatures (low-S normalized on sign), monotonic lifecycle & rotation partial orders (composite cannot downgrade to non-composite; `pq2025` and classical may upgrade to composite), and RFC 10073 Appendix E KAT verification.
- **Portable CLI, MCP, WASM & Mobile (`jacs-cli`, `jacs-mcp`, `jacs-wasm`, `jacs-mobile`):** Wired `mldsa87-ecdsa-p384-sha512` through `jacs create` / `jacs rotate`, `jacs_verify_document` / `jacs_rotate_keys`, browser WASM `Algorithm` union, 2,689-byte raw public-key length inference, hardened `localStorage` secret-leak guards, worker bridge, `MobileAlgorithm::CompositeMldsa87P384`, and explicit pinned PQ overloads on iOS Swift and Android Kotlin `JacsBiometricVault` (`PlatformSigner` rejects composite because OS hardware lacks native atomic composite signing).
- **Native library, compat CLI/MCP & multi-language bindings (`archive/native`):** Wired `mldsa87-ecdsa-p384-sha512` across `jacs` (`Config`, `FsEncryptedStore`, `SimpleAgent`, DNSSEC hash-pin & `.well-known/jacs-pubkey.json` SPKI PEM discovery, inline text, email, agreements, A2A `postQuantumCrypto`, legacy W3C `publicKeyBase64`, and closed JSON schemas), `jacs-binding-core`, `jacs-cli-compat`, `jacs-mcp-compat`, Node (`@hai.ai/jacs`), Python (`jacs`), and Go (`jacsgo`). Materialized committed RFC 10073 cross-language, provenance, `wasm_compat`, and encrypted test-key fixtures verified across Rust, Node, Python, Go, WASM, iOS Swift, and Android Kotlin.

### 2026-12-02 — Complete RSA removal, WebAuthn RSA rejection, and external-boundary deprecation inventory

- **WebAuthn human approval (`archive/native/jacs/src/human_approval.rs`):** Reject RSA WebAuthn credentials (`COSEKeyType::RSA` and `RS256`/`RS384`/`RS512`/`PS256`/`PS384`/`PS512`/`INSECURE_RS1`) and require supported non-RSA COSE key families (`ES256`/`ES384`/`ES521` or `EDDSA`) at both ceremony creation (`start_selected_human_approval_v1`) and receipt verification (`verify_human_approval_v1`, `verify_human_approved_document_v1`) across both `0.5.5` and `0.6.2` receipt profiles.
- **A2A JWK / W3C DID hardening:** Removed RSA modulus/exponent fields (`n`, `e`) from `jacs::a2a::keys::Jwk`; rejected `kty: "RSA"`, RSA `alg` values, and mixed-family RSA/private JWK members across A2A JWK/JWS and W3C `did:wba` request-proof verification.
- **Native crypto guard, rotation safety, and key intake:** Expanded `is_rsa_algorithm` / `ensure_private_key_operation_allowed` to reject all RSA/RSA-PSS/`RS*`/`PS*` aliases across creation, key loading (`Agent::set_keys`), public-key cache read/write (`fs_load_public_key_type` / `fs_save_remote_public_key`), rotation, signing, and verification. `FsEncryptedStore::rotate` now validates the target algorithm before archiving/renaming existing key files on disk. Tightened `agent/v1/agent.schema.json` `jacsKeyRotationProof.signingAlgorithm` to the canonical non-RSA enum.
- **Fixture, example, and doc cleanup (completing the earlier v0.10.2 removal):** Removed remaining committed RSA-2048/RSA-4096 PEM and encrypted key fixtures (`agent-one.*`, `agent-two.public.pem`, `lifecycle-test.private.pem.enc`, and 6 stale cached RSA keys in Node/Python examples), replaced `public_key_{with,no}_newline.pem` with RFC 8410 Ed25519 SPKI PEM fixtures, scrubbed relabeled RSA-PSS raw fixtures and mock `RS256` JWS headers in Node/Python tests/examples, and refreshed tracked documentation/PDF output.
- **Lockfile pinning and deprecated external boundaries:** Extended `scripts/check-security-exceptions.py` to enforce zero `rsa` crates across portable, mobile-bindgen, observability, and `wasmtimer` locks and pin `archive/native/Cargo.lock` strictly to `rsa 0.10.0` via `crypto-glue` only. Documented the December 2, 2026 NSA/CISA/ONCD CNSA 2.0 rationale and explicit deprecation inventory for external compatibility boundaries (HTTPS/TLS Web PKI clients, public DNSSEC root anchors, upstream `webauthn-rs`/`crypto-glue` crate linkage, and the held `jacs-surrealdb` adapter) in `SECURITY.md`, `SECURITY_AUDIT.md`, `archive/native/SECURITY_AUDIT.md`, and `docs/PQ_CRYPTO_MIGRATION.md`.

### 2026-11-26 — Native WebAuthn 0.6.2 with patched RSA

- Upgrade native `webauthn-rs` from 0.5.5 to 0.6.2. New approvals record the
  0.6.2 retained-state serializer
  (`webauthn-rs-passkey-authentication-0.6.2-v1`). Verification still accepts
  signed 0.5.5 receipts.
- `crypto-glue` 0.2.3 (published 2026-11-26, upstream kanidm/crypto-glue#49)
  moves WebAuthn's RSA dependency to the patched stable `rsa` 0.10.0. The native
  lock contains no other `rsa`, and its audit needs no RSA exception.
- CI now runs the native approval tests for current ceremonies and archived
  receipts.

### 2026-11-26 — Dated dispositions for unmaintained chrono and humantime

- `chrono` (RUSTSEC-2026-0543) is now the one advisory the portable graph may
  ignore. Its maintainer has deprecated it and no fix will be published. The
  ignore has an owner and a review date of 2026-12-26.
  `scripts/check-security-exceptions.py` binds it to its current parents:
  `jacs-core`, `rmcp` and `schemars`. It also checks `chrono` stays out of the
  mobile bindgen and `wasmtimer` locks, which share the root config. A new
  parent, or any other portable ignore, fails CI.
- Removing it needs an `rmcp` release without `chrono`
  (modelcontextprotocol/rust-sdk#1469) and a breaking `jacs-core` API move to
  `time`.
- `humantime` (RUSTSEC-2026-0542) is ignored only in the archived native
  configuration. Its `object_store` and `surrealdb-rpc` parents are pinned in
  every archived lock, and it is checked absent from the portable lock.
- The RSA, atomic-polyfill and bincode dispositions were due on 2026-11-26.
  Their reachability was rechecked and they were renewed to 2026-12-26. The RSA
  exit condition now names the real blocker: SurrealDB 4.0.1 requires
  `jsonwebtoken ^10.4.0`, which stays on `rsa 0.9`. Only `jsonwebtoken` 12 moves
  to the fixed `rsa 0.10`.

### 2026-11-25 — Patch the url and rustix advisories

- Update `url` to 2.5.9 to address RUSTSEC-2026-0592, a stack overflow in
  `Url::origin()` on nested `blob:` URLs. The portable workspace, the native
  SDK, the SurrealDB adapter, the observability example and the `object_store`
  backport's test lock all lock it. The backport's patch and provenance digests
  follow its lock, and the patch still rebuilds it from the crates.io archive.
- Update `rustix` to 1.1.6 to address RUSTSEC-2026-0486, where xattr calls
  with a zero-length buffer marked unwritten bytes as initialized. The
  portable workspace, native SDK, SurrealDB adapter, observability example and
  mobile bindgen tool lockfiles change; the `object_store` backport already
  locked 1.1.6.
- Apart from `form_urlencoded` 1.2.3, which `url` 2.5.9 requires, no other
  locked dependency changes. The third-party notices list the new versions.
  Post-quantum signing is unchanged:
  ML-DSA-87 stays on `fips204` 0.5.0, its latest release.

### 2026-11-19 — Consolidate dependency upgrades

- Upgrade the isolated in-memory adapter to SurrealDB 4.0.1 to address
  RUSTSEC-2026-0454. The adapter remains on release hold for its JWT and timer backports.
- Update the portable JSON Schema validator to 0.61.2 and MCP to 3.10.0.
  The native SDK and its standalone consumers use the same validator version.
- Use `time` to create and read timestamps on portable JACS documents. The public
  signing deadline and key-use evidence APIs retain `chrono::DateTime<Utc>`
  for existing Rust callers and archived receipts.
- Update the native Criterion benchmarks, image and compression dependencies,
  and the observability example. Exercise PEM 4 and quick-xml 0.42 in the
  SurrealDB backports, including JWT tests with AWS-LC 1.19.
- Update Vite and Playwright for the browser signing tests, Hono and its Node
  server for native SDK examples, and the actions used to build and publish artifacts.

### 2026-11-19 — Opt-in mobile exports that keep the session open

- Android `createRecovery(callback, keepOpen = true)` and iOS
  `createRecovery(keepOpen: true, completion:)` export recovery without
  relocking the session. `createTransfer` takes the same option, with the same
  name and polarity on both platforms. A host app can then make the export and
  the signatures that follow under one biometric prompt. A kept-open session
  needs no new prompt for further exports or signatures until the app locks it.
- The app locks it by calling `lock()` (Android, on the main thread) or
  `close()` (iOS) from the completion of the last operation, on success and
  failure alike. Calling it in a `finally` or `defer` around the call that
  starts the export ends the session first, so the export fails.
- The default is unchanged on both platforms: an export relocks before its
  result is delivered. Android `@JvmOverloads` keeps the one-argument Java
  methods. iOS keeps `createRecovery(completion:)` and
  `createTransfer(completion:)` as they were and adds `keepOpen:` overloads with
  no default. Background, activity stop, logout and `close()` still invalidate
  a kept-open session and suppress a queued result. On Android, so does
  cancelling a pending request. Android's internal session helper now requires
  every caller to say whether its result relocks.
- iOS XCTests cover the default relock (the next signature fails `inactive`),
  a kept-open session signing after two exports until `close()`, suppression on
  background and close, a compile-time check of the original method names, and
  a real Rust export whose readback and following signature are pinned to the
  identity the session described before the export.
- Android adds a host check of the Java overloads and an emulator test that
  runs in CI. It installs a live Rust session without a prompt and checks four
  things: default exports relock, from Kotlin and through the Java overloads;
  `keepOpen = true` exports keep the session signing until `lock()`; cancelling
  a pending kept-open export ends the session; and every export verifies
  against the installed identity. An emulator check confirms the opt-in never
  opens a locked vault, and an opt-in biometric test covers both exports on
  both paths.

### 2026-11-15 — Reopen persisted mobile identities within provisioning

- Android provisioning uses a generated, non-exportable, per-use biometric
  HMAC-SHA256 root to derive the existing encrypted-agent envelope password.
  It clears the original signer, reads back and checks the persisted record,
  then imports with the original public identity pinned in the same ceremony.
  Existing AES records remain readable and rotatable; unknown descriptors,
  weaker key policies and altered readback fail closed.
- New Android records use descriptor version 2, which earlier clients cannot
  unlock: they report `INVALID_RECORD`. Do not roll a device back to an earlier
  client after version 2 provisioning.
- Android `delete` erases the record before any key. With a readable record it
  removes only that scheme's key. With no readable record it removes the AES key
  at the alias and the HMAC root at `<alias>.hmac-v2` where each holds that
  algorithm, so a vault whose alias extends another by `.hmac-v2` keeps its
  keys. `deleteWrappingKey` refuses a non-AES entry with `KEY_POLICY`.
- Android provisioning, which runs only without a record, replaces an orphan
  root once when Keystore reports it permanently invalidated. A cancelled setup
  followed by a biometric enrollment change previously left such a root, which
  then failed every later creation and restore with `KEY_INVALIDATED`. An
  opt-in instrumented test, run in two phases around an enrollment change,
  checks the replacement and its single prompt.
- iOS provisioning reads the exact Keychain record back with the same
  authenticated context after clearing the original signer. A failed readback
  retains the encrypted record but never returns the original unlocked signer.
- Keep the generic vault API and published package versions unchanged. These
  are unreleased platform-adapter changes; physical sensor qualification and
  consumer artifact validation remain separate from host/source tests.

### 2026-11-13 — Pin development and release builds to Rust 1.100.0

- Align the portable and native workspace toolchains, active CI/release jobs
  and manylinux Python builders on Rust 1.100.0. Mobile jobs install their
  cross-compilation targets into that exact toolchain instead of floating
  stable. Toolchain-only changes trigger native, WASM and mobile validation.
- Preserve the Rust 1.97 package minimum, dependency locks, package versions
  and published artifact records. Platform and release candidate gates remain
  required before shipping artifacts built with the new compiler.
- Cargo 1.100 no longer puts test executables in `target/<profile>/deps`. The
  native MCP process tests found the compatibility CLI by that depth and
  failed; they now search upward from the test executable for it.

### 2026-11-13 — Patch audited dependencies

- rmcp 3.9.0 in both workspaces (RUSTSEC-2026-0462); root `jacs-mcp` now
  requires it. quinn-proto 0.11.19 and quinn-udp 0.5.16 (RUSTSEC-2026-0523,
  RUSTSEC-2026-0524, RUSTSEC-2026-0538) in the native, SurrealDB and
  observability locks; ammonia 4.1.9 (RUSTSEC-2026-0533) in the native and
  SurrealDB locks. dnspython 2.9.2 and opentelemetry-api 1.45.2
  (GHSA-vvf4-9x63-8xvv, GHSA-mf5v-w3w3-f6cg) in the Python locks. Only these
  versions change; notices are regenerated.
- **Breaking: `jacs` no longer has the `sqlx-sqlite` feature or its async
  `SqliteStorage` backend.** No sqlx release accepts a `libsqlite3-sys` that
  bundles patched SQLite. Use `RusqliteStorage` from the default `sqlite`
  feature instead; it uses the same `jacs_document` table. The `sqlite` and
  `rusqlite` storage settings and `sqlite://` paths already used rusqlite and
  keep working. PostgreSQL support through sqlx is unchanged.
- rusqlite 0.41.1 bundles SQLite 3.54.1, which clears RUSTSEC-2026-0459
  (libsqlite3-sys) in the native and observability locks. The rusqlite backend
  needed no code change; its SQLite tests pass unchanged, and the former sqlx
  backend's file-based tests now run against it.
- RUSTSEC-2026-0454 (surrealdb-core) remains open in the separate SurrealDB
  lock: its fix needs SurrealDB 4.
- Go candidate and release jobs use Go 1.26.11. The Go source scan found
  GO-2026-6859 (`net/http`) in the 1.26.10 standard library.
- The workspace lock and Python audits pass; rmcp 3.9.0 checks with
  `-D warnings` on Rust 1.97, and `make check` passes.

### 2026-11-05 — Keep unchanged native builds fresh

- Correct the native agreement schema guard's path to portable core after the
  archive move. Published package roots watch only their own schema, avoiding
  repeated recompilation and comparison with unrelated ancestor directories.
- Seven Cargo regressions preserve schema equality and unreadable-input checks.
  Native candidate and iOS validation use supported `macos-latest` runners,
  preserving all platform gates after GitHub retired macOS 14.
- Remove the stale atomic-polyfill ignore and backport wasmtimer's pinning to
  maintained primitives. Current audits pass with 29 actual WASM tests and no
  new exception. The [source-only backport](archive/native/jacs-surrealdb/vendor/README.md)
  retains SurrealDB's existing publication hold.

## 0.16.1

(Released 2026-11-04; `jacs-surrealdb` stays at 0.15.0. See the
[verified artifacts](release/0.16.1-verification.json).)

- Python and Node quickstart without a configured password no longer fails,
  about once in 16,800 runs, on a generated password the policy rejects.
- Published package READMEs (crates.io, npm, PyPI and Go) install the version
  they ship with; the 0.16.0 packages' READMEs named 0.15.0. `make bump-*` now
  also updates the README install commands, and README prose no longer names a
  published version.
- Dependency updates since 0.16.0: pyo3 0.30 (`jacspy`), strum 0.28 (`jacs`),
  img-parts 0.4 (`jacs-media`), uuid 1.29, schemars 1.2.3 and encoding_rs
  0.8.44. rmcp stays at 3.7.0 in both workspaces.
- Release workflows: upload-artifact v7, setup-python 7.1 and
  action-gh-release 3.0.3 pins, and download-artifact v8.0.1 in the npm, PyPI
  and Go releases. These are the first releases to run them. Experimental Zig
  npm lanes no longer block publication.
- `jacs-surrealdb` remains held at 0.15.0 on crates.io.

### 2026-11-04 — Generated test and quickstart passwords meet the password policy

- The native A2A fixture, the official Python and Node A2A SDK smokes and the
  MCP-MIME and three-party agreement demos no longer fail intermittently on
  their own generated passwords. Raw random hex or base64url can contain four
  identical or five sequential characters, which the native password policy
  rejects: about 0.70% of Rust fixture draws, 1.48% of each SDK smoke draw
  (5.8% of native-bindings workflow runs) and 0.02% of demo identities. These
  generators now put `-` after every third hex digit, which caps both runs at
  three. A Rust regression test checks the construction against the real
  validator. Test and example code only.
- Python and Node quickstart without a configured password no longer fails,
  about once in 16,800 runs, with a password-policy error the user did not
  cause. The binding-core generator now checks each candidate against the
  native policy, retries up to 16 times and fails closed with an error instead
  of returning a password that agent creation rejects.

## 0.16.0

(Released 2026-11-03; `jacs-surrealdb` stays at 0.15.0. See the
[verified artifacts](release/0.16.0-verification.json).)

- **Breaking: strict inline email verification covers the whole message.**
  Rewritten links, MIME parts outside the signature, changed From/To/Cc display
  names and repeated single-instance headers now fail verification, and signing
  refuses uncovered parts. Adds inline email template V3 and V2 canonical links.
- Native post-quantum identity exports (RFC 9964 JWK/JWS, `did:wba`, signed
  Agent Cards), opt-in DNS/HTTPS key discovery and A2A interoperability fixes.
  Maintained Python packages require Python 3.11 or newer.
- **Breaking for `jacs-mobile` bindings builds:** the published crate no longer
  has the `bindgen` feature or `jacs-mobile-bindgen` binary; use
  `jacs-mobile/scripts/generate-bindings.sh`.
- **`jacs-surrealdb` is not part of 0.16.0** and stays at 0.15.0 on crates.io.
  It depends on `jacs` 0.15 and its storage type implements `jacs` 0.15's
  traits, so use it with `jacs` 0.15, not 0.16. Combined with `jacs` 0.16, Cargo
  builds two copies of `jacs` and the storage traits do not match.
- Dependency upgrades, stronger audits and release gates.

### 2026-11-02 — Release 0.16.0 without unpublished dependencies

- Move the UniFFI binding generator out of the published `jacs-mobile` crate
  into the unpublished `tools/jacs-mobile-bindgen` tool, which carries the
  Askama source patch and pins the same UniFFI 0.32.2. `jacs-mobile` uses the
  UniFFI runtime without default features, so the root lock, published crate
  and downstream consumers no longer resolve the generator, Askama or the
  unmaintained `basic-toml` (RUSTSEC-2026-0374). Regenerated Swift, C header,
  modulemap and Kotlin bindings are byte-identical to the previous generator's.
  CI audits the tool's lock and reruns mobile validation when it changes.
- Hold `jacs-surrealdb` from this release. Its lock pins unpublished
  jsonwebtoken and object_store backports (RUSTSEC-2026-0387, RUSTSEC-2026-0194,
  RUSTSEC-2026-0195), and no published SurrealDB release accepts fixed
  versions. `HELD_CRATES` in `scripts/release_catalog.py` keeps its source
  version aligned while candidate preparation, packaging, publication, retries
  and registry parity exclude it and its lock. No released crate may depend
  on a held crate, and the candidate audit drops the SurrealDB-only RSA waiver
  while it is held.
- The generated release table names any crate whose registry version differs
  from the release, so a held crate is not reported as shipped.
- Align the native compatibility workspace on rmcp 3.7.0 (from 3.3.0), the
  version the portable MCP server already locks. Release candidate preparation
  had rejected the split because combining both workspaces downgraded the
  portable server to 3.3.0.
- Release review fixes:
  - `rust_release.py validate` rejects a released crate that declares its own
    `[workspace]` or `[patch]`, and only a crate with its own lock can be held.
  - RELEASING.md now documents the un-hold steps and the WASM trusted-publisher
    precondition, and notes that the SurrealDB advisory review dates
    (2026-11-26) still gate every release tag.
  - `bump_version.py` now updates the jacs and jacs-cli-compat README
    source-version footers, which had stayed at 0.15.0.
  - SurrealDB install guidance pins 0.15 for both crates.
- The binding generator builds into its own target directory, which mobile CI
  caches as a second workspace. The compat MCP `cli_flags` test looks for the
  binary the renamed package builds, `jacs-mcp-compat`.

### 2026-11-01 — Strict inline email verification covers the whole message

- Strict HTML-inline verification rebuilds the whole V1–V3 document instead of
  stripping marked elements; rewritten footer or logo links (for example Safe
  Links) fail. The logo must show HAI's picture carrying the signed header (new
  public `HAI_LOGO_PNG`, `HAI_LOGO_ALT`, `HAI_VERIFY_FOOTER_TEXT_PREFIX`); the
  envelope may hold only `compactHeader`, `jacsEnvelope` and `agentEnvelope`,
  without `<!--`.
- Both transports fail on MIME parts outside the signature
  (`ParsedEmailParts::unsigned_parts`), changed From/To/Cc display names and
  repeated single-instance headers; signing refuses uncovered parts, so
  gateways appending MIME parts break verification.
- On 2026-11-02, 165 native email unit tests and all 33 email fixture tests
  pass; source is unreleased.

### 2026-11-01 — Inline email V3: one picture above the text

- Add `InlineEmailTemplateVersion::V3`: V2's links and `dir="auto"` container
  after one 96x96 picture, `cid:mediationbench-judge@hai.ai` (new
  `HAI_BANNER_*` constants). The picture is an ordinary inline part, so the
  existing attachment hashes cover its bytes; payloads bind `"v3"`. V1 and V2
  output is unchanged; V2-only readers reject V3.
- Strict verification rebuilds the picture's placement: removing, moving or
  resizing it fails HTML equivalence, swapped bytes fail the canonical hash, and
  V2/V3 marker switches fail. All 138 email unit and 33 fixture tests pass;
  source is unreleased.

### 2026-10-28 — Native PQ identity, key discovery and ecosystem integration

- Reuse the persistent ML-DSA-87 identity for RFC 9964 public JWK/JWS exports,
  `did:wba` documents and signed Agent Cards. Add direct PQ signing to typed
  A2A 1.0 and public Node/Python discovery APIs with caller-supplied service
  profiles. Default discovery retains its legacy 0.4.0 format; ES256 remains
  an explicit compatibility option, with no downgrade after a PQ failure.
  These exports do not claim a W3C ML-DSA-87 Data Integrity cryptosuite.
- Add opt-in native DNS/HTTPS and exact-version key-service resolution across
  supported document, text/image, A2A artifact and full-attestation verifiers.
  DNS fingerprints hash raw public keys; existing signed key references remain
  compatible. Discovery does not enroll trusted identities, and portable
  CLI/MCP verification continues to require caller-supplied key material. See
  the [key discovery guide](docs/key-discovery.md) for coverage and limits.
- Improve DID verification-method interoperability and A2A signature/key
  consistency, including selection of the expected root in multi-signature
  cards. PQ TOFU pins from earlier unpublished builds may need deliberate
  replacement after independently verifying the identity and exact root;
  mismatches fail closed rather than resetting trust automatically.
- Add runnable official A2A SDK 1.3.0 exchanges using JavaScript ML-DSA-87 and
  explicit Python ES256 compatibility with a PQ root. The direct JavaScript
  PQ flow requires Node 24.7+ with ML-DSA WebCrypto. Installed npm/wheel
  consumers run these signature and tamper checks in Linux/macOS CI; temporary
  path handling works with macOS symlinked paths while preserving custody
  checks. Refresh MCP-first setup and DID/A2A developer guidance.
- Update cryptographic, schema and SDK dependencies, including ML-KEM rounding
  and key-import fixes and JSON Schema reference-cycle handling. Remove an
  unused native ML-DSA dependency while retaining core's production backend;
  align canonicalization and verify sampled cross-version ML-KEM compatibility.
  Maintained Python packages now require Python 3.11 or newer.
- Strengthen dependency audits, regression gates and release preflight. Existing
  source-only dependency backports remain publication blockers; these changes
  are for the next release, not additions to already published 0.15.0 artifacts.

### 2026-10-07 — Integrate compatible Rust dependency upgrades

- Update portable schemas and UniFFI, native parsers, DNS, cryptography and
  Node bindings together; preserve public JavaScript exports and Node 20+
  support. Retained encrypted fixtures, an independent HKDF vector and bounded
  loopback DNS tests protect compatibility and strict verification.
- Pin the optional SurrealDB backend to 3.2.4. Its 3.3 upgrade remains blocked
  by vulnerable quick-xml dependencies; no advisory exceptions were added.
- Portable tests and strict Clippy pass; 177 focused native tests pass, including
  genuine signed HTML round trips from a clean checkout. Exact binding,
  consumer and fresh mobile/browser artifact checks remain release gates.

### 2026-10-06 — Refresh development dependency security floors

- Raise the development/CI transitive floors to PyJWT 2.15.0, LangGraph SDK
  0.4.4 and urllib3 2.8.0; lock PyJWT 2.15.1 and the other patched versions.
  Apply the same PyJWT floor to the standalone Python MCP example. The base
  wheel keeps its dependency-free runtime contract.
- Patch the native Node and example locks, requiring MCP SDK 1.31+ and safe
  transitive versions. Update the browser example's source-map-js to 1.2.2.
- Python and Node audits report no known vulnerabilities; TypeScript, 51
  native-free Node tests and 299 script tests pass, with four native-dependent
  cases pending locally. No advisory exemptions or Rust runtime changes.

### 2026-09-29 — Verify canonical links in inline email

- Add explicit V2 canonical inline email presentation: whole-line HTTPS URLs
  render as links with their exact visible destination and fragment; canonical
  `dir="auto"` displays Arabic and Hebrew from the signed text. Bind V2
  in the signed payload and reconstruct anchors from signed plaintext during
  strict verification; preserve historical V1 payload bytes and rendering.
- Reject altered destinations, labels, fragments, extra DOM and template
  downgrades, including extra message links hidden inside verification
  artifacts. V1-only consumers require an upgrade before receiving V2.
  All 135 email tests and `make check` (292 script tests) pass; source is
  unreleased.

### 2026-09-21 — Make publication retries reliable

- Cache only Cargo downloads and tools in the Rust publish job, using a fresh
  cache key so a retry cannot restore an old `target/crate-release` directory.
  Preparation still refuses existing output; exact-package verification and
  registry checks remain required. This workflow correction follows the 0.15.0
  release commit.
- Retry the exact PyPI wheel installation while registry indexes propagate,
  then run the existing smoke checks. A version-listing response alone no longer
  ends the readiness wait.

## 0.15.0

(Released 2026-09-21; see the [verified artifacts](release/0.15.0-verification.json).)

- **Breaking portable release.** The active workspace is the I/O-free `jacs-core`
  primitive plus browser, mobile, CLI and MCP boundaries. CLI/MCP APIs now use
  the focused portable surface; native Rust integrations remain isolated in the
  compatibility workspace and publish through the coordinated Rust workflow.
- Browser and phone bindings include human-agent creation, encrypted recovery,
  signing-key replacement and prepared-document signing support. New agents
  default to `pq2025`; hardware-protected mobile custody wraps software PQ keys.
- Restore Make commands for coordinated version bumps, version checks, releases
  and retries. Version bumps and checks include the Android Maven package metadata.
- Restore Node, Python and Go package builds and installed-consumer checks;
  restore native `@hai.ai/jacs` npm publication with its full API. MCP remains
  the primary documented integration. All catalogued Rust crates and language
  packages advance together to 0.15; extended MCP/CLI compatibility crates
  publish as `jacs-mcp-compat` and `jacs-cli-compat`.
- Name the WASM npm package `@hai.ai/jacs-wasm` under the
  existing `@hai.ai` organization; align release checks and browser consumers.
- Coordinated CI publication covers all 17 Rust crates (including WASM,
  mobile, bindings and storage), CLI binaries, Python wheels/source, Go native
  libraries/module tags, `@hai.ai/jacs` and `@hai.ai/jacs-wasm`. Mobile bundle
  distribution and physical-device acceptance remain separate. Candidate
  verification and exact artifact provenance must pass before these notes are
  marked released.

Detailed notes for changes in the 0.15.0 source:

### 2026-09-20 — Restore Make release commands

- Restore patch, minor and major version bumps with read-only previews, plus
  release and retry targets for the portable crates, CLI binaries and WASM npm
  package. Release targets retain source checks and clean-worktree preflight.
- Restore `make version` / `make versions` and check all five active crates,
  WASM npm metadata and the MCP contract for source version alignment.
- Keep the release matrix's source version aligned during bumps while preserving
  recorded registry versions and publication evidence. Regression coverage checks
  all three bump sizes, previews without writes, and refusal to publish after a
  failed preflight.
- Restore ignores for generated test data and binding builds at the old native
  paths, preserving those files locally.

### 2026-09-19 — Shared Rust cache for worktrees

- Add optional `rust-cache-preview`, `rust-cache-setup`, `rust-cache-status` and `rust-cache-smoke` Make targets. One checksum-pinned kache setup serves JACS, haiai, musubi and hai under the same Cargo home, preserving existing configuration and native compiler choices.
- Document setup, rollback and disk limits in README; require cache checks, isolated outputs and scoped cleanup in AGENTS.md. `make check` passes all 219 tests; the offline smoke passes reuse, invalidation and bypass checks with 2/2 warm hits through reflinks. Full JACS and platform qualification remains separate.

### 2026-09-15 — Trust and timestamp documentation boundaries

- Correct archival-signature timestamp guidance: the validator limits future skew, has no maximum-age setting, and does not replace request-bound nonce/replay checks. Distinguish signing-key provenance from authorship or human approval.
- Label the existing DID request-proof JSON as JACS-specific and experimental, with actual-request and trust requirements; it is not an ANP wire adapter. Runtime contracts remain unchanged; source-traced documentation and generated-book checks cover this correction.

### 2026-09-15 — Opt-in current A2A peer example

- Add a typed A2A 1.0 card projection and finite loopback example using a pinned official Python SDK for discovery, ES256 card verification and exact signed-report transport. Existing legacy discovery and language facade contracts stay unchanged.
- Keep native-root binding verification and document provenance separate from human approval and current authority. Reject unsupported profile values instead of removing them to accommodate the pinned peer's field-presence limitation. Native regressions and the actual pinned-peer exchange pass on macOS arm64; see the A2A integration guide for the supported profile and verification limits.


### Changed

- **Local MCP/MIME baseline demo (2026-09-14).** A standard-library Python
  example carries an MCP-signed JSON report unchanged through a MIME attachment
  to a separate keyless JACS recipient. A real-process CLI regression exercises
  byte preservation, verification and rejection paths with disposable keys;
  it sends no mail and does not infer email identity or approval/authority.
  The full-history secret scan passes with one exact prose-only false positive
  recorded in the existing fingerprint list.
- **Provenance guidance clarified (2026-09-14).** MCP documentation distinguishes
  per-tool execution, signature inspection and policy acceptance. Email guidance
  describes the current JACS envelope and unchecked forwarding ancestors, with
  an isolated Rust signing/verification example. A2A descriptor wording now
  describes key-backed provenance and labels optional host endpoints; discovery
  routers do not implement message/task or remote-signing services.
- **Agreement v2 documentation and example distinguish signature inspection
  from policy acceptance.** Mathematical checks and structural status do not
  establish human approval or authority; `valid` and `policyAccepted` remain
  false. Principal delegation is unsupported and unscheduled. Obsolete
  delegation schema pages are removed; a real clean-generation regression
  confirms they stay absent and the parent page matches the source.
- **Rust MCP SDK updated to RMCP 3.3.0** (previous lockfile: 3.2.0).
  Defaults are explicitly disabled; production enables only the stdio server
  and macros with their implied schema/async-I/O features. RMCP client and
  child-process support are test-only, including its required `process-wrap`
  10 update. MCP/CLI tests use `serial_test` 4.0.1. Protocol support remains
  MCP `2026-07-28` plus legacy initialization; no tool names, schemas, signing
  formats, keys or transport endpoints changed.
- **MCP onboarding distinguishes verification from signing.** The crate and
  book guides give key-free verification and explicit local-sign client
  configuration, remove obsolete `core`/`full` recipes, and require a separate
  content-directory grant for file tools.

### Security

- **Rustls TLS handshake patch (2026-09-15).** All three audited Cargo locks
  now use Rustls 0.23.45 for RUSTSEC-2026-0285. The SurrealDB lock also updates
  the TLS dependencies required by that patch; generated notices are refreshed.
  Advisory exceptions and security policy remain unchanged. All three advisory/
  license gates and notice/policy checks pass; native execution is separate.
- **A2A discovery cache freshness (2026-09-14).** Express and FastAPI refresh
  complete discovery snapshots at six days from signed binding issuance.
  Failed refreshes use bounded retries and retain only still-valid snapshots;
  expired discovery returns a non-cacheable 503. HTTP caching ends by the
  six-day renewal boundary or explicit expiry, which refresh never extends.
- **MCP visibility labels no longer imply sharing consent.** Returned hints
  describe document-declared visibility as advisory. A caller's `public` label
  cannot grant publication permission. Signing and verification messages
  explicitly distinguish agent provenance and supplied-key integrity from
  human approval, authorization and truth.
- **Wire-level MCP scope denials now emit a redacted WARN before dispatch.**
  `mcp_tool_scope_denied` records the active profile and known tool name (or
  `unknown`), without arbitrary client strings or arguments. The returned
  denial also redacts unknown names because RMCP logs JSON-RPC errors at WARN.
  A raw-wire regression reproduced that disclosure before the correction. Verification
  failures emit `mcp_verification_failed`; denied calls retain the existing
  JSON-RPC/tool error shapes. File-tool denial guidance now reflects the
  explicit startup content-root grant.

### Verification

- On Rust 1.97, all seven raw stdio regressions and 156 full-feature MCP tests
  passed (seven pre-existing parked-profile tests remain ignored). Strict
  checks, minimal builds, Clippy and advisory/license gates passed. The fast
  Rust PR lane's five sandbox-denied loopback tests passed in their isolated
  rerun with scoped permission; all other lanes passed. Exact commands,
  counts and untested release surfaces are recorded in
  [the September follow-up](docs/RMCP_3_UPGRADE_SPIKE.md#2026-09-13-rmcp-33-and-local-signing-follow-up).

## 0.13.0

Released 2026-09-09

### Removed

- **The CrewAI adapter and the `crewai` Python extra.** CrewAI pins
  `chromadb ~=1.1.0`, which carries four advisories with no patched release;
  rather than keep an expired security exception, the adapter, its tests, docs,
  and audit suppression are gone. Use the LangChain, FastAPI, Anthropic, or MCP
  adapters instead.

### Changed

- **JACS is licensed under Apache-2.0 without the Common Clause.** The former
  additional restriction has been removed from the project license and all
  first-party package license files. Third-party notices continue to identify
  dependency licenses separately.
- **The Rust MCP server now supports MCP `2026-07-28` through RMCP 3.0.**
  Modern stdio clients can use `server/discover` without an initialization
  handshake, while legacy `2025-11-25` clients retain the existing
  `initialize` flow. Tool catalogs include a five-minute public cache hint;
  JACS remains stdio-only and does not enable RMCP HTTP, SSE, or OAuth
  transports.
- **New-agent algorithm selection is truthful across every binding.**
  `pq2025` remains the default, while explicit `ed25519` / `ring-Ed25519`
  requests now create genuine 32-byte Ed25519 public keys and emit the
  canonical `ring-Ed25519` signature label instead of silently substituting
  PQ keys. Rust, Python, Node, Go, CLI, and MCP accept the same user-facing
  labels and expose the algorithm actually created. Key rotation remains the
  explicit convergence path to `pq2025`.
- **Request bodies preserve their exact bytes across native bindings.** Python
  accepts strings and contiguous bytes-like objects, Node accepts strings,
  `Buffer`, and `Uint8Array` (including offset views), and Go preserves its
  existing byte-slice contract. Request-auth digests no longer require lossy
  UTF-8 conversion.
- **Canonicalization parity includes the published RFC 8785 vectors.** The
  portable core and Rust, Python, Node, and Go binding suites share the
  official serialization and UTF-16 property-ordering cases.
- **Rust 1.97.0 is now the repository-wide minimum toolchain.** Every active
  crate, CI job, release builder, wheel image, example, and user-facing
  installation guide now uses the exact current stable compiler. A root
  `rust-toolchain.toml` pins Rust 1.97.0 with Clippy and rustfmt, and bootstrap
  paths pin checksum-verified rustup 1.29.0 binaries.
- **Ephemeral agents cache their own public key.** Agent creation now stores the
  agent's public key under its hash in whichever storage the agent uses, so an
  ephemeral (memory-storage) agent resolves its own key through the same lookup
  path as a persistent one when inspecting documents it signed.
- **Node MCP `jacs_verify_document` matches the canonical contract.** The Node
  tool now requires `document`, raw `public_key` bytes, and `algorithm`
  (`ed25519` or `pq2025`) and verifies with exactly that key instead of the MCP
  process's loaded identity and trust store; the result reports integrity only.
- **Test suites track the closed agreement semantics.** Rust, Node, and Python
  tests assert `mathematical_checks_valid` for Agreement v2 reports and
  `complete: false` for legacy v1 inspection, matching the fail-closed reports
  the library now returns; the MCP integration tests that spawned the removed
  `full` profile are ignored with a reason until the capability broker exists.

### Security

- **2026-09-05: Explicit local MCP JSON/Agreement signing.** `jacs mcp
  --profile local-sign --config ./jacs.config.json` uses a signed configuration,
  one matching encrypted key pair and a fixed local document root. Nine scoped
  JSON/Agreement tools share advertisement and dispatch checks; verification
  remains the default and does not unlock a key. Agent provenance is not human
  approval. Sixty-two scoped tests and strict Clippy passed locally, including
  real stdio signing workflows. Broader file/media and frozen-profile MCP
  workflows remain separate capability work; the full runtime suite is not
  claimed green.
- **Public human-approval verification is available to opt-in native bindings.**
  One stateless binding-core method delegates to the existing verifier, with
  thin Python, Node and Go entrypoints preserving the full report and explicit
  caller-selected expectations and authority/provenance pins. Public evidence
  may be read from disk without an agent, private key or implicit enrollment.
  Both current-status facts remain `not_evaluated`; successful archival
  verification is not permission to execute. The optional `human-approval`
  feature leaves Rust default builds unchanged. Normal Python/npm/Go release
  profiles now select the optional vendored backend; slim builds can opt out.
  Exact installed Python/npm and relocated Go native consumer checks passed on
  macOS arm64, including public proof and ordinary disk/key signing. Source
  archives, load paths, lockfile subsets and report parity have regressions.
  Other distribution platforms and browser proof support remain separate
  release gates; no artifact was published.
- **Numeric hardening preserves existing RFC 8785 decimal behavior.** Raw JSON
  entry points retain nonintegral binary64 rounding while rejecting duplicate
  members and unsafe mathematical integers consistently across plain, decimal,
  and exponent spellings. Exact decimal preservation is separately opt-in as
  `jacs-json-safe-binary64-v1`; an explicit strict-policy rejection never
  falls back to the compatibility profile.
- **HTTP authorization credentials are bound to the actual request.**
  `build_request_auth_header` signs a canonical v2 claim set containing the
  signer/key, method, normalized absolute URL and query, exact body digest,
  audience, timestamp, and nonce under a dedicated domain separator. The
  verifier checks every binding before consuming shared replay state. Legacy
  `build_auth_header` credentials remain available for source compatibility,
  emit a WARN, and can be rejected by strict deployments with
  `JACS_REJECT_UNBOUND_AUTH_HEADER=true`.
- **Attacker-controlled Argon2 work factors are bounded before KDF work.** V2
  encrypted-key envelopes enforce a versioned Argon2id profile (8–19 MiB,
  1–2 passes, parallelism 1), serialized/ciphertext size limits, exact salt and
  nonce sizes, and strict field decoding before allocation or derivation.
  Rejections emit a structured WARN and increment
  `jacs_kdf_policy_rejections_total{kdf,profile}` without key/password data.
- **Response envelopes authenticate their complete protocol context.**
  `sign_response` now emits a domain-separated v2 envelope whose signature
  covers the payload, version/type, issuer, document ID, payload hash,
  timestamp, signer, algorithm, key hash, signature-scope version, and any
  additional fields. `verify_response_*_with_key` verifies the complete
  envelope and accepts equivalent raw or canonical-PEM trusted keys.
- **Node MCP transports bind signatures to the configured peer and session.**
  Incoming carriers use native `verifyResponseWithAgentId()` and dispatch only
  when the authenticated stable agent ID matches `expectedPeerAgentId` or an
  explicit `allowedPeerAgentIds` allowlist; an optional public-key-hash pin can
  bind the exact key. Missing policy fails closed. The literal-only
  `dangerouslyAllowAnyValidSigner: true` migration mode proves possession of a
  resolvable key but is explicitly not endpoint authentication. Outbound
  requests receive random, bounded, one-use wire IDs, so a valid response from
  another session cannot be transplanted merely because both callers reused
  the same local JSON-RPC ID.
- **Python MCP transports now enforce the same authenticated session contract.**
  FastMCP 3.2 middleware, SSE transports, streamable HTTP, and helper clients
  carry schema-valid signed JSON-RPC envelopes, require an explicit peer-agent
  policy (with an optional public-key-hash pin), bound request bodies, and use
  random bounded one-use wire IDs. Unsigned fallback remains an explicit
  compatibility opt-in and still preserves response correlation. The packaged
  examples require caller-generated identities and configured peer pins.
- **Framework outputs must be complete portable-v2 signed documents.** Python
  and Node adapters reject malformed, unsigned, or partially signed native
  results, and verification wrappers accept only a literal boolean `true` from
  native verification. Python FastMCP tool/task wrappers preserve their native
  result schemas while attaching the signed proof; Node Vercel streaming proves
  each exact message before exposing content.
- **Python release wheels include attestation support.** The canonical maturin
  feature set now compiles `attestation` alongside agreements and A2A, with an
  isolated wheel smoke test covering create, verify, and lift. Node's generated
  MCP declarations and source maps are included in package composition checks.
- **Signed-event consumption fails closed and carries verified provenance.**
  `unwrap_signed_event` no longer returns plain, legacy payload-only, malformed,
  or unknown-signer data with `verified: false`. Those cases are errors. A
  successful binding result always has `status: "verified"` plus authenticated
  signer, timestamp, algorithm, and document ID metadata.
- **Ambiguous JSON is rejected before cryptographic processing.** One strict
  decoder in `jacs-core` now rejects duplicate decoded object names recursively,
  including escape-equivalent names such as `"agentID"` and
  `"agent\u0049D"`. Native Rust, Python, Node, Go/CGo, and WASM raw-string
  entry points use it before create, update, sign, canonicalize, verify, A2A,
  response, agreement, W3C, attestation, email, schema, and key-source logic.
  Repeated array elements remain valid.
- **Replay nonce consumption is atomic and backend-injectable.** The default
  process-local Moka store now uses a per-key atomic entry operation, so exactly
  one concurrent verification accepts a nonce. Services can install a shared
  `ReplayStore`; `JACS_REQUIRE_SHARED_REPLAY_STORE=true` fails closed when
  only local state is configured or the shared backend errors. Structured
  replay events and `jacs_replay_checks_total{backend,outcome}` expose every
  decision without logging nonce contents.
- **Replay retention follows the credential's absolute expiry.** Payload,
  request-auth, signed-event, and W3C proof checks retain future-skewed nonces through
  `issued_at + max_age` (inclusive), rather than applying a fixed TTL from the
  verifier's current clock. External shared stores can use
  `request_auth_replay_ttl` to apply the same policy.
- **Persisted trust metadata fails closed.** Missing verification markers now
  deserialize as unverified, while duplicate and unknown fields are rejected;
  legacy bookmark records cannot silently become verified trust entries.
- **Protocol inputs and legacy key envelopes are bounded before parsing or
  cryptographic work.** Raw response/event/options inputs use the shared size
  policy, and legacy encrypted blobs are capped before PBKDF2 or AEAD work.
- **Missing signing-algorithm state is an error.** Request, response, and W3C
  helpers no longer silently substitute Ed25519 when the configured/native
  root algorithm is absent.
- **Public-key shape detection is deterministic.** Every exact 32-byte
  Ed25519 public key is accepted for cryptographic verification, regardless
  of its random byte distribution, and exact 2592-byte ML-DSA-87 keys retain
  their existing classification. Unknown key lengths now fail instead of
  being guessed as Ed25519 from a high non-ASCII byte ratio. This removes
  intermittent `key_not_found` results across Rust, Python, Node, and Go
  provenance verification without weakening signature checks.
- **Outbound trust-boundary fetches share one fail-closed policy.** Remote
  schemas, keys, registry records, DNS well-known keys, A2A cards, JWKS, and
  compatibility bindings use bounded time/body/redirect handling, proxy
  isolation, DNS pinning, and public-address enforcement. Loopback access is
  an explicit local-test/development exception.
- **Native binding lifetimes are race-safe.** Go handle copies share one
  synchronized lifecycle and concurrent/idempotent `Close` cannot free a
  handle still in use. Node async request-auth copies borrowed view bytes
  before leaving the event-loop thread.
- **The Python optional CLI installer is fail-closed.** It requires a pinned
  release checksum, bounds redirects/time/downloads/archive expansion, rejects
  links and traversal, preflights ZIP directory metadata before object
  allocation, installs atomically into owner-only version-and-platform caches,
  and refuses unsafe pre-existing cache paths. Remote HTTPS redirects cannot
  downgrade into loopback, local-test redirects remain same-origin, aggregate
  checksum manifests must name the exact asset without conflicting hashes, and
  Linux musl fails clearly while no musl CLI artifact is published.
- **The Node optional CLI installer now applies the same fail-closed policy.**
  It keeps remote HTTPS and loopback-test redirect contexts separate, redacts
  unsafe URLs, enforces one total deadline plus strict length and byte limits,
  validates the aggregate checksum before any archive download, and parses
  bounded TAR/GZIP and ZIP archives using Node built-ins only. Links, special
  files, duplicate members, excessive metadata/member counts, and expansion
  bombs are rejected; bounded local PAX metadata emitted by macOS `bsdtar` is
  accepted without permitting path, link, or size overrides. Executables are
  installed atomically as owner-only regular files into an exact
  version-and-platform user cache, so shared npm
  stores cannot reuse a host binary across architectures; Linux musl fails
  closed because no musl CLI asset exists.
- **Server verification no longer creates throwaway identities.** Request-auth,
  response-envelope, and signed-event verification now have stateless
  explicit-key entry points. Applications with Redis or another shared nonce
  store can verify the complete request context first and atomically consume
  the returned nonce themselves.
- **Protocol methods live on the public binding contract.** Request-bound auth,
  canonical JSON, response signing, verification-link helpers, and strict
  signed-event unwrapping are now on `SimpleAgentWrapper` and its Python,
  Node, and Go `SimpleAgent` surfaces, with shared parity tests.
- **Rotation proofs can be registry-bound.**
  `Agent::verify_transition_proof_for_rotation` validates the old-key proof
  and binds it to the expected stable agent ID and exact candidate new public
  key, preventing a valid detached proof from being transplanted.
- **A2A discovery identities are persistent and native-root-bound.**
  Well-known generators now reuse the persisted ES256 compatibility key,
  converge concurrent shared-storage replicas on one signed binding, and
  publish that binding at `/.well-known/jacs-compat-binding.json`. Obsolete
  ephemeral Ed25519 generator choices fail closed. ES256/JCS Agent Card
  verification is supported, while strict trust additionally checks the
  trusted native root, expected agent id/version, binding hash, compatibility
  JWK/kid, `a2a-agent-card` scope, expiry, signature, and an absolute seven-day
  signed-issuance freshness window (five-minute future skew). Well-known
  generation refreshes authentic bindings at six days under the shared
  issuance lock while preserving scopes and explicit expiry. Verified/TOFU remains
  explicitly origin/key-pin trust. JWKS and binding network reads use the
  shared bounded SSRF-safe fetch policy. Python and Node discovery servers now
  preserve the native signed card/JWKS/binding set verbatim and never fall back
  to unsigned wrapper documents. Their legacy assessment fallbacks reject
  `verified`/`strict`, and explicit A2A trust requires a full native agent
  document plus an out-of-band public key rather than a self-advertised card.
  TOFU and binding lifecycle updates use crash-safe advisory locks opened
  without following symlinks or hard links, preventing lock-file redirection
  from changing unrelated local files.
- **Digest-only evidence adapters no longer manufacture verified claims.**
  Normalizing arbitrary A2A or email bytes now emits a self-asserted
  `*-evidence-digest-recorded` claim instead of claiming that an A2A protocol
  or email signature was verified. Evidence verification results explicitly
  state that they compare only the embedded-byte digest; caller-controlled
  metadata cannot elevate assurance.

Dependabot remediation (production + dev surfaces):

- **Rust, Python, and Node dependency locks were refreshed to their latest
  compatible releases.** `object_store` 0.14.1 admits patched `quick-xml`
  0.41.0, clearing RUSTSEC-2026-0194 and RUSTSEC-2026-0195; yanked `spin`
  0.9.8/0.10.0 releases are replaced by 0.9.9/0.10.1. Root Rust, npm, and Go
  audits report no vulnerabilities. Remaining no-fix or upstream-pinned
  findings are isolated to the optional SurrealDB and CrewAI graphs,
  documented with owners and review deadlines in `SECURITY_AUDIT.md`, and
  machine-checked by CI.
- **jacs-surrealdb 0.1.19: surrealdb 3.0.5 → 3.2.0.** Clears all open surrealdb advisories against the storage crate, including the high-severity arbitrary file read via `DEFINE ANALYZER` (GHSA-cc8f-fcx3-gpjr), the JWKS SSRF, the indexed `ORDER BY` field leak, and the deep-operator-chain DoS. Practical exposure was low (embedded `kv-mem`, JACS controls all queries) but the crate is published, so downstream usage may differ. Also drops the unmaintained `proc-macro-error2` from the dependency tree.
- **jacspy dev lock refreshed** (`uv.lock`; nothing here ships in the wheel — jacspy declares no required runtime deps, and the extras' version ranges already resolve to patched releases for end users): aiohttp 3.14.1, cryptography 49.0.0, starlette 1.3.1, python-multipart 0.0.32, langsmith 0.9.7, langchain 1.3.11, langgraph-sdk 0.4.2, langgraph-checkpoint 4.1.1.
- **jacsnpm dev/example locks refreshed**: hono 4.12.27 (transitive via `@modelcontextprotocol/sdk` devDependency; also in `examples/`), js-yaml 4.3.0. The published package's runtime deps were unaffected.
- **opentelemetry stack 0.30 → 0.32 in `jacs` core**: `opentelemetry` 0.32.0, `opentelemetry_sdk` 0.32.1 (fixes unbounded memory allocation in W3C Baggage propagation, GHSA-w9wp-h8wv-79jx), `opentelemetry-otlp` 0.32.0, `opentelemetry-appender-tracing` 0.32.0, `tracing-opentelemetry` 0.33. No source changes needed; the 34 observability tests (`otlp-logs`/`otlp-metrics`/`otlp-tracing` features) pass unchanged against the pre-bump baseline.
- The observability example had rotted (it called `provider.shutdown()` on the no-otlp stub type, and nothing CI-compiles that standalone workspace): it now enables the `otlp-*` features on its `jacs` dependency, drops its unused direct otel deps, and compiles again with `opentelemetry_sdk` 0.32.1 in its lockfile.

## 0.11.3


## 0.11.2

### Fixed

- **Storage sync-facade livelock under tokio.** `MultiStorage`'s synchronous
  methods drove `object_store` futures with `futures_executor::block_on`;
  `object_store::LocalFileSystem` cooperates with an ambient tokio runtime
  (`maybe_spawn_blocking`), so polling its futures on the foreign local pool
  from inside a tokio context livelocked episodically — the future self-wakes
  without progressing, pinning one core (surfaced as an indefinite freeze in
  hai's temporal-memory verified re-reads). Storage futures now run on a
  dedicated lazily-built tokio runtime; callers already inside a tokio
  context dispatch via a scoped thread. `list` drives the whole listing in
  one bridge call. wasm32 keeps `futures_executor` (no tokio there).

### Security

- Fixed `jacs document verify` so it verifies the document signature, not just schema and `jacsSha256`; forged documents with recomputed hashes now fail verification.

MCP/CLI hardening from a focused security review of the `jacs-mcp` and `jacs-cli` layers (each fix is test-covered):

- **MCP verify-trust bypass via `key_dir` closed.** `jacs_verify_text` / `jacs_verify_image` accepted a caller-supplied `key_dir` that bypassed the path policy and was consulted ahead of the trust store, letting a malicious client shadow a trusted signer's public key and forge provenance. The override is now disabled by default (returns a clear error); set `JACS_MCP_ALLOW_KEY_DIR=true` to opt in, and even then the directory is confined to the MCP base dir by the path policy.
- **Destructive MCP key rotation is now opt-in.** `jacs_rotate_keys` was dispatchable in the default profile with no gate; a prompt-injected client could force-rotate (and thus re-key) the agent's identity, invalidating every remote that pinned the old key. It now default-denies and requires `JACS_MCP_ALLOW_KEY_ROTATION=true`, mirroring the existing registration/untrust/inline-secrets gates, and logs a structured warning when blocked.
- **A2A first-contact is no longer presented as proven identity.** A `Verified`-policy first contact pins the key trust-on-first-use but only proves control of the card origin, not the claimed `jacsId`. `TrustAssessment` now carries a `first_contact` flag (surfaced through the `jacs_assess_a2a_agent` MCP result), the human-readable reason gains an explicit caveat, and a structured `a2a_first_contact_pinned` warning is emitted, so callers can refuse to treat origin-control as identity. (Also fixed the MCP assess result reading the trust level from the camelCase `trustLevel` field.)
- **W3C request-proof verification no longer overstates its guarantee.** `jacs_w3c_verify_request` verifies the proof against a caller-supplied DID document that is never independently resolved or trust-pinned, so a success is proof-of-possession, not proof of identity. The result now includes `did_document_trusted: false` and a reworded message making that explicit.
- **Observability on the serve path (CLAUDE.md norm).** The `jacs mcp` server now installs a STDERR tracing subscriber before serving, so verification/trust/auth warnings are no longer dropped to a no-op dispatcher. STDERR (never STDOUT) is used so the JSON-RPC transport stays byte-clean, and `jacs mcp` emits a structured startup line. (Scoped to the serve path so one-shot CLI commands that emit machine-readable envelopes to stderr are unaffected.)

Agreement v2 hardening from a multi-agent security review of the agreement vertical (each fix ships with a regression test):

- **Portable/WASM agreement verification is now cryptographic.** `jacs_core::agreements::v2::verify` — the only verify path in browser/WASM builds — previously returned `valid:true` from agreement-hash and status checks alone, never verifying any `agreementSignatures` entry and counting any `agentID` toward quorum, so a fully forged `final` agreement self-validated in the browser. It now verifies each signature against caller-supplied signer keys (mirroring the v1 detached path), counts only listed party members of the matching role toward quorum, and reports an explicit `verificationDepth`. The portable document verifier also gained the native unsigned-top-level-field rejection (SV-5).
- **Consent signatures bind the agreement identity.** A party signature covered only the consent-fields hash, so it could be transplanted onto a different agreement with identical terms/parties. `jacsId` is now part of the signed scope on both the native and portable paths, binding each signature to its agreement instance.
- **Quorum can no longer be unilaterally lowered.** A single signer-controller could rewrite `signaturePolicy` to `partyQuorum:1`, clear signatures, sign once, and reach `final`. Loosening the signature policy (lower quorum, fewer required witnesses/notaries, weaker minimum strength, broadened algorithms) is now rejected once an agreement is proposed, signed, or versioned.
- **Read-only verification is side-effect free; merges no longer launder forged signatures.** `verify`/`detect-conflict` previously persisted the caller-supplied document to storage before producing a verdict, and `merge`/`resolve` re-signed successors without checking carried signatures. Read-only operations now validate in memory without storing, `create` rejects caller-supplied signatures, and branch merge/resolve verify every carried signature before emitting a successor.
- **Agreement mutation fields are no longer silently dropped.** The documented camelCase mutation fields (`termsFormat`, `effectiveFrom`, `expiresAt`, `signaturePolicy`) were ignored on the native/CLI/MCP wire, which accepted only snake_case — diverging from the portable engine and the docs. The mutation wire format now accepts the documented camelCase fields uniformly across surfaces.
- **Agreement verification fails closed at the CLI and MCP boundaries.** `jacs agreement-v2 verify` exited 0 even on an invalid verdict (unlike `jacs verify`); it now exits non-zero. The `jacs_verify_agreement_v2` MCP tool surfaces an unambiguous top-level `valid`, no longer swallows report-parse failures, and logs a structured warning on invalid verifications.

Further Agreement v2, key, and storage hardening (each fix is test-covered):

- **Lifecycle time semantics.** `expiresAt` now gates new signing instead of retroactively invalidating an already-`final` agreement; `effectiveFrom` is enforced before signing; the native and portable engines agree.
- **Authoritative schema validation.** Both engines validate agreements against the embedded v2 JSON Schema, pin the exact v2 schema identity (defeating schema downgrade to a weaker/v1 schema), reject unknown top-level fields, and enforce date-time/uuid formats.
- **Version-chain and merge-link integrity.** Verification now reports how much of the version chain it actually validated (omitted/pruned history is surfaced, not silently accepted), and merge links bind and revalidate the merged branch's content hash (`jacsSha256`).
- **Binding-boundary resource guards (closes prior recursion-DoS findings).** Untrusted agreement JSON is bounded by iterative nesting-depth and byte-size caps before recursive processing, with caps on transcript/signature/party/link counts; transcript verification is now linear rather than quadratic. The Python bindings release the GIL around agreement crypto.
- **Remote public-key fetch.** Redirects are constrained to the same host/scheme allowlist with exact-host loopback matching (no `localhost.evil.com`-style prefix bypass), and the response body is size-capped.
- **Go FFI safety.** Every `extern "C"` export is wrapped in a panic boundary (a Rust panic can no longer abort the embedding host process), the Go re-encrypt path now uses the hardened atomic/0600 key write (no symlink follow, no traversal), and `Close()` no longer races in-flight calls.
- **Storage.** Document ids/versions are validated before forming storage keys, and object-store backends no longer silently overwrite an existing immutable document version (matching the SQLite insert-ignore semantics).

Agreement v2 developer experience:

- The core emits structured lifecycle tracing and logs verification failures at WARN; `jacs document create` no longer prints debug output (including the document body) to stdout.
- CLI/MCP agreement-v2 commands and tools are now discoverable (help on bare invocation, `--side-branch` with a `--side` alias, LLM-usable tool descriptions, legacy-v1 labels) and documented in the CLI reference.
- The getting-started multi-agent walkthrough is runnable, and `jacs.simple` exposes module-level Agreement v2 helpers for parity with the Node bindings.
- The Agreement v2 test suites (binding-core, jacs-wasm) now run in CI, with added stdin, notary-role, and WASM declaration-drift coverage.
- The pure agreement-policy helpers (consent/transcript hashing, signature-policy loosening guards) are single-sourced in `jacs-core` with the native engine delegating to them, and a differential parity test runs ~9k generated agreements through both engines' policy functions so the native and portable/WASM engines cannot silently drift.

### Dependencies

- **Rust advisories (cargo-deny).** `getset` 0.1.6 → 0.1.7, dropping the unmaintained `proc-macro-error2` (RUSTSEC-2026-0173); `pyo3` 0.24.2 → 0.29.0 in jacspy, fixing RUSTSEC-2026-0176 (out-of-bounds read in `PyList`/`PyTuple` iterator `nth`/`nth_back`) and RUSTSEC-2026-0177 (missing `Sync` bound on `PyCFunction::new_closure`; jacspy does not call `new_closure` directly). The pyo3 bump migrated jacspy off removed 0.2x APIs (`PyObject` → `Py<PyAny>`, `downcast` → `cast`, `with_gil` → `attach`, `allow_threads` → `detach`, `prepare_freethreaded_python` → `Python::initialize`, inline `#[pyfn]` → `#[pyfunction]`).

Resolved the open Dependabot alerts across the Python and Node binding manifests. The published `jacs` wheel declares no runtime dependencies (`dependencies = []`); every advisory was in a transitive dev/optional-extra dependency or an example lockfile, not in the shipped library.

- **Python (`jacspy/uv.lock`).** Added patched-version floors to `[tool.uv] constraint-dependencies` in `jacspy/pyproject.toml` and re-resolved the lock: idna ≥3.15, urllib3 ≥2.7.0, requests ≥2.33.0, pillow ≥12.2.0, langchain-core ≥1.3.3, langsmith ≥0.8.0, langgraph ≥1.0.10, authlib ≥1.6.12, PyJWT ≥2.12.0, python-multipart ≥0.0.27, python-dotenv ≥1.2.2, uv ≥0.11.6. The re-resolution also dropped `diskcache` (no patched release) from the tree.
- **Node (`jacsnpm`, `jacsnpm/examples`).** Raised the `qs` override to ≥6.15.2 and regenerated both lockfiles (`npm audit` reports 0 vulnerabilities).
- **WASM smoke example (`jacs-wasm/examples/vite-smoke`).** Bumped `vite` to ≥6.4.2.
- **chromadb (GHSA-f4j7-r4q5-qw2c).** No patched release exists (latest 1.5.9 is still in range; pinned `~=1.1.0` by the optional `crewai` extra) and it is absent from the published wheel, so the alert was dismissed as tolerable risk rather than patched.

## 0.11.1

(unreleased)

### Added

- Added W3C DID interop helpers for additive `did:wba` projection, agent description and `.well-known` discovery artifacts, request-bound DID authentication proofs, and cross-language CLI/MCP/Python/Node/Go smoke coverage.

### Security

Key-management hardening from a focused security review (each fix is test-covered):

- **A2A key-substitution defense (TOFU pinning).** A verified self-published JWKS only proves control of the Agent Card's origin, not the claimed `jacsId`. `assess_a2a_agent` now pins the verifying A2A key trust-on-first-use, keyed by `jacsId:jacsVersion`; a later card for the same id/version that presents a different key is downgraded to `Untrusted` (refused under the `Verified`/`Strict` policies). Legitimate key rotation bumps the version and produces a fresh pin, so it is not flagged. Pin-store failures degrade gracefully (the agent stays `JacsVerified`).
- **A2A JWKS transport hardening.** JWKS used for trust decisions must now be served over `https`; plaintext `http` is rejected for non-loopback origins (`agent_card_origin`), closing a network-MITM key-substitution vector. `http` is still permitted for loopback hosts (local development).
- **Legacy v1 signature content is denied by default.** A legacy v1 signature (no `signatureContentVersion`) does not authenticate its signature metadata (`agentID`, `date`, `jti`, `signingAlgorithm`). Use the explicit migration API to re-sign it as v2. An audited archive-compatibility workflow may opt in with `JACS_ALLOW_LEGACY_SIGNATURE_CONTENT=true`; even then, verification results suppress the unauthenticated signer, version, and timestamp fields. The historical `JACS_REJECT_LEGACY_SIGNATURE_CONTENT=true` override remains supported and takes precedence.
- **Hardened key re-encryption across the binding/MCP surface.** `binding-core`'s `reencrypt_key` (reachable from Python, Node, and the `jacs_reencrypt_key` MCP tool) previously wrote the re-encrypted private key with a bare `std::fs::write` (process-umask permissions, symlink-following, non-atomic). It now routes through the shared `reencrypt_private_key_file` primitive that writes atomically with owner-only `0o600` and refuses to follow symlinks, and validates the config-derived key filename against path traversal.
- **Private-key password no longer leaks via `Debug`.** `Config` and `Agent` now carry hand-written `Debug` impls that redact the at-rest key password (and, for `Config`, the database URL and raw config JSON), so the password can no longer reach logs or panic output through `{:?}`.
- **Decrypted signing key is zeroized.** The plaintext private key copied into the signing path (`sign_string` / `sign_bytes` / `sign_batch`) is now held in a `zeroize::Zeroizing` buffer and wiped after each operation, closing a memory-scraping window.
- **Key rotation marks the retired key obsolete and warns.** The old encrypted private key is still retained on disk after rotation (audit/recovery), but `FsEncryptedStore::rotate` now writes an owner-only obsolescence marker (`*.obsolete.json`) recording the superseded version, exposes `archived_key_obsolescence` / `is_archived_key_obsolete` for tooling, and logs a warning that the retained key is obsolete and still decryptable with the old password.

## 0.11.0

(unreleased)

## Unreleased

### Added

- New crate `jacs-core` (portable JACS protocol layer) that compiles for both native and `wasm32-unknown-unknown`. Holds the canonical-JSON serializer, embedded schema set, AES-256-GCM + Argon2id encrypted-key envelope (V2) plus the legacy PBKDF2 reader, `DetachedSigner` trait + Ed25519 (`ed25519-dalek`) and pq2025 (`fips204`) backends, `CoreAgent` sign/verify, and multi-party agreement payload helpers. No I/O — pure protocol.
- New crate `jacs-wasm` with the browser bindings (`wasm-bindgen` wrapper around `jacs-core`). Exports `initJacsWasm`, `createEphemeral`, `importEncryptedAgent`, `importEncryptedAgentFiles`, `createVerifier`, plus the `CoreAgentHandle` methods (`signMessageJson`, `verifyJson`, `verifyWithKeyJson`, `exportAgent`, `getPublicKeyBase64`, `algorithm`, `isUnlocked`, `clearSecrets`, `signAgreementJson`, `verifyAgreementJson`), the `createAgreementJson` free function, the `localStore.*` browser-storage helpers (with `RefusedPayload` / `StorageUnavailable` / `QuotaExceeded` / `KeyNotFound` error codes and a defense-in-depth secret-leak tripwire), the `workerHandleMessage` dispatcher used by the `@jacs/wasm/worker` subpath, and a hand-written TypeScript wrapper (`index.ts`) that single-sources `localStore` from the camelCase exports. Release automation targets npm as `@jacs/wasm` through `release-wasm.yml` on `wasm-vX.Y.Z` tags; source packaging was completed, but no registry version had been published as of the 2026-07-09 distribution baseline.
- Web Worker bridge (`@jacs/wasm/worker`): `worker/index.ts` (main-thread API: `createEphemeralInWorker`, `importEncryptedAgentInWorker`, `WorkerAgentHandle`, `terminateWorker`) + `worker/jacs-worker.ts` (worker-side bootstrap routing `postMessage` events through Rust). Replies are always structured `{ id, ok, result | error }` — never thrown exceptions — so `id` correlation survives error paths.
- `jacs-wasm/scripts/finalize-pkg.sh` (idempotent post-`wasm-pack build` step): derives the version from `jacs-wasm/Cargo.toml`, merges `package.template.json` into `pkg/package.json`, sandbox-compiles the TS wrapper + worker glue, copies README. Fixture: `scripts/tests/finalize-pkg.test.sh`.
- `jacs-wasm/examples/vite-smoke/` (Vite + Playwright smoke that loads the locally built `pkg/`, signs, verifies, asserts `valid === true`) and `jacs-wasm/examples/worker-smoke/` (creates an ephemeral pq2025 agent in a Web Worker and signs + verifies a message).
- Cross-compat tests in `jacs/tests/wasm_compat_cross.rs` confirming that documents signed by native `jacs::Agent::signing_procedure` verify through `jacs_core::CoreAgent::verify_with_key` and vice versa.
- `SigningAlgorithm::from_wire_str` recognises both `"ed25519"`/`"pq2025"` and the legacy native `"ring-Ed25519"` form so signed documents from either platform verify on the other.
- `scripts/forbidden-deps.sh` extended for `jacs-wasm`; new Make targets `build-wasm`, `test-wasm`, `publish-jacs-wasm`, `release-jacs-wasm`, `retry-jacs-wasm`. `make versions` / `check-versions` now cover `jacs-core` and `jacs-wasm`.
- Documentation: new READMEs for `jacs-core` and `jacs-wasm`; `jacsnpm/README.md` carries a callout pointing browser users to `@jacs/wasm`; `CLAUDE.md` Version Bump Checklist updated for the two new crates.

### Verification status

- **Verified on every CI build (and locally):** `cargo test -p jacs --lib` (836 tests, no regression), `cargo test -p jacs-core` (74 tests across 10 suites), `cargo test -p jacs-wasm` (32 native tests + 7 `#[wasm_bindgen_test]` tests gated as `ignored` for non-browser runs), `jacs/tests/wasm_compat_cross.rs` (native ↔ jacs-core cross-compat), `RUSTFLAGS="-D warnings" cargo check -p jacs -p jacs-core -p jacs-binding-core -p jacs-mcp -p jacs-cli -p jacs-wasm`, `scripts/forbidden-deps.sh jacs-core wasm32-unknown-unknown`, `scripts/forbidden-deps.sh jacs-wasm wasm32-unknown-unknown`, `jacs-wasm/scripts/tests/finalize-pkg.test.sh`.
- **Verified only on CI (`release-wasm.yml` browser lane), not on local developer machines by default:** `wasm-pack test --headless --chrome` (the 7 browser-only `#[wasm_bindgen_test]` cases under `jacs-wasm/tests/web.rs`, `local_store.rs`, `worker.rs`, `agreement.rs`), the `jacs-wasm/examples/vite-smoke/` Vite + Playwright sign/verify smoke, and the `jacs-wasm/examples/worker-smoke/` Web Worker example. CI uses `browser-actions/setup-chrome@v1` which installs a matched Chrome + chromedriver pair; locally these require manually matching chromedriver to the installed Chrome major.

### Security

- Added `jacs-signature-v2` signature-content binding so new signatures cover the placement key, signed field names and values, and signature metadata; legacy unsigned-version documents verify only through the warning-emitting legacy path.
- Removed RSA/RSA-PSS from supported JACS key creation, signing, A2A/JWS examples, bindings, fixtures, generated docs, and default algorithm lists; tests that previously exercised RSA now cover Ed25519 instead.
- Switched new encrypted private-key writes to an Argon2id + AES-256-GCM JSON envelope while keeping legacy PBKDF2 raw envelopes decrypt-only.
- Upgraded Hickory DNS dependencies to `0.26.1` with `dnssec-ring`.
- Split `jacs-surrealdb` out of the default workspace so the default dependency graph and `cargo audit` path no longer pull the SurrealDB transitive RSA dependency.
- Added per-request nonces to JACS Authorization headers emitted by `build_auth_header`, matching replay-protected HAI API credentials.

### Added

- Added JACS email transport detection and typed verification results for migration from attachment-backed signatures to HTML-inline signed email.
- Added HTML-inline email helpers for PNG logo header embedding/extraction, topmost hidden-envelope parsing, artifact stripping, HTML equivalence normalization, and inline pre-image payload construction.
- Added `verify_signed_email` and `verify_html_inline_email_content` entrypoints so callers can route attachment and HTML-inline email through one JACS-owned verification surface during migration.
- Exposed `verify_html_inline_email_document` for HAI API callers that need verified inline document bytes plus parsed MIME parts for field-level forensics.

### Changed

- Consolidated the schema surface around generic signed documents, agreements, signatures, agents, A2A, and config.
- Removed retired workflow schemas and generated docs for message, task, commitment, todo, agentstate, program, node, eval, and the action/service/tool/unit/contact/embedding/todoitem components.
- Updated A2A, bindings, CLI/MCP contracts, examples, docs, and generated schema reference output for generic document payloads and explicit A2A skills while preserving the legacy `sign_message` / signed-email `jacsType: "message"` compatibility label.

### Fixed

- HTML-inline email verification now reports generated-HTML presentation tamper as `html_equivalence_failed`, returning `Failed` in strict mode and `PartiallyVerified` in degraded mode after the signed text body, headers, and user attachments verify.

## 0.10.2

Released 2026-05-07

## 0.10.1

(unreleased)

### Security

- Hardened config, key, trust, rotation journal, text, and media file IO against symlink and hard-link write races.
- Reworked `secure_io` on Unix to use opened parent-directory capabilities with fd-relative operations; strict JACS-owned state rejects parent symlinks by default.
- Added a `secure_io` guard in pre-commit and CI for newly introduced raw filesystem writes/reads in sensitive modules.

### Fixed

- Inline markdown/text signing now writes a full signed JACS document YAML footer between the existing `BEGIN/END JACS SIGNATURE` markers. Re-signing edited content by the same agent preserves `jacsId`, creates a new `jacsVersion`, and sets `jacsPreviousVersion`; legacy mini YAML blocks still verify.
- Generic document verification now recognizes inline-signed markdown/text by marker or `text/plain` / `text/markdown` MIME and dispatches to the inline verifier instead of failing as non-JSON.
- Added regression tests confirming image signatures, including robust LSB payloads, continue to embed/extract full signed JACS document JSON that verifies through normal JACS document verification.

### Release

- Local Rust publish targets now publish `jacs-media` before dependent crates, matching CI.

### Documentation

- Refreshed the repo, crate, CLI, Python, Node, and jacsbook landing docs around JACS as an open source provenance layer for agents and artifacts.
- Simplified quickstart and use-case guidance, removed stale release-note framing, and made `jacs mcp` the canonical user-facing MCP server path.
- Expanded visible docs to emphasize JSON/files, Markdown/text, images, and Rust email signing while keeping HAI.AI positioned as the hosted platform path for verified documents and agent behavior.
- Added API migration notes for consuming the new full inline-text footer shape and keeping the old synthetic inline metadata path as a legacy fallback.

## 0.10.0

### New

- **Inline text signatures.** `jacs sign-text <file>` / `jacs verify-text <file>` append YAML-bodied JACS signature blocks to the end of markdown and text files. The file *on disk* is preserved byte-for-byte (no PGP-style wrapping, no dash-escaping); the *hash input* is LF-normalised with trailing whitespace trimmed under the `canonicalization: jacs-text-v1` tag. Unordered multi-signer (matches the existing agreement model). Full language parity: Python `sign_text` / `verify_text`, Node `signText` / `verifyText`, Go `SignText` / `VerifyText`, and MCP tools `jacs_sign_text` / `jacs_verify_text`. Signature block body is valid YAML 1.2 between clear `-----BEGIN/END JACS SIGNATURE-----` markers — skimmable by humans, parseable by any YAML library. Signatures use a domain-separated pre-image (`JACS-INLINE-TEXT-V1\nsha256:<hash>`) so they cannot be replayed against other JACS surfaces. Schema hardening: `signatureBlockVersion: 1`, `publicKeyHash`, explicit `algorithm` / `hashAlgorithm` / `canonicalization` fields, `deny_unknown_fields`, 16 KiB body cap, 256-block file cap, no YAML anchors/tags/aliases. Marker-collision protection (lib + CLI layer): `sign-text` refuses (hard error) to sign input that contains a column-zero `-----BEGIN JACS SIGNATURE-----` line that is not part of a fully-valid block (BEGIN + END pair whose YAML body parses as `SignatureBlockYaml`); authors writing about the format indent the marker or use another documented workaround. The signature payload is emitted as a YAML literal-block scalar (`signature: |`) wrapped at 64 columns for human-readable on-disk inspection.
- **Image signatures — PNG, JPEG, WebP.** New `jacs-media` crate provides 100% Rust, Apache-2.0 / MIT embedding via PNG iTXt, JPEG APP11, and WebP XMP/EXIF chunks. Embedded payload is base64url-encoded JACS signed-document JSON (deliberately JSON, not YAML — images are binary containers). Signed claim carries `mediaSignatureVersion: 1`, `format`, `canonicalization: "jacs-media-v1"`, `hashAlgorithm: "sha256"`, `contentHash`, `embeddingChannels`, `robust`, and optional `pixelHash`. `jacs sign-image <in> --out <out>` / `jacs verify-image <file>` / `jacs extract-media-signature <file>`. `extract-media-signature` prints decoded JSON by default; `--raw-payload` gives the base64url wire form. Optional `--robust` LSB fallback for PNG/JPEG (OFF by default; WebP robust LSB is deferred). Single-signer semantics: re-signing overwrites; `--refuse-overwrite` opts into first-signer-wins. Payload size caps (64 KiB) surface `PayloadTooLarge` cleanly. Full language and MCP parity. Clean-room: zero AGPL code, `cargo deny` gate, cites prior-art without copying.
- **Strict vs permissive verify mode.** Every verify surface accepts a `--strict` flag (CLI) / `strict=True` (Python) / `{ strict: true }` (Node) / `VerifyTextOpts{Strict: true}` (Go). Default is **permissive** — a missing signature is a typed status (CLI exit 2, no throw). Strict opt-in treats missing-signature as a real failure (CLI exit 1, throws / rejects / returns `Err`). For both text and image: only file-level failures (`MissingSignature`, file-level `Malformed`) escalate in strict mode; per-block outcomes (`KeyNotFound`, `InvalidSignature`, `HashMismatch`, `UnsupportedAlgorithm`, per-block `Malformed`) stay as statuses inside the result envelope.
- **Key-dir override.** `--key-dir <dir>` on `verify-text` / `verify-image` lets callers supply a directory of `<signer_id>.public.pem` files without importing them into the local trust store. Resolution order: self → `--key-dir` (when provided) → local trust store → DNS. When `--key-dir` is provided, a matching `<signer_id>.public.pem` wins over the trust store for that specific signer; signers not present in the directory fall through to the trust store.
- **DNS-published key resolution.** The `DefaultKeyResolver` now plugs `jacs/src/dns/` into its inline resolver: when a signer's key is not in `--key-dir` or the local trust store, JACS performs a TXT lookup at `_v1.agent.jacs.<signer_domain>` for any embedded `jacsAgentDomain` and verifies the published `jac_public_key_hash`. Soft-fails to `KeyNotFound` if DNS is unreachable, the record is missing, or the digest does not match — same semantics as the rest of the resolver chain. Gated by the `dns-lookup` capability bit.
- **`ErrorKind::MissingSignature`.** New typed error kind. Permissive mode returns it as a status; strict mode raises it. Exposed as `MissingSignatureError` (Python), message-pattern (Node), and `ErrMissingSignature` sentinel (Go).
- **MCP path policy.** `jacs-mcp/src/path_policy.rs` ships a centralised six-layer file-path policy (base-dir + canonicalisation, absolute-path rejection, traversal-sequence rejection, symlink rejection by default, output-overwrite gate, backup-file placement). All Wave-3 MCP tools route through it; Python and Node MCP adapters delegate to the Rust helper via PyO3 / NAPI bindings.
- **Shared `write_backup_or_err` helper.** Single `<path>.bak` writer used by both inline-text and image sign paths. Refuses symlink targets, defaults to mode `0o600`, and honours `unsafe_bak_mode` opt-out on both `SignTextOptions` and `SignImageOptions`.

### Changed

- `SimpleAgentWrapper` surface grows from 27 to 32 methods. Method-parity fixtures updated accordingly.
- CLI grows from 33 to 38 commands.
- MCP server exposes 5 new tools; total 48 (was 43). Python and Node MCP adapters register the same 5 tools day-one (Q6 parity).
- `ResolvedKey.public_key_pem` doc comment now states the dual-shape contract explicitly: Ed25519 / pq2025 hold raw key bytes, RSA-PSS holds full PEM bytes.

### Migration

- No breaking changes. All existing APIs unchanged.
- Consumers of `ErrorKind` must extend match statements to handle the new `MissingSignature` variant (or add a catch-all `_`).
- A JACS inline signature proves "agent X signed these canonical bytes at their claimed time." It does **not** prove first creation or legal ownership — wording in user-facing docs is deliberately narrower than in earlier drafts.

## 0.9.15

### Refactoring

- `binding-core::SimpleAgentWrapper`: extracted `serialize_json`, `encode_base64`, `decode_base64`, `conversion_error`, `Self::from_agent` helpers; removes repeated constructor/error boilerplate
- `jacspy::SimpleAgent` (PyO3): extracted `py_runtime_err`, `map_py_runtime_result`, `simple_agent_with_info`, `signed_document_result`, `verification_result` helpers
- `jacs-cli/src/main.rs` split: new `agent_loader.rs` (config load + DNS policy overrides) and `password_bootstrap.rs` (env/file/legacy password resolution), each with unit tests; `main.rs` -342 lines
- Storage backends: shared helpers in `jacs/src/storage/common.rs` (key parsing, document reconstruction, signature extraction, field-filter shaping) consumed by DuckDB / PostgreSQL / Redb / SurrealDB / SQLite / Rusqlite

### Tests

- New `jacs/tests/fixtures/keys/agent-ed25519.{private.pem.enc,public.pem}` and matching committed agent JSON; RSA-PSS fixtures retained for legacy read-compat
- `jacs-mcp/tests/support/mod.rs`: added `prepare_temp_workspace_ed25519()` + `AGENT_ID_ED25519` alongside the existing RSA-PSS helper; signing-path tests (`audit`, `memory`, `search`, `integration`) use the Ed25519 variant
- `jacs/tests/agent_tests.rs`: split into `test_rsa_fixture_load_exposes_algorithm` (RSA load-only) and `test_update_ed25519_agent_and_verify_versions` (Ed25519 update round-trip); both `#[serial]` to prevent env-var races
- `jacs/tests/lifecycle_tests.rs`: lifecycle env now forces `JACS_AGENT_KEY_ALGORITHM=ring-Ed25519`; low-level creation test switched to Ed25519
- `jacsgo/simple_test.go`, `jacsnpm/test/simple.test.js`: hardcoded `RSA-PSS` flipped to `ring-Ed25519`
- `jacspy/tests/test_simple_agent_binding_shapes.py`: 9 new tests locking PyO3 return shapes
- `jacspy/tests/test_simple.py`: `TestAllAlgorithms.test_full_flow` parametrize drops `RSA-PSS` (still covered in `test_a2a*.py`)

### Makefile

- Deleted `release-all`; `release-everything` now directly tags crates / PyPI / npm / CLI / storage backends

## 0.9.14

### Config Signing and Key Rotation Hardening

- Config signing/verification: configs signed on create, rotation, and migration; tamper detection on load
- `rotate_with_mutex()` replaces per-binding rotation logic — CLI, binding-core, and MCP share the full pipeline (journal, save, config re-sign)
- Write-ahead journal for crash-safe key rotation with rollback recovery
- `jacsKeyRotationProof` in agent schema — cryptographically verifiable transition proofs signed with old key
- `verify_transition_proof()` on Agent

### Security

- Bounded gzip inflation during embedded-file export (prevents decompression bombs via `JACS_MAX_DOCUMENT_SIZE`)
- Atomic owner-only password file creation (0600); reject group/world-readable `.jacs_password` files
- Symlink-safe journal writes
- Upgraded fastmcp 2.14.0 -> 3.2.0 (CVE-2026-32871 SSRF/path traversal, CVE-2026-27124 OAuth confused deputy)
- Removed transitive lupa vulnerability (CVE-2026-34444) by eliminating pydocket/fakeredis dep chain
- Bumped hono 4.12.12, @hono/node-server 1.19.13, aiohttp 3.13.5, cryptography 46.0.7, Pygments 2.20.0
- Removed vendored fastmcp 2.x submodule

### Breaking

- License simplified: dual Apache-2.0/MIT -> Apache-2.0 only
- `JACSMCPServer` uses `http_app()` instead of `sse_app()` (fastmcp 3.x); deploy with `mcp.http_app()` for uvicorn

### Bindings

- `rotate_keys` wired through all bindings (Python, Node.js, Go, MCP)
- `sign_file` / `signFileSync` now raise on non-existent files (Python + Node.js)

### Fixes

- Fixed `DocumentService` mock missing `verify` method (CI compile error)
- Fixed example imports: `from mcp.server.fastmcp` -> `from fastmcp`
- DNS TXT record parsing: filter for `v=jacs` records among SPF/DKIM/DMARC
- Version-date ordering preferred over mtime for document versions

### Tests

- 10 rotation edge-case integration tests, proptest-based crypto fuzzing
- Config signing integration tests (814 lines)
- Cross-binding parity and MCP contract snapshot updates

## 0.9.13

### Cross-Language Feature Parity Enforcement

Added an automated parity enforcement system that catches binding drift across Rust, Python, Node.js, and Go through canonical JSON fixtures and snapshot tests.

**New fixtures (single source of truth for all languages):**
- `binding-core/tests/fixtures/method_parity.json` — 26 `SimpleAgentWrapper` public methods
- `binding-core/tests/fixtures/parity_inputs.json` — added `error_kinds` array (13 `ErrorKind` variants) and `sign_message_invalid_json_behavior` behavioral note
- `binding-core/tests/fixtures/adapter_inventory.json` — framework adapter modules and exported functions
- `binding-core/tests/fixtures/cli_mcp_alignment.json` — CLI-to-MCP tool mapping (16 aligned, 15 CLI-only, 27 MCP-only)
- `jacs-cli/contract/cli_commands.json` — 29 CLI commands + 4 feature-gated, with `mcp_tool` and `mcp_excluded_reason` fields

**New tests:**
- Rust: `method_parity.rs` (3), `parity.rs` error kind tests (2), `adapter_inventory.rs` (5), `cli_command_snapshot.rs` (4), `cli_mcp_alignment.rs` (5) — 19 new tests
- Python: `test_method_parity.py` (4), `test_error_parity.py` (9 incl. runtime triggers), `test_adapter_inventory.py` (5+) — 18+ new tests
- Node.js: `method-parity.test.js` (5), `error-parity.test.js` (4), `adapter-inventory.test.js` (5) — 14 new tests
- Go: `method_parity_test.go` (3), `error_parity_test.go` (4), `mcp_contract_drift_test.go` (3) — 10 new tests

### CLI

- Re-enabled `task create` command handler (was commented out; may be used by a2a)
- Extracted `build_cli()` public function from `main()` so snapshot tests can walk the Clap tree programmatically

### Documentation

- Added `DEVELOPMENT.md` — full API reference for Rust, Python, Node.js, and Go with examples, feature flags, storage backends, security, and framework adapters
- Added "Feature Parity Enforcement" section to `AGENTS.md` with fixture inventory and what-to-update-when guide
- Added "Feature Parity" section to `DEVELOPMENT.md` linking to `AGENTS.md`
- Updated `README.md` with refreshed messaging and streamlined content
- Updated binding READMEs (`jacspy`, `jacsnpm`, `jacsgo`, `jacs-cli`, `jacs-mcp`) — consolidated to reference `DEVELOPMENT.md`

## 0.9.12

(unreleased)

## 0.9.11

(unreleased)

## 0.9.10

(unreleased)

## 0.9.9

(unreleased)

## 0.9.7 (unreleased)

### Features

- **OS Keychain Integration**: Store and retrieve private key passwords from the OS credential store (macOS Keychain, Linux Secret Service via D-Bus). Eliminates the need for environment variables or plaintext password files on developer workstations.
  - New CLI commands: `jacs keychain set`, `jacs keychain get`, `jacs keychain delete`, `jacs keychain status`
  - Automatic password resolution: env var -> password file -> OS keychain
  - New config field `jacs_keychain_backend` (`"auto"`, `"macos-keychain"`, `"linux-secret-service"`, `"disabled"`)
  - Set `JACS_KEYCHAIN_BACKEND=disabled` for CI/headless environments
  - Feature-gated behind `keychain` Cargo feature (enabled by default in `jacs-cli`, optional in `jacs` core)
- **Memory-pinned key storage**: Decrypted private key bytes are now held in `mlock()`-pinned memory (`LockedVec`) that is excluded from core dumps (`MADV_DONTDUMP` on Linux) and zeroized before `munlock()` on drop.
- **Key directory safety**: `quickstart` and `create_with_params` now generate `.gitignore` and `.dockerignore` files in the key directory to prevent accidental exposure of private keys and password files.

### Security

- New `KeyBackend::OsKeychain` variant for desktop OS credential stores
- `resolve_private_key_password()` is now the single source of truth for password resolution across all encryption/decryption paths
- Platform integration tests for macOS Keychain (real backend) and Linux Secret Service

---

## 0.9.6

### Fixes

- Fix jacs-cli publish failure: remove unused `SimpleAgent` imports that caused `-D warnings` compile errors in CI
- Fix crates.io release workflow: add explicit `cargo check -D warnings` step before publish so compile failures are caught early
- Include `deprecation.js` and `deprecation.d.ts` in npm package bundle (was missing from `files` in package.json)

### Docs

- Add `RELEASING.md` with complete version bump checklist and release process

## 0.9.4

### API and core

- **`update_agent()`**: New API to update in-place agent data and re-sign as a new version (Rust `SimpleAgent` and free function).
- **`migrate_agent()`**: New API to patch legacy agent documents (e.g. add `iat`/`jti` in `jacsSignature`) and re-sign; returns `MigrateResult` with `jacs_id`, `old_version`, `new_version`, `patched_fields`.
- **`get_public_key()` / `get_public_key_pem()`**: Public key is read via agent/config abstraction; PEM output normalized via new `normalize_public_key_pem()` in `jacs::crypt` (handles raw bytes and existing PEM).
- **Non-strict `verify()`**: When document load fails (e.g. hash mismatch), non-strict mode returns a `VerificationResult` with `valid: false` and errors instead of a hard error.

### Storage and config

- **Filesystem storage**: Paths are resolved against a stored base directory; relative paths are joined to the base, absolute paths used as-is.
- **jacspy / jacsnpm**: Nested `config_path` / `configPath` and storage path resolution fixed; create() no longer leaves generated password in process env; installer integrity checks (checksums, safe archive members); `verify_by_id`/`verifyById` use native storage lookup.

### MCP and CLI

- **MCP state file access**: State file operations restricted to configured roots (`JACS_DATA_DIRECTORY`, `jacs_data`); optional env `JACS_MCP_ALLOW_ARBITRARY_STATE_FILES` and `JACS_MCP_ALLOW_INLINE_SECRETS`.
- **A2A trust**: `TrustLevel` display strings now PascalCase (`JacsVerified`, `ExplicitlyTrusted`); optional agent-card origin and JWS verification for trust assessment.

### Documentation

- **jacsbook**: Installation and setup updated for Node, Python, Go, Rust, and MCP; decision-tree, quick-start, and examples refreshed.
- **W3C**: New `jacs/docs/W3C_AI_AGENT_PROTOCOL_NOTES.md` with public position on W3C AI Agent Protocol alignment and interoperability.
- **Security**: `docs/security/jacspy-jacsnpm-hardening-tasks.md` added; READMEs (jacsnpm, jacspy, jacsgo) and attestation/A2A contract test expectations updated.

---

## 0.9.3 (2026-03-08)

- **crates.io**: User-Agent header on API calls; release workflow uses curl retries and tolerates exit 101.
- **Dependencies**: Bumps for ajv, minimatch, hono, @hono/node-server (jacsnpm), authlib (jacspy). Release v0.9.3 (#49).

---

## 0.9.2 (2026-03-06)

- **Release**: Version bump 0.9.2; release configs and CLI release workflow updates; paper update; cargo workspace alignment.

---

## 0.9.1 (2026-03-06)

- **Unified CLI**: Single `jacs` binary provides CLI and MCP (`jacs mcp`). Install via `cargo install jacs-cli`. Deprecated shims: `jacs mcp install`, `jacs mcp run`.
- **CI**: rust.yml tests jacs-cli and jacs-mcp; release-cli.yml builds jacs-cli; release-crate.yml includes jacs-cli in version check and publish. setup.sh and .mcp.json updated for unified jacs mcp.
- **jacs-mcp**: Spawns `jacs mcp` via jacs-cli; removed empty `http = []` stub. Contract snapshot 0.9.0 → 0.9.1.
- **Dependencies**: Bumps for ajv, minimatch, hono, @hono/node-server (jacsnpm), authlib (jacspy).
- **Build**: Windows build fix; CLI retry behavior; compiler warnings fixed (including attestation feature). Publish components and CLI docs.

---

## 0.9.0

### Attestation

- **Attestation module**: Feature-gated (`--features attestation`) system for creating evidence-based trust proofs on top of cryptographic signing. Attestations bind claims, evidence references, derivation chains, and policy context to signed JACS documents.
- **Core types**: `AttestationSubject`, `Claim`, `EvidenceRef`, `Derivation`, `PolicyContext`, `DigestSet` in `jacs/src/attestation/types.rs` with full JSON Schema at `schemas/attestation/v1/attestation.schema.json`.
- **Create attestation**: `create_attestation()` API with subject, claims, optional evidence/derivation/policy. Claims support `confidence` (0.0-1.0) and `assuranceLevel` (self-reported, verified, audited, formal).
- **Verify attestation**: Two-tier verification -- local (signature + hash, <1ms) and full (evidence digests, freshness, derivation chain, <10ms). Structured `AttestationVerificationResult` output.
- **Lift to attestation**: `lift_to_attestation()` upgrades existing signed documents to attestations by wrapping them as the attestation subject with additional claims.
- **DSSE export**: `export_attestation_dsse()` wraps attestations as in-toto Statements in DSSE envelopes for SLSA/Sigstore/in-toto compatibility. Predicate type: `https://jacs.dev/attestation/v1`.
- **Evidence adapters**: Pluggable `EvidenceAdapter` trait with built-in adapters for A2A artifacts and email evidence. Custom adapter support via `normalize()` / `verify_evidence()` contract.
- **Derivation chains**: Track multi-step transformations with input/output digests, transform metadata, and configurable depth limits (default 10).
- **CLI**: `jacs attest create` and `jacs attest verify` subcommands with `--full`, `--json`, `--from-document`, and output file support.
- **Digest utilities**: Shared `compute_digest_set()` / `compute_digest_set_bytes()` using JCS canonicalization (RFC 8785). 64KB auto-embed threshold for evidence.

### Attestation Bindings

- **Rust SimpleAgent**: `create_attestation()`, `verify_attestation()`, `verify_attestation_full()`, `lift_to_attestation()`, `export_attestation_dsse()`.
- **binding-core**: JSON-in/JSON-out attestation API for all language bindings.
- **Python (jacspy)**: `JacsClient.create_attestation()`, `verify_attestation()`, `lift_to_attestation()`, `export_attestation_dsse()` with keyword arguments. Feature-gated behind `--features attestation`.
- **Node.js (jacsnpm)**: Async attestation methods on `JacsClient` class plus sync convenience functions in `simple.ts`. Feature-gated behind `--features attestation`.
- **MCP server (jacs-mcp)**: Three new tools -- `jacs_attest_create`, `jacs_attest_verify`, `jacs_attest_lift`. Graceful degradation when attestation feature not compiled.

### Attestation Testing

- **Benchmarks**: Criterion benchmarks for create (~86us), verify-local (~46us), verify-full (~73us), lift (~80us). All well under performance targets.
- **Cross-language tests**: Rust generates attestation fixtures (Ed25519 + pq2025), Node.js verifies them. 14 cross-language attestation tests.
- **Hello-world examples**: `examples/attestation_hello_world.{py,js,sh}` for Python, Node.js, and CLI.

### Documentation

- **What Is an Attestation?**: Concept page explaining signing vs attestation (`getting-started/attestation.md`).
- **Sign vs Attest Decision Guide**: When to use each API (`guides/sign-vs-attest.md`).
- **Attestation Tutorial**: Step-by-step from agent creation to verified attestation (`guides/attestation-tutorial.md`).
- **Verification Results Reference**: Full error catalog for `AttestationVerificationResult` (`reference/attestation-errors.md`).

## 0.6.0

### Security audit (MVP)

- **`audit()`**: New read-only security audit and health checks. Returns structured report (risks, health_checks, summary); checks config/directories, secrets/keys, trust store, storage paths, quarantine/failed files, and optionally re-verifies N recent documents. Exposed in Rust (`jacs::audit`), binding-core, jacspy (`jacs.audit()`), jacsnpm (`jacs.audit(options?)`), and MCP tool `jacs_audit`. Documented in jacsbook (Security Model) and READMEs.

### DX Improvements

- **Programmatic `create()` API**: New `CreateAgentParams` struct and `create_with_params()` method for non-interactive agent creation across all bindings (Rust, Python, Node.js, Go)
- **Programmatic create hardening**: `create_with_params()` now generates schema-valid agent payloads (including required service metadata), writes complete config key filename fields, and restores caller environment overrides after creation instead of mutating process env state.
- **Python create() password UX**: `jacspy.simple.create()` now guarantees immediate post-create load using the provided password even when `JACS_PRIVATE_KEY_PASSWORD` was initially unset.
- **`verify_by_id()` method**: Load and verify documents by ID from storage, with helpful error when `verify()` is called with non-JSON input
- **Key re-encryption**: New `reencrypt_key(old_password, new_password)` API and `jacs key reencrypt` CLI command
- **Password requirements documentation**: `password_requirements()` function, requirements shown before password prompts, clearer error messages
- **`pq-dilithium` deprecated**: Use `pq2025` (ML-DSA-87, FIPS-204) instead. `pq-dilithium` still works but emits deprecation warnings
- **Go default algorithm fix**: Changed default from `ed25519` to `pq2025`
- **Improved error messages**: `user_message()` method on errors, categorized `From<Box<dyn Error>>` conversion
- **Version alignment**: All packages (jacs-mcp, binding-core, jacspy, jacsnpm) aligned to 0.6.0

### Packaging and Release Hardening

- **jacsnpm install behavior**: Removed install-time native build (`npm install` no longer runs `napi build`), so consumers do not need a Rust toolchain at install time.
- **jacsnpm publish contents**: Added `mcp.d.ts` to published package files so `@hai.ai/jacs/mcp` TypeScript types resolve correctly from npm tarballs.
- **npm release checks**: Added release-time validation that required `.node` binaries exist and `npm pack --dry-run` contains all exported API files before `npm publish`.
- **Expanded npm binary coverage**: npm release workflow builds and validates hosted Linux/macOS targets (including Linux `arm64` musl) with best-effort builds for additional Linux/FreeBSD architectures; Windows artifacts are currently optional while checkout path compatibility is being remediated.
- **jacspy sdist portability**: Excluded `jacspy/examples/**` from crate packaging so `maturin sdist` no longer fails on colon-containing fixture filenames.
- **jacspy packaging source of truth**: Removed stale `jacspy/setup.py`; `pyproject.toml` + `maturin` now define Python package metadata and build behavior.
- **jacspy PyO3 compatibility fix**: Replaced deprecated PyO3 conversion APIs (`*_bound`, `into_py`) with current APIs in Rust bindings so `uv run maturin build --release` succeeds under strict warning-as-error CI settings.
- **CI early failure checks**: Added PR/push-time sdist build verification in Python CI, plus a uv-based wheel smoke test and npm tarball smoke install/import test.
- **Expanded wheel coverage**: PyPI release and CI wheel workflows now cover additional hosted targets (including Linux musl variants) with platform-specific build paths.
- **Python test correctness**: Updated unreachable-key-service test to use a valid UUID so it exercises the intended network error path.
- **Rust toolchain pinning for Python builds**: Python wheel CI and PyPI wheel release jobs now pin Rust `1.93` (matching workspace `rust-version`) to reduce toolchain drift.
- **Python CI trigger reliability**: Removed path filters from `Python (jacs)` workflow so Python tests always run on `push`/`pull_request` to `main` and are not silently skipped by unrelated file changes.
- **Python wheel CI on PRs**: `build-jacs-wheels` now runs for pull requests as well as pushes, so wheel build coverage is no longer shown as a skipped job in PR checks.
- **Temporary Windows CI bypass**: Windows runner jobs were removed from active CI/release matrices because GitHub Windows checkout cannot handle existing colon-named tracked fixtures. Linux/macOS coverage remains fully enabled to unblock releases; Windows automation will return after fixture/path normalization.

### A2A Interoperability Hardening

- **Foreign A2A signature verification (Rust core)**: `verify_wrapped_artifact()` now resolves signer keys using configured key resolution order (`local`, `dns`, `hai`) and performs cryptographic verification when key material is available. Unresolvable keys now return explicit `Unverified` status instead of optimistic success.
- **Parent signature verification depth (Node.js/Python)**: A2A wrappers now recursively verify `jacsParentSignatures` and report `parent_signatures_valid` based on actual verification outcomes.
- **Well-known document parity**: Node.js and Python A2A helpers now include `/.well-known/jwks.json` in generated well-known document sets, matching Rust integration expectations.
- **JWKS correctness improvements**: Removed placeholder EC JWK data in core A2A key helpers and added explicit Ed25519 JWK/JWS support (`EdDSA`) for truthful key metadata.
- **Node.js create() 12-factor UX**: `@hai.ai/jacs/simple.create()` now accepts password from `JACS_PRIVATE_KEY_PASSWORD` when `options.password` is omitted, with explicit error if neither is provided.

### Security

- **Middleware auth replay protection (Node + Python adapters)**: Added opt-in replay defenses for auth-style signed requests in Express/Koa (`authReplay`) and FastAPI (`auth_replay_protection`, `auth_max_age_seconds`, `auth_clock_skew_seconds`). Enforcement includes signature timestamp freshness checks plus single-use `(signerId, signature)` dedupe via in-memory TTL cache.
- **Replay hardening test coverage**: Added lower-level replay tests for middleware future-timestamp rejection paths (Express, Koa, FastAPI) and explicit cache-instance isolation semantics in shared replay helpers (Node + Python), documenting current per-process cache behavior.
- **Path traversal hardening**: Data and key directory paths built from untrusted input (e.g. `publicKeyHash`) are now validated via a single shared `require_relative_path_safe()` in `validation.rs`. Used in loaders (`make_data_directory_path`, `make_key_directory_path`) and trust store; prevents document-controlled path traversal (e.g. `../../etc/passwd`).
- **Schema directory boundary hardening**: Filesystem schema loading now validates normalized/canonical path containment instead of string-prefix checks, preventing directory-prefix overlap bypasses (e.g. `allowed_evil` no longer matches `allowed`).
- **Cross-platform path hardening**: `require_relative_path_safe()` now also rejects Windows drive-prefixed paths (e.g. `C:\...`, `D:/...`, `E:`) while still allowing UUID:UUID filenames used by JACS.
- **HAI verification transport hardening**: `verify_hai_registration_sync()` now enforces HTTPS for `HAI_API_URL` (with `http://localhost` and `http://127.0.0.1` allowed for local testing), preventing insecure remote transport configuration.
- **Verification-claim schema alignment**: Agent schema now accepts canonical `verified-registry` and keeps legacy `verified-hai.ai` alias for backward compatibility; added regression coverage to ensure both claims validate.
- **DNS TXT version regression coverage**: DNS tests now assert canonical `v=jacs` emission while preserving legacy `v=hai.ai` parsing support with explicit regression tests.
- **HAI key lookup endpoint default**: Remote key fetch now defaults to `https://hai.ai` (instead of `https://keys.hai.ai`) and normalizes trailing slashes before building `/jacs/v1/agents/{jacs_id}/keys/{version}` URLs; added regression tests for env precedence and URL construction.
- **Trust-store canonical ID handling**: `trust_agent()` now accepts canonical agent documents that provide `jacsId` and `jacsVersion` as separate fields, canonicalizes to `UUID:VERSION_UUID`, and keeps strict path-safe validation.
- **Config and keystore logging**: Removed config debug log in loaders; keystore key generation no longer prints to stderr by default (uses `tracing::debug`).
- **Example config**: `jacs.config.example.json` no longer contains `jacs_private_key_password`; use `JACS_PRIVATE_KEY_PASSWORD` environment variable only.
- **Password redaction in diagnostics**: `check_env_vars()` now prints `REDACTED` instead of the actual `JACS_PRIVATE_KEY_PASSWORD` value, consistent with `Config::Display`.

### MCP State Access Management

- **MCP state verify/load/update now JACS-document-first**: `jacs_verify_state`, `jacs_load_state`, and `jacs_update_state` now route through JACS document IDs (`jacs_id`, `uuid:version`) and JACS storage/document APIs rather than MCP-level direct filesystem reads/writes.
- **Path-based state access disabled at MCP layer**: File-path-only calls for verify/load/update now return `FILESYSTEM_ACCESS_DISABLED` in MCP handlers, reducing exposed filesystem attack surface while preserving JACS-internal filesystem behavior.
- **State lifecycle now persisted for MCP follow-up ops**: `jacs_sign_state` and `jacs_adopt_state` now persist signed state documents in JACS storage (instead of no-save flow) and default to embedded content for MCP document-centric lifecycle operations.
- **binding-core support added**: New `AgentWrapper::get_document_by_id()` API loads documents by `jacs_id` via agent/storage abstractions for MCP and wrapper reuse.
- **MCP state schema/docs updated**: `UpdateStateParams` now includes `jacs_id`; README/state tool docs updated to describe `jacs_id`-centric usage and file-path deprecation for verify/load/update.
- **Coverage added**: MCP tests now assert rejection of file-path-only verify/load/update calls and validate new `jacs_id` update parameter schema.

### Documentation

- **SECURITY.md**: Added short "Security model" subsection (password via env only, keys encrypted at rest, path validation, no secrets in config).
- **README**: First-run minimal setup, verification and key resolution (`JACS_KEY_RESOLUTION`), supported algorithms, troubleshooting, dependency audit instructions, runtime password note.
- **jacsnpm**: Documented that `overrides` for `body-parser` and `qs` are for security (CVE-2024-45590). Added `npm audit` step in CI.
- **jacspy**: Aligned key resolution docstring with Rust (comma-separated `local,dns,hai`); added note to run `pip audit` when using optional deps.
- **A2A documentation refresh**: Added detailed jacsbook guide at `integrations/a2a.md`, corrected stale A2A quickstart endpoints/imports (`agent-card.json`, `jwks.json`, `@hai.ai/jacs/a2a`), and aligned Node.js package references to `@hai.ai/jacs` across docs.
- **Agreement testing guidance**: Expanded jacsbook advanced testing docs with strict agreement-completion semantics and two-agent harness patterns for Python and Node.js.
- **README clarity**: Added explicit note that `check_agreement` is strict and fails until all required signers have signed.
- **Rust agreement test strictness**: Core `agreement_test` now explicitly asserts that `check_agreement` fails after the first signature and only succeeds after both required agents sign.


## 0.5.2

### Security

- **[CRITICAL] Fixed trust store path traversal**: Agent IDs used in trust store file operations are now validated as proper UUID:UUID format and resulting paths are canonicalized to prevent directory traversal attacks via malicious agent IDs.

- **[CRITICAL] Fixed URL injection in HAI key fetch**: `agent_id` and `version` parameters in `fetch_public_key_from_hai()` and `verify_hai_registration_sync()` are now validated as UUIDs before URL interpolation, preventing path traversal in HTTP requests.

- **[HIGH] Added configurable signature expiration**: Signatures can now be configured to expire via `JACS_MAX_SIGNATURE_AGE_SECONDS` env var (e.g., `7776000` for 90 days). Default is `0` (no expiration) since JACS documents are designed to be idempotent and eternal.

- **[HIGH] Added strict algorithm enforcement mode**: Set `JACS_REQUIRE_EXPLICIT_ALGORITHM=true` to reject signature verification when `signingAlgorithm` is missing, preventing heuristic-based algorithm detection.

- **[HIGH] Fixed memory leak in schema domain whitelist**: Replaced `Box::leak()` with `OnceLock` for one-time parsing of `JACS_SCHEMA_ALLOWED_DOMAINS`, preventing unbounded memory growth.

- **[MEDIUM] Improved signed content canonicalization**: Fields are now sorted alphabetically before signing, non-string fields use canonical JSON serialization, and verification fails if zero fields are extracted.

- **[MEDIUM] Added HTTPS enforcement for HAI key service**: `HAI_KEYS_BASE_URL` must use HTTPS (localhost exempted for testing).

- **[MEDIUM] Added plaintext key warning**: Loading unencrypted private keys now emits a `tracing::warn` recommending encryption.

- **[LOW] Increased PBKDF2 iterations to 600,000**: Per OWASP 2024 recommendation (was 100,000). Automatic migration fallback: decryption tries new count first, then falls back to legacy 100,000 with a warning to re-encrypt.

- **[LOW] Deprecated `decrypt_private_key()`**: Use `decrypt_private_key_secure()` which returns `ZeroizingVec` for automatic memory zeroization.

- **[LOW] Added rate limiting on HAI key fetch**: Outgoing requests to the HAI key service are now rate-limited (2 req/s, burst of 3) using the existing `RateLimiter`.

- **[LOW] Renamed `JACS_USE_SECURITY` to `JACS_ENABLE_FILESYSTEM_QUARANTINE`**: Clarifies that this setting only controls filesystem quarantine of executable files, not cryptographic verification. Old name still works with a deprecation warning.

### Migration Notes

- Keys encrypted with pre-0.5.2 PBKDF2 iterations (100k) are automatically decrypted via fallback, but new encryptions use 600k iterations. Re-encrypt existing keys for improved security.

# PLANNED
-  machine fingerprinting v2
- passkey-client integration
- encrypt files at rest
- refine schema usage
- more getters and setters for documents recognized by schemas
- WASM builds
 - https://github.com/verus-lang/verus?tab=readme-ov-file
- use rcgen to sign certs, and register with ACME
 https://opentelemetry.io/docs/languages/rust/
. ai.pydantic.dev
- secure storage of private key for shared server envs https://crates.io/crates/tss-esapi, https://docs.rs/cryptoki/latest/cryptoki/
- qr code integration
- https://github.com/sourcemeta/one

## 0.4.0
- Domain integration
- [] sign config
 - [] RBAC enforcement from server. If shared, new version is pinned. 

  - more complete python implementation
   - pass document string or document id - with optional version instead of string
   - load document whatever storage config is
   - function test output metadata about current config and current agent

- [] add more feature flags for modular integrations
- [] a2a integration
- [] acp integration


## jacs-mcp 0.1.0

 - [] use rmcp
 - [] auth or all features
 - [] integration test with client
 - [] https://github.com/modelcontextprotocol/specification/discussions

### devrel
- [] github actions builder for auto build/deploy of platform specific versions
--------------------

- [] cli install for brew
- [] cli install via shell script
- [] open license
 - [] api for easier integratios data processing 

 - [] clickhous demo
 - [] test centralized logging output without file output 
 
--------------------

## 0.3.7

### internals

- [x] Updated A2A integration to protocol v0.4.0: rewrote AgentCard schema (protocolVersions array, supportedInterfaces, embedded JWS signatures, SecurityScheme enum, AgentSkill with id/tags), updated well-known path to agent-card.json, and aligned Rust, Python, and Node.js bindings with passing tests across all three.
- [] remove in memory map if users don't request it. Refactor and DRY storage to prep for DB storage
- [] test a2a across libraries
- [] store in database
- [] awareness of branch, merge, latest for documents. 

### hai.ai

- integration with 

 1. register
 2. 


### jacsnpm

 - [] BUG with STDIO in general
      fix issues with Stdio mcp client and server log noise - relates to open telemetry being used at rust layer.

 - [] npm install jacs (cli and available to plugin)
 - [] a2a integration
 - [] integrate cli

### jacspy
 - [] mcp make sure "list" request is signed?
 - [] some integration tests
 - [] fastapi, django, flask, guvicorn specific pre-built middleware
 - [] auto generate agent doc from MCP server list, auto versions (important for A2A as well)
 - [] fastmcp client and server websocket
 - [] BUG? demo fastmcp client and server stdio 
 - [] a2a integration
  - [] have jacs cli installed along with wheel
   - [] python based instructions for how to create - cli create agent 
      1. cli create agent 
      2. config jacspy to load each agent
 - [] github actions builder for linux varieties
 - [] switch to uv from pip/etc

### JACS core
 
 - [] brew installer, review installation instrucitons,  cli install instructions. a .sh command?
 - [] more a2a tests
 - [] ensure if a user wants standard logging they can use that

 
 - [] register agent
 - [] remove requirement to store public key type? if detectable
 - [] upgrade pqcrypto https://github.com/rustpq/pqcrypto/issues/79
 - [] diff versions
 - [] bucket integration
 - [] RBAC integration with header
 - [] clean io prepping for config of io

 ### minor core
- [] don't store  "jacs_private_key_password":  in config, don't display
- [] minor feature - no_save = false should save document and still return json string instead of message on create document
 - [] default to dnssec if domain is present - or WARN

### jacsmcp

 - [] prototype

### jacspy

- [] refactor api
- [] publish to pipy 
- [] tracing and logging integration tests


### jacsnpm

- [] publish to npm
- [] tracing and logging integration tests


==== 
## 0.3.6

### Security

- **[CRITICAL] Fixed key derivation**: Changed from single SHA-256 hash to proper PBKDF2-HMAC-SHA256 with 100,000 iterations for deriving encryption keys from passwords. The previous single-hash approach was vulnerable to brute-force attacks.

- **[CRITICAL] Fixed crypto panic handling**: Replaced `.expect()` with proper `.map_err()` error handling in AES-GCM encryption/decryption. Crypto failures now return proper errors instead of panicking, which could cause denial of service.

- **[HIGH] Fixed foreign signature verification**: The `verify_wrapped_artifact` function now properly returns `Unverified` status for foreign agent signatures when the public key is not available, rather than incorrectly indicating signatures were verified. Added `VerificationStatus` enum to explicitly distinguish between `Verified`, `SelfSigned`, `Unverified`, and `Invalid` states.

- **[HIGH] Fixed parent signature verification**: The `verify_parent_signatures` function now actually verifies parent signatures recursively. Previously it always returned true regardless of verification status.

- Added `serial_test` for test isolation to prevent environment variable conflicts between tests.

- Added `regenerate_test_keys.rs` utility example for re-encrypting test fixtures with the new KDF.

- **[MEDIUM] Fixed jacsnpm global singleton**: Refactored from global `lazy_static!` mutex to `JacsAgent` NAPI class pattern. Multiple agents can now be used concurrently in the same Node.js process. Legacy functions preserved for backwards compatibility but marked deprecated.

- **[MEDIUM] Fixed jacspy global singleton**: Refactored from global `lazy_static!` mutex to `JacsAgent` PyO3 class pattern. Multiple agents can now be used concurrently in the same Python process. The `Arc<Mutex<Agent>>` pattern ensures thread-safety and works with Python's GIL as well as future free-threading (Python 3.13+). Legacy functions preserved for backwards compatibility.

- **[MEDIUM] Added secure file permissions**: Private keys now get 0600 permissions (owner read/write only) and key directories get 0700 (owner rwx only) on Unix systems. This prevents other users on shared systems from reading private keys.

### devex
- [x] add updates to book
- [x] add observability demo

### jacs
 - [x] a2a integration
- [x] clean up observability
   - Observability: added feature-gated backends (`otlp-logs`, `otlp-metrics`, `otlp-tracing`) and optional `observability-convenience`. Default build is minimal (stderr/file logs only), no tokio/OpenTelemetry; clear runtime errors if a requested backend isn’t compiled. Docs now include a feature matrix and compile recipes. Tests updated and all pass with features.

 - [x] dns verification of pubic key hash
      - DNS: implemented fingerprint-in-DNS (TXT under `_v1.agent.jacs.<domain>.`), CLI emitters for BIND/Route53/Azure/Cloudflare, DNSSEC validation with non-strict fallback, and config flags (`jacs_agent_domain`, `jacs_dns_validate`, `jacs_dns_strict`, `jacs_dns_required`). Added CLI flags `--require-dns`, `--require-strict-dns`, `--ignore-dns`, and `--no-dns` (alias preserved). Improved error messages, updated docs, and added policy/encoding tests.

 
 - [x] scaffold private key bootstrapping with vault, kerberos - filesystem





--------------------

## 0.3.5

- [x] Update documentation.

### JACS core

 - [x] add timestamp to prevent replay attacks to request/response features
 - [x] make cli utils available to other libs
 - [x] *** start effort to channel all logging to jacs -> open telemetry -> fs or elsewhere that doesn't write to stdio on 
    1. the main traffic for sign and verify
    2. all logs generated

### jacspy

 - [x] install python mcp libs with the python wheel, use python loader to extend/export jacs.so

## jacsnpm

proof of concept

 - [x] scaffold
 - [x] use refactored agent trait instead of replicating
 - [x] typescript mcp client and server tests
 - [x]  test sse mcp client and server
 - [x]  node express middleware


--------------------

# COMPLETED

## 0.3.4

## integrated demo

 - [x] sign request/response (any python object -> payload)
 - [x] verify response/request (any payload json string -> python object)
 - [x] integrate with fastMCP, MCP, and Web for request response
 - [x] have identity available to business logic
 - [x] have logs available for review (no writing to file, ephemoral)

## jacspy

 - [x] make decorator for easy use in @tools
 - [x] new local builder
 - [x] fastmcp client and server sse
 - [x] jacspy test -  sign(content) -> (signature, agentid, agentversion, documentid, documentversion)
 - [x] jacspy test - verify(content, signature, agentid, agentversion) -> bool, error

 
 ### General 

 - init √
 - [x] load(config) -> Agent
 
### detailed
 - [x] make sure config directory is in isolated location, like with key
 - [x] make config and security part of Agent
 - [x] don't use env  everywhere- dep jacspy
   - [x] load multistorage into agent object to re-use
   - [x] BUG keys directory isolation broken when re-using Multistorage. TODO wrap key saving in different function
   - [x] don't use set_env_vars() by default - may be more than one agent in system    
   - [x] change config to have storagetype string, add to config schema
   - write tests for no env vars usage of config
   - load by id from default store
   - [x] don't store passwords in config
   - [x] all old tests and some new tests pass
- [x] cli init function
 - [x] clean up fs defaults in init/config/ 
 - [x] bug with JACS_SCHEMA_AGENT_VERSION didn't have default on cli init
 - [x] separate JACS readme repo readme
 - [x] minimal github actions
 - [x] autodetect public key type
 - [x] refactor API so easier to use from higher level libraries  - create agent, load agent, save document, create document, update document, sign 
   init, load agent, verify agent, verify document, 
   - [x] single init, also signs agent
   - [x] load from config
   - [x] have load agent from config also load keys IF SIGNED

 
 

---------------

# 0.3.3

## jacs 0.3.3
 - [x] change project to workspace
 - [x] basic python integration
 - [x] upgraded to edition = "2024" rust-version = "1.85"
 - [x] separate public key location from private key location
 - [x] cli review and tests 
 - [x] TEST init agent without needing configs in filesystem by checking that needed ENV variables are set

## 0.3.2
 - [x] added the Common Clause to Apache 2.0 at the time (removed in 0.11.4)
 - [x] use a single file to handle file i/o for all storage types
 - [x] use an ENV wrapper to prep for wasm
 - [x] complete migration away from fs calls except for config, security, tests, cli 
 - [x] create tests using custom schemas - verify this is working


## 0.3.1
- [x] upgraded many dependencies using 
    cargo install cargo-edit
    cargo upgrade
    
## 0.3.0
- added jacsType - free naming, but required field for end-user naming of file type, with defaults to "document"
- TODO update jsonschema library
- updated strum, criterion
- updated reqwest library
- fixed bug EmbeddedSchemaResolver not used for custom schemas
- added load_all() for booting up  
- WIP move all fileio to object_store 
- WIP way to mark documents as not active - separate folder, or just reference them from other docs
- fixed issue with filepaths for agents and keys
- added jacsType to to jacs document as required
- added archive old version, to move older versions of docs to different folder
- added experimental vector metadata to headers for JACS documents.
- default to only loading most recent version of document in load_all
- fixed bug with naming file on update
- updated the then-current signed payload schema to always include the header
- add jacsLevel to track general type of document and its mutability

## 0.2.13
- save public key to local fs
- restricted signingAlgorithm in schema
- refresh then-current workflow schemas

## 0.2.12

- Let Devin.ai have a go at looking for issues with missing documentation, unsafe calles, and uncessary copies of data, updated some libs
- Fixed an issue with the schema resolver to handle more cases in tests.


## 0.2.11

- bringing some documentation up to date
- adding evaluations schemas
- adding agree/disagree to signature
- adding evaluation helpers **
- incremental documentation work **
- make github repo public **
- proper cargo categories

## 0.2.10

- decouple message from task so they can arrive out of order. can be used to create context for task
- parameteraize agreement field
- task start and end agreements functions
- fixed issue with schema path not being found, so list of fields returned incorrect
- retrieve long and short schema name from docs - mostly for task and agent


## 0.2.9

- tests for task and actions creation
- handle case of allOf in JSON schema when recursively retrieving "hai" print level
- add message to task
- fixed issue with type=array/items in JSON schema when recursively retrieving "hai" print level


## 0.2.8

 - add question and context to agreement, useful to UIs and prompting
 - adding "hai", fields to schema denote which fields are useful for agents "base", "meta", "agent"

## 0.2.7

 - crud operations for agent, service, message, task - lacking tests
 - more complete agent and cli task creation

## 0.2.6
 - doc include image


## 0.2.5
 - filesystem security module
 - unit, action, tool, contact, and service schemas
 - tasks and message schemas

## 0.2.4

- add jacsRegistration signature field
- add jacsAgreement field
- tests for issue with public key hashing because of \r
- add agreement functions in trait for agent
- fixes with cli for agent and config creation


## 0.2.3

 - add config creation and viewing to CLI
 - added gzip to content embedding
 - added extraction for embedded content
 - started mdbook documentation


## 0.2.2 - April 12 2024

 - prevent name collisions with jacs as prefix on required header fields
 - add "jacsFiles" schema to embed files or sign files that can't be embedded



## 0.2.1

 - build cli app (bulk creation and verification) and document
 - encrypt private key on disk

## 0.2.0

 - encrypt private key in memory, wipe
 - check and verify signatures
 - refactors
 - allow custom json schema verification
