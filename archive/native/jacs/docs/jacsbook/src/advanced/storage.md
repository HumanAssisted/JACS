# Storage Backends

JACS has two storage layers today:

- Low-level file/object storage via `MultiStorage`
- Signed document CRUD/search via `DocumentService`

Those are related, but they are not identical. The most important rule is the signed-document contract:

- Every `DocumentService` read verifies the stored JACS document before returning it.
- Every `create()` and `update()` verifies the signed document before persisting it.
- If an update payload changes an already-signed JACS document without re-signing it, the write fails.
- Visibility changes create a new signed version instead of mutating metadata in place.

## Native Backends

| Backend | Config Value | Native Surface | Notes |
|---------|--------------|--------------|-------|
| Filesystem | `fs` | `MultiStorage` + `DocumentService` | Default. Signed JSON files on disk. |
| Local indexed SQLite | `rusqlite` | `DocumentService` + `SearchProvider` | Stores signed documents in a local SQLite DB with FTS search. |
| AWS object storage | `aws` | `MultiStorage` | Object-store backend. |
| Memory | `memory` | `MultiStorage` | Non-persistent, useful for tests and temporary flows. |
| Browser local storage | `local` | `MultiStorage` | WASM-only. |

For local indexed document search in native JACS, use `rusqlite`.

## Filesystem (`fs`)

Filesystem is the default signed-document backend.

```json
{
  "jacs_default_storage": "fs",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys"
}
```

Typical layout:

```text
jacs_data/
├── agent/
│   └── {agent-id}:{agent-version}.json
└── documents/
    ├── {document-id}:{version}.json
    ├── archive/
    └── unverified/
```

Use filesystem when you want the simplest possible deployment, inspectable files, and no local database dependency.

### Documents from others

A stored version never changes: the first document with an id and version stays. So JACS stores a
document that it is given, for example to check or sign its agreement, only if its signature is valid.

If the signature cannot be verified, because it is wrong or because the key of the signer is not
known, the call still works with the document that it was given. JACS then keeps the document in
`documents/unverified/`, also if the call fails. Calls that name it by `id:version` find it there while no other document is
stored under that key, but it is not listed. A later document with the same key replaces it. Once the
key of the signer is known, load the document again to store it.

To store such documents like all others, as version 0.17.0 did, set
`JACS_STORE_UNVERIFIED_DOCUMENTS=true`. Anyone who can hand your agent a document can then take the
place of a genuine one that you have not received yet.

#### Which document a call uses

- A call that is given a document uses exactly that one, whatever is stored under its key.
- A call that is given an `id:version` uses the stored document, or else the one in
  `documents/unverified/`.
- In Rust, the key of a document that an agent took in with `load_document` keeps naming that
  document until the agent loads another one. There are two exceptions: a document that the agent
  itself has stored under that key since then, and a stored copy of an agreement to which another
  program has only added signatures since then.

#### Which document stays stored

The document that is stored first stays, except in two cases. A given document with a valid signature
then takes its place, and the stored one moves to `documents/archive/`:

- The key of the stored one's signer was found, and its signature is wrong.
- Both have the same signed content, but only the stored one has sections that its signature does not
  account for. These are `jacsAgreement` and `jacsRegistration`: anyone can add or change them without
  breaking the signature. An agreement made with `create_agreement` belongs in `jacsAgreement`, so a
  copy without it is replaced as well.

Two copies of such an agreement can differ in what the signature does not cover, for example in who
has signed so far. Nothing in them tells which one is right, so the first one stays stored, and each
call works with the copy that it was given.

If the signed content differs, or if the second document has any other field that its signature does
not cover, loading it fails: "The given document differs from the stored document with the same id and
version". The message says why the stored one stays:

- Its signature is valid, or the signature of the given one is not verified.
- Its signature cannot be checked, for example because the key of its signer is not known. Add that
  key and load the document again.

If the given document is the right one, move `documents/{id}:{version}.json` out of the storage, or
call `Agent::remove_document` in Rust, which moves it to the archive.

## Local Indexed SQLite (`rusqlite`)

`rusqlite` is the indexed document backend used by the bindings and MCP search path when built with the `sqlite` feature (enabled by the native crate's defaults).

```json
{
  "jacs_default_storage": "rusqlite",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys"
}
```

With this setting:

- Signed documents are stored in `./jacs_data/jacs_documents.sqlite3`
- Full-text search comes from SQLite FTS
- `DocumentService` reads and writes enforce verification
- Updating visibility creates a new signed successor version

Use `rusqlite` when you want local full-text search, filtered document queries, and a single-machine deployment.

## AWS (`aws`)

AWS is an object-store backend for lower-level storage operations and requires a source build with the native `jacs` crate's `s3` feature. Selecting `aws` in config alone cannot add this support to a prebuilt package.

```json
{
  "jacs_default_storage": "aws"
}
```

Required environment variables:

```bash
export JACS_ENABLE_AWS_BUCKET_NAME="my-jacs-bucket"
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_REGION="us-west-2"
```

Use `aws` when you need remote object storage. If you also need a richer signed-document query surface, use one of the database-focused crates below.

## Memory (`memory`)

Memory storage is non-persistent:

```json
{
  "jacs_default_storage": "memory"
}
```

Use it for tests, temporary operations, and ephemeral agent flows.

## Extracted Backend Crates

Several richer database backends now live outside the JACS core crate:

- `jacs-postgresql`
- `jacs-duckdb`
- `jacs-redb`
- `jacs-surrealdb` (**Held / DEPRECATED** — held from publication due to upstream transitive `jsonwebtoken 11.1.0 → rsa 0.9.10` WASM dependency; prefer `rusqlite`, `jacs-postgresql`, `jacs-duckdb`, or `jacs-redb`)

These crates implement the same storage/search traits in their own packages. They are not built-in `jacs_default_storage` values for the core crate.

## Choosing a Backend

| Scenario | Recommendation |
|----------|----------------|
| Default local usage | `fs` |
| Local search + filtering | `rusqlite` |
| Ephemeral tests | `memory` |
| Remote object storage | `aws` |
| Postgres / vector / multi-model needs | Use an extracted backend crate |

## Migration Notes

Switching backends does not migrate data automatically.

When you change `jacs_default_storage`:

1. Export the signed documents you need to keep.
2. Update the config value.
3. Create/import the new backend’s data store.
4. Re-run verification on imported documents as part of migration validation.
