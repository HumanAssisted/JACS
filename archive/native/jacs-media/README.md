# jacs-media

Embed JACS signed-document JSON in PNG / JPEG / WebP images via metadata
channels (iTXt / APP11 / XMP). 100% Rust, Apache-2.0 licensed, zero AGPL,
zero C dependencies.

## Scope

- **Metadata-channel embedding.** PNG iTXt chunk (`JACS-Signature` keyword),
  JPEG APP11 segment (`JACS\0` identifier), WebP XMP chunk (`JACS:Signature`
  key). Ships day-one for all three formats.
- **Robust LSB mode (PNG).** Opt-in; modifies the least-visible
  colour channel so metadata-strip pipelines can still recover the payload.
  JPEG compression destroys such a payload, so a JPEG gets the standard
  signature (`robust_applies`).
  WebP robust mode is deferred (requires a pure-Rust WebP encoder; see
  PRD §9 Non-Goal).
- **Canonical hashing.** `canonical_hash(bytes)` excludes the JACS chunk so
  sign-then-verify reproduces the same hash. Robust mode uses
  `canonical_hash_robust(bytes)` which additionally zeroes the LSB of the
  target channel — required so LSB embedding does not invalidate the
  content hash. `display_data` reads what viewers show besides those pixels:
  colour data, orientation and pixel shape.

## Non-scope

- GIF / AVIF / HEIC / TIFF.
- C2PA manifest output.
- Steganographic modes beyond simple LSB (DCT, SPECTER, F5, Matryoshka, Ghost).
- Video / audio signing.
- Chunked payloads for signatures > 64 KiB.
- WebP robust LSB (deferred).

## Payload shape

The embedded payload is base64url-encoded JACS signed-document JSON (not YAML —
YAML is for the markdown inline-text signature block, where humans read it).
See PRD §4.2.2.
