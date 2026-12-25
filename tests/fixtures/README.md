# Shared test vectors

`dns_record_vectors.json` lists valid and invalid values of the DNS TXT record
that connects a domain to a JACS agent. The JACS and haiai repositories hold the
same file, byte for byte, so that both publish and accept the same record. Change
it in both repositories together. The keys in it are public keys only, made for
this file.

- `valid`: agents with their raw public key, the PEM text that JACS writes for it,
  and the record.
- `valid_spki`: the same fields for keys in the form of other tools,
  `SubjectPublicKeyInfo` (SPKI), as PEM text and as DER. The digest in the record is
  still that of the raw key. This list also has an `es256` key.
- `refused_keys`: PEM text that holds no usable key. Nobody can build a record from
  it, and no digest of the text stands in for one.
- The other lists hold broken records, records of another key, and whole record sets
  with the answer that a verifier gives.

Both Rust workspaces and the Python, Node.js and Go tests read it from here.

`native_compat/` has its own README.
