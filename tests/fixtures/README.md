# Shared test vectors

`dns_record_vectors.json` lists valid and invalid values of the DNS TXT record
that connects a domain to a JACS agent. The JACS and haiai repositories hold the
same file, byte for byte, so that both publish and accept the same record. Change
it in both repositories together. The keys in it are public keys only, made for
this file.

Both Rust workspaces and the Python, Node.js and Go tests read it from here.

`native_compat/` has its own README.
