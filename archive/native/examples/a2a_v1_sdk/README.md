# Current official A2A SDK interoperability

These executable checks use the public JACS Node/Python discovery APIs to export
A2A 1.0 cards with caller-provided skills, input/output modes and an actually
served messaging URL. Each starts a real official SDK JSON-RPC server and uses
an official SDK client to discover the card, verify its signature, request a
report and compare the returned artifact bytes.

| Peer | Pinned SDK | Card signing | Runtime |
| --- | --- | --- | --- |
| JavaScript | `@a2a-js/sdk` 1.3.0, `jose` 6.2.13 | Native ML-DSA-87 root; stock SDK verification | Node 24.7+ with ML-DSA WebCrypto (tested on 24.19.0) |
| Python | `a2a-sdk` 1.3.0 | Explicit ES256 compatibility key, bound to the native ML-DSA-87 root | Python 3.11+ (tested on 3.12.14) |

The JavaScript fixture pins Express **5.3.0** for its local HTTP server. The
lockfile retains the local `@hai.ai/jacs` package reference; install with scripts
disabled as shown below.

The Python SDK's PyJWT signing backend does not provide ML-DSA verification.
Selecting ES256 for that peer is explicit; the identity's native root remains
post-quantum. No SDK verification callback is replaced with a custom signature
algorithm. JACS separately checks the ES256 delegation binding against trusted
native identity evidence.

## Portable CLI card signatures

The offline checks take a signed card from `jacs a2a sign`, an independently
trusted public JWK or successful `jacs a2a verify` JSON result, the exact
HTTPS card URI and expected authority. Supply `direct_root` for a direct PQ
card or `local_only` for a scoped key. Select all three pins independently
of the card.
Use JavaScript for direct or scoped ML-DSA-87 and Python for scoped ES256.
The scripts do no discovery or network exchange.

Each script reports two sets of negative results.

- `sdkRefused` covers changed content, signature bit flips and a different
  public key. Both SDKs receive a fixed key with discovery disabled.
- `pinRefused` covers the independent profile checks. They enforce an exact
  protected header shape, unpadded canonical base64url, unique JSON members,
  a lossless SDK round trip, the JWK thumbprint and the signed key and URI
  bindings. They reject alternate algorithms, `jku`, `jwk`, optional fields
  outside the supported profile and high-S ES256 signatures. These are
  local checks. Both pinned SDKs verify a signature with an added unprotected
  header. The local profile rejects that header.

The CLI checks authorization and scope. A trusted verification result also
pins the scope, algorithm and card URI in the peer checks. A public JWK alone
cannot establish the issuer's identity or delegation status.

From the repository root, with Node 24.7+ and an isolated Python environment,
run these commands using the corresponding public JSON files. This check
requires no native JACS builds.

```sh
npm ci --ignore-scripts --prefix archive/native/examples/a2a_v1_sdk
uri=https://agent.example/.well-known/agent-card.json
node archive/native/examples/a2a_v1_sdk/portable.mjs pq-card.json pq-verify.json "$uri" direct_root
uv pip install -r archive/native/examples/a2a_v1_peer_requirements.txt
python -B archive/native/examples/a2a_v1_portable.py es-card.json es-verify.json "$uri" local_only
```

## Native discovery and message exchange

From the repository root, build this checkout's bindings first (Rust, npm,
Python/maturin and the native platform dependencies are required):

```sh
make build-jacsnpm
make build-jacspy
npm ci --ignore-scripts --prefix archive/native/examples/a2a_v1_sdk
npm test --prefix archive/native/examples/a2a_v1_sdk
```

The local npm dependency uses `archive/native/jacsnpm`, including the native
library produced by its build. For a separately staged source package, set
`JACS_NODE_PACKAGE` to its absolute package directory; the same public `client`
and `a2a-server` exports are exercised.

For Python, install the locked SDK and the JACS wheel recorded by the last
native build into an isolated environment, then build the helper that
independently checks native root/binding and document signatures. The recorded
candidate avoids picking up an older wheel left in the artifacts directory:

```sh
uv venv --python python3 /tmp/jacs-a2a-sdk-env
uv pip sync --python /tmp/jacs-a2a-sdk-env/bin/python archive/native/examples/a2a_v1_peer_requirements.txt
wheel=$(python3 -c 'import json; print(json.load(open("target/native-bindings/artifacts/python/candidate.json"))["artifact"])')
uv pip install --python /tmp/jacs-a2a-sdk-env/bin/python "target/native-bindings/artifacts/python/$wheel"
cargo build --locked --manifest-path archive/native/Cargo.toml -p jacs \
  --no-default-features --features a2a --example a2a_v1_peer --target-dir target/a2a-v1-example
/tmp/jacs-a2a-sdk-env/bin/python archive/native/examples/a2a_v1_sdk_python.py \
  --native-bin target/a2a-v1-example/debug/examples/a2a_v1_peer
```

The broader retained Python vector harness uses the same current SDK lock:

```sh
/tmp/jacs-a2a-sdk-env/bin/python archive/native/examples/a2a_v1_peer.py \
  --native-bin target/a2a-v1-example/debug/examples/a2a_v1_peer
```

The JavaScript example resolves and verifies the card before selecting a
transport; a tampered card advertising an extended-card endpoint is rejected
without contacting that endpoint.

Fixtures use generated passwords and disposable identities. They pass only
public documents and separately captured trust evidence to the peer after
removing private files. Negative cases reject modified cards/signatures and
untrusted roots. The local server implements one finite report request; this
is a reproducible integration example, not a complete production agent host.
Default JACS discovery remains the legacy `0.4.0` profile unless `protocolVersion`
is explicitly `1.0`. Signature validity does not grant application authority.
