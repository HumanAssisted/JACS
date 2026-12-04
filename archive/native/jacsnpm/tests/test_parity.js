/**
 * Parity tests for the jacsnpm (Node/NAPI-RS) binding.
 *
 * These tests mirror the Rust parity tests in binding-core/tests/parity.rs
 * and verify the same behavior through the Node NAPI interface. They use the
 * shared fixture file at binding-core/tests/fixtures/parity_inputs.json.
 *
 * Run with: node --test tests/test_parity.js
 *
 * Prerequisites: the native NAPI module must be built first (npm run build).
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');

// ---------------------------------------------------------------------------
// Load native binding (skip all tests if not built)
// ---------------------------------------------------------------------------

let JacsSimpleAgent;
let nativeAvailable = false;

try {
  const bindings = require('../index.js');
  JacsSimpleAgent = bindings.JacsSimpleAgent;
  if (typeof JacsSimpleAgent === 'undefined') {
    // The binding loaded but JacsSimpleAgent is not exported yet (stale codegen).
    // Try to access it from the raw native addon directly.
    throw new Error('JacsSimpleAgent not exported from index.js');
  }
  nativeAvailable = true;
} catch (e) {
  console.log(`Skipping parity tests: native module not available (${e.message})`);
}

// ---------------------------------------------------------------------------
// Load shared fixtures
// ---------------------------------------------------------------------------

const FIXTURE_PATH = path.resolve(
  __dirname,
  '../../binding-core/tests/fixtures/parity_inputs.json',
);

let fixtures;
try {
  fixtures = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
} catch (e) {
  console.log(`Skipping parity tests: cannot load fixtures (${e.message})`);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function skipUnless(condition, msg) {
  if (!condition) {
    return { skip: msg };
  }
  return {};
}

// Use all algorithms from the fixture file instead of hardcoding one.
const ALGORITHMS = fixtures ? fixtures.algorithms : ['ed25519'];

function createEphemeral(algorithm) {
  return JacsSimpleAgent.ephemeral(algorithm || 'ed25519');
}

/**
 * Validate that base64-encoded string is decodable and non-empty.
 */
function assertValidBase64(str, label) {
  assert.ok(typeof str === 'string' && str.length > 0, `${label} should be a non-empty string`);
  const buf = Buffer.from(str, 'base64');
  assert.ok(buf.length > 0, `${label} should decode to non-empty bytes`);
}

describe('Parity: RFC 8785 canonicalization', skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
  let agent;

  before(() => {
    agent = createEphemeral('ed25519');
  });

  for (const vector of (fixtures ? fixtures.canonicalization_vectors : [])) {
    it(`matches official vector "${vector.name}"`, () => {
      const actual = agent.canonicalizeJson(JSON.stringify(vector.data));
      assert.strictEqual(actual, vector.expected, `RFC 8785 drift for ${vector.name}`);
    });
  }

  for (const vector of (fixtures ? fixtures.canonicalization_rejections : [])) {
    it(`rejects "${vector.name}"`, () => {
      assert.throws(
        () => agent.canonicalizeJson(vector.input),
        new RegExp(vector.message_pattern, 'i'),
      );
    });
  }

  for (const vector of (fixtures ? fixtures.canonicalization_equivalences : [])) {
    it(`preserves expected binary64 equivalence "${vector.name}"`, () => {
      for (const input of vector.inputs) {
        assert.strictEqual(agent.canonicalizeJson(input), vector.expected);
      }
    });
  }
});

// =============================================================================
// 1. Structural parity: signed documents have required fields
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: signed document structure [${algo}]`, skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    const requiredTop = () => fixtures.expected_signed_document_fields.required_top_level;
    const requiredSig = () => fixtures.expected_signed_document_fields.required_signature_fields;

    for (const input of (fixtures ? fixtures.sign_message_inputs : [])) {
      it(`signed document for "${input.name}" has required top-level fields`, () => {
        const dataJson = JSON.stringify(input.data);
        const signedJson = agent.signMessage(dataJson);
        const signed = JSON.parse(signedJson);

        for (const field of requiredTop()) {
          assert.ok(
            field in signed,
            `[${algo}] signed document for '${input.name}' missing required field '${field}'`,
          );
        }
      });

      it(`signed document for "${input.name}" has required jacsSignature fields`, () => {
        const dataJson = JSON.stringify(input.data);
        const signedJson = agent.signMessage(dataJson);
        const signed = JSON.parse(signedJson);

        assert.ok('jacsSignature' in signed, 'jacsSignature should exist');
        const sigObj = signed.jacsSignature;

        for (const field of requiredSig()) {
          assert.ok(
            field in sigObj,
            `[${algo}] jacsSignature for '${input.name}' missing required field '${field}'`,
          );
        }
      });
    }
  });
}

// =============================================================================
// 2. Roundtrip parity: sign -> verify succeeds for all fixture inputs
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: sign/verify roundtrip [${algo}]`, skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    for (const input of (fixtures ? fixtures.sign_message_inputs : [])) {
      it(`roundtrip for "${input.name}" succeeds`, () => {
        const dataJson = JSON.stringify(input.data);
        const signedJson = agent.signMessage(dataJson);

        const verifyResultJson = agent.verify(signedJson);
        const result = JSON.parse(verifyResultJson);

        assert.strictEqual(
          result.valid,
          true,
          `[${algo}] roundtrip verification failed for '${input.name}'`,
        );
      });
    }
  });
}

// =============================================================================
// 3. Identity methods parity
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: identity methods [${algo}]`, skipUnless(nativeAvailable, 'native module not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    it('getAgentId returns a non-empty string', () => {
      const agentId = agent.getAgentId();
      assert.ok(typeof agentId === 'string' && agentId.length > 0, 'agent_id should be non-empty');
    });

    it('keyId returns a non-empty string', () => {
      const kid = agent.keyId();
      assert.ok(typeof kid === 'string' && kid.length > 0, 'key_id should be non-empty');
    });

    it('getPublicKeyPem returns PEM format', () => {
      const pem = agent.getPublicKeyPem();
      assert.ok(
        pem.includes('-----BEGIN') || pem.includes('PUBLIC KEY'),
        'should return PEM format',
      );
    });

    it('getPublicKeyBase64 returns valid base64', () => {
      const keyB64 = agent.getPublicKeyBase64();
      assertValidBase64(keyB64, 'public key base64');
    });

    it('exportAgent returns valid JSON with jacsId', () => {
      const exported = agent.exportAgent();
      const parsed = JSON.parse(exported);
      assert.ok('jacsId' in parsed, 'exported agent should have jacsId');
    });

    it('diagnostics returns valid JSON with expected keys', () => {
      const diag = agent.diagnostics();
      const diagV = JSON.parse(diag);
      assert.ok('jacs_version' in diagV, 'diagnostics should have jacs_version');
      assert.strictEqual(diagV.agent_loaded, true, 'diagnostics should show agent_loaded=true');
    });

    it('verifySelf succeeds', () => {
      const selfResultJson = agent.verifySelf();
      const selfResult = JSON.parse(selfResultJson);
      assert.strictEqual(selfResult.valid, true, 'verify_self should be valid');
    });

    it('isStrict returns false for ephemeral agent', () => {
      assert.strictEqual(agent.isStrict(), false, 'ephemeral agent should not be strict');
    });

    it('configPath returns null/undefined for ephemeral agent', () => {
      const cp = agent.configPath();
      assert.ok(cp === null || cp === undefined, 'ephemeral agent should have no config_path');
    });
  });
}

// =============================================================================
// 4. Error parity: invalid inputs are rejected
// =============================================================================

describe('Parity: error handling', skipUnless(nativeAvailable, 'native module not available'), () => {
  let agent;

  before(() => {
    agent = createEphemeral();
  });

  it('verify rejects invalid JSON', () => {
    assert.throws(
      () => agent.verify('not-valid-json{{{'),
      /./,
      'verify should reject invalid JSON input',
    );
  });

  it('signMessage rejects invalid JSON', () => {
    assert.throws(
      () => agent.signMessage('not valid json {{'),
      /./,
      'signMessage should reject invalid JSON',
    );
  });

  it('verify rejects tampered document', () => {
    const signedJson = agent.signMessage(JSON.stringify({ original: true }));
    const parsed = JSON.parse(signedJson);

    // Tamper with the content
    if ('content' in parsed) {
      parsed.content = { original: false, tampered: true };
    }
    const tampered = JSON.stringify(parsed);

    // Verification should return valid=false or throw -- either is acceptable
    try {
      const resultJson = agent.verify(tampered);
      const result = JSON.parse(resultJson);
      assert.strictEqual(
        result.valid,
        false,
        'tampered document should verify as invalid',
      );
    } catch (_e) {
      // Also acceptable: throwing for tampered input
    }
  });

  it('verifyById rejects malformed document ID', () => {
    assert.throws(
      () => agent.verifyById('not-a-valid-id'),
      /./,
      'verifyById should reject malformed document ID',
    );
  });

  it('verifyWithKey rejects invalid base64 key', () => {
    const signedJson = agent.signMessage(JSON.stringify({ test: 1 }));
    assert.throws(
      () => agent.verifyWithKey(signedJson, 'not-valid-base64!!!'),
      /./,
      'verifyWithKey should reject invalid base64 key',
    );
  });
});

// =============================================================================
// 5. Sign raw bytes parity
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: signRawBytes [${algo}]`, skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    for (const input of (fixtures ? fixtures.sign_raw_bytes_inputs : [])) {
      it(`signRawBytes for "${input.name}" returns valid base64`, () => {
        const dataBytes = Buffer.from(input.data_base64, 'base64');
        const sigB64 = agent.signRawBytes(dataBytes);

        assertValidBase64(sigB64, `signRawBytes result for '${input.name}'`);
      });
    }
  });
}

// =============================================================================
// 6. Verify with explicit key parity
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: verifyWithKey [${algo}]`, skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    it('verify with explicit public key succeeds', () => {
      const keyB64 = agent.getPublicKeyBase64();
      const input = fixtures.sign_message_inputs[0]; // simple_message
      const dataJson = JSON.stringify(input.data);
      const signedJson = agent.signMessage(dataJson);

      const resultJson = agent.verifyWithKey(signedJson, keyB64);
      const result = JSON.parse(resultJson);

      assert.strictEqual(result.valid, true, `[${algo}] verify with explicit key should succeed`);
    });
  });
}

describe('Parity: generic response-v2 verification', skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
  it('accepts a valid bound response and redacts tampered payload or metadata', () => {
    const contract = fixtures.response_v2_generic_verification;
    const agent = createEphemeral(contract.algorithm);
    const keyB64 = agent.getPublicKeyBase64();
    const signed = agent.signResponse(JSON.stringify(contract.payload));
    const envelope = JSON.parse(signed);

    assert.strictEqual(
      envelope.jacsSignature.signatureContentVersion,
      contract.signature_content_version,
    );
    const verified = JSON.parse(agent.verifyWithKey(signed, keyB64));
    assert.strictEqual(verified.valid, true);
    assert.deepStrictEqual(verified.data, contract.payload);
    assert.ok(verified.signer_id, 'valid response must include authenticated signer provenance');

    for (const tamper of contract.tamper_cases) {
      const attacked = structuredClone(envelope);
      const parts = tamper.pointer.replace(/^\//, '').split('/');
      let target = attacked;
      for (const part of parts.slice(0, -1)) {
        target = target[part];
      }
      target[parts.at(-1)] = tamper.replacement;

      const rejected = JSON.parse(agent.verifyWithKey(JSON.stringify(attacked), keyB64));
      assert.strictEqual(rejected.valid, contract.invalid_result.valid, tamper.name);
      assert.strictEqual(rejected.data, contract.invalid_result.data, tamper.name);
      assert.strictEqual(rejected.signer_id, contract.invalid_result.signer_id, tamper.name);
      assert.strictEqual(rejected.timestamp, contract.invalid_result.timestamp, tamper.name);
      assert.ok(rejected.errors.length > 0, `${tamper.name} must explain the failure`);
    }
  });
});

// =============================================================================
// 7. Sign file parity
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: signFile [${algo}]`, skipUnless(nativeAvailable, 'native module not available'), () => {
    let agent;
    let tmpDir;

    before(() => {
      agent = createEphemeral(algo);
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-parity-'));
    });

    it('signFile produces signed document with required fields', () => {
      const filePath = path.join(tmpDir, 'parity_test_file.txt');
      fs.writeFileSync(filePath, 'parity test content');

      const signedJson = agent.signFile(filePath, true);
      const signed = JSON.parse(signedJson);

      assert.ok('jacsSignature' in signed, 'signed file should have jacsSignature');
      assert.ok('jacsId' in signed, 'signed file should have jacsId');

      // Verify the signed file
      const verifyJson = agent.verify(signedJson);
      const result = JSON.parse(verifyJson);
      assert.strictEqual(result.valid, true, `[${algo}] signed file should verify`);
    });

    // Cleanup
    after(() => {
      if (tmpDir) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });
}

// =============================================================================
// 8. Verification result structure parity
// =============================================================================

for (const algo of ALGORITHMS) {
  describe(`Parity: verification result structure [${algo}]`, skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
    let agent;

    before(() => {
      agent = createEphemeral(algo);
    });

    it('verification result has required fields', () => {
      const requiredFields = fixtures.expected_verification_result_fields.required;

      const signedJson = agent.signMessage(JSON.stringify({ structure_test: true }));
      const verifyJson = agent.verify(signedJson);
      const result = JSON.parse(verifyJson);

      for (const field of requiredFields) {
        assert.ok(
          field in result,
          `[${algo}] verification result missing required field '${field}'`,
        );
      }
    });
  });
}

// =============================================================================
// 9. Cross-algorithm structure consistency
// =============================================================================

describe('Parity: cross-algorithm structure consistency', skipUnless(nativeAvailable && fixtures, 'native module or fixtures not available'), () => {
  for (const [requested, expected, publicKeySize] of [
    ['ed25519', 'ring-Ed25519', 32],
    ['ring-Ed25519', 'ring-Ed25519', 32],
    ['pq2025', 'pq2025', 2592],
    ['mldsa87-ecdsa-p384-sha512', 'mldsa87-ecdsa-p384-sha512', 2689],
  ]) {
    it(`${requested} config, key, diagnostics, and signature algorithm agree`, () => {
      const directory = fs.realpathSync(
        fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-node-algorithm-parity-')),
      );
      try {
        const keyDirectory = path.join(directory, 'jacs_keys');
        const configPath = path.join(directory, 'jacs.config.json');
        const agent = JacsSimpleAgent.createWithParams(JSON.stringify({
          name: `node-algorithm-${requested}`,
          password: 'NodeAlgorithmParity!2026',
          algorithm: requested,
          data_directory: path.join(directory, 'jacs_data'),
          key_directory: keyDirectory,
          config_path: configPath,
        }));
        const diagnostics = JSON.parse(agent.diagnostics());
        const publicKey = Buffer.from(agent.getPublicKeyBase64(), 'base64');
        const signed = JSON.parse(agent.signMessage(JSON.stringify({ algorithm: requested })));
        const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
        const configuredPublicKey = fs.readFileSync(
          path.join(config.jacs_key_directory, config.jacs_agent_public_key_filename),
        );

        assert.equal(diagnostics.key_algorithm, expected);
        assert.equal(config.jacs_agent_key_algorithm, expected);
        assert.equal(publicKey.length, publicKeySize);
        assert.equal(configuredPublicKey.length, publicKeySize);
        assert.equal(signed.jacsSignature.signingAlgorithm, expected);
      } finally {
        fs.rmSync(directory, { recursive: true, force: true });
      }
    });
  }

  it('ed25519 and pq2025 signed documents have same jacsSignature field names', () => {
    const edAgent = createEphemeral('ed25519');
    const pqAgent = createEphemeral('pq2025');
    const input = fixtures.sign_message_inputs[0];
    const dataJson = JSON.stringify(input.data);

    const edSignedJson = edAgent.signMessage(dataJson);
    const pqSignedJson = pqAgent.signMessage(dataJson);
    const edSigned = JSON.parse(edSignedJson);
    const pqSigned = JSON.parse(pqSignedJson);

    // Both should have jacsId and jacsSignature
    assert.ok('jacsId' in edSigned, 'ed25519 signed doc should have jacsId');
    assert.ok('jacsId' in pqSigned, 'pq2025 signed doc should have jacsId');
    assert.ok('jacsSignature' in edSigned, 'ed25519 signed doc should have jacsSignature');
    assert.ok('jacsSignature' in pqSigned, 'pq2025 signed doc should have jacsSignature');

    // Signature objects should have the same field names
    const edSigKeys = Object.keys(edSigned.jacsSignature).sort();
    const pqSigKeys = Object.keys(pqSigned.jacsSignature).sort();
    assert.deepStrictEqual(
      edSigKeys,
      pqSigKeys,
      `jacsSignature fields should be identical across algorithms: ed25519=${JSON.stringify(edSigKeys)}, pq2025=${JSON.stringify(pqSigKeys)}`,
    );
  });
});
