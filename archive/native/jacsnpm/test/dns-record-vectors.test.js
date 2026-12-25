/**
 * What the DNS helpers tell an owner to publish, checked with the shared vectors.
 *
 * The package has no record reader of its own, so buildRecord and readRecord are
 * test code. dns_record_vectors.json, which JACS and haiai share, proves that they
 * build and refuse what the native code does.
 */

const { expect } = require('chai');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { JacsAgent } = require('../index.js');
const simple = require('../simple.js');

const VECTORS = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../../tests/fixtures/dns_record_vectors.json'), 'utf8'),
);
const KEYS = Object.fromEntries(
  VECTORS.valid.map((entry) => [entry.algorithm, Buffer.from(entry.public_key_raw_base64, 'base64')]),
);
// A raw key is the end of the decoded PEM text, with or without an algorithm header.
const RAW_KEY_LENGTH = { pq2025: 2592, 'mldsa87-ecdsa-p384-sha512': 2689, 'ring-Ed25519': 32 };

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();

function buildRecord(agentId, key, encoding = 'base64') {
  return `v=jacs; jacs_agent_id=${agentId}; alg=SHA-256; enc=${encoding}; jac_public_key_hash=${sha256(key).toString(encoding)}`;
}

/** The agent ID and key digest of a record, or null for a value that verifiers refuse. */
function readRecord(txt) {
  const fields = new Map();
  for (const part of txt.split(';')) {
    const [name, ...rest] = part.split('=');
    const value = rest.join('=').trim();
    if (!value || fields.has(name.trim())) return null;
    fields.set(name.trim(), value);
  }
  const encoding = fields.get('enc');
  if (fields.get('v') !== 'jacs' || fields.get('alg') !== 'SHA-256' || !fields.has('jacs_agent_id')) return null;
  if (!['base64', 'hex'].includes(encoding)) return null;
  if (fields.has('uri') && !fields.get('uri').startsWith('https://')) return null;
  const text = fields.get('jac_public_key_hash') || '';
  const digest = Buffer.from(text, encoding);
  // Buffer.from ignores what it cannot decode, so compare with the encoded result.
  if (digest.length !== 32 || digest.toString(encoding) !== text) return null;
  return { agentId: fields.get('jacs_agent_id'), digest: digest.toString('hex') };
}

/** One broken record of this agent refuses the whole set; other agents do not count. */
function recordsMatch(records, agentId, key) {
  const own = records.filter((r) => r.startsWith('v=jacs;') && r.includes(agentId)).map(readRecord);
  return !own.includes(null)
    && own.some((r) => r.agentId === agentId && r.digest === sha256(key).toString('hex'));
}

function rawKey(pem, algorithm) {
  const body = pem.split('\n').filter((line) => !line.startsWith('-----')).join('');
  return Buffer.from(body, 'base64').subarray(-RAW_KEY_LENGTH[algorithm]);
}

describe('DNS record vectors shared with haiai', () => {
  it('builds and accepts every valid record', () => {
    expect(VECTORS.valid_spki).to.not.be.empty;
    for (const entry of [...VECTORS.valid, ...VECTORS.valid_spki]) {
      const key = Buffer.from(entry.public_key_raw_base64, 'base64');
      const pemBody = entry.public_key_pem.split('\n').slice(1, -2).join('');
      expect(Buffer.from(pemBody, 'base64').subarray(-key.length).equals(key)).to.equal(true);
      const value = buildRecord(entry.agent_id, key);
      expect(entry.txt_value).to.equal(value);
      expect(entry.txt_value_hex).to.equal(buildRecord(entry.agent_id, key, 'hex'));
      expect(entry.txt_value_with_uri).to.equal(
        `${value}; uri=https://${VECTORS.domain}/.well-known/jacs-pubkey.json`,
      );
      expect(entry.zone_line).to.equal(`${VECTORS.record_name}. 3600 IN TXT "${value}"`);
      for (const field of ['txt_value', 'txt_value_hex', 'txt_value_with_uri']) {
        expect(recordsMatch([entry[field]], entry.agent_id, key), field).to.equal(true);
      }
    }
  });

  it('refuses every invalid record', () => {
    for (const entry of VECTORS.invalid) {
      expect(readRecord(entry.txt_value), entry.name).to.equal(null);
    }
  });

  it('does not match a record for other key bytes', () => {
    for (const entry of VECTORS.valid_form_but_wrong_key) {
      expect(readRecord(entry.txt_value), entry.name).to.not.equal(null);
      expect(recordsMatch([entry.txt_value], entry.agent_id, KEYS[entry.key_from]), entry.name).to.equal(false);
    }
  });

  it('gives the stated answer for every record set', () => {
    for (const entry of VECTORS.record_sets) {
      expect(recordsMatch(entry.records, entry.agent_id, KEYS[entry.key_from]), entry.name)
        .to.equal(entry.matches);
    }
  });
});

for (const algorithm of Object.keys(RAW_KEY_LENGTH)) {
  describe(`DNS publication of a new ${algorithm} agent`, () => {
    const originalCwd = process.cwd();
    let directory;
    let info;
    let key;

    before(() => {
      directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-dns-')));
      process.chdir(directory);
      info = simple.createSync({
        name: 'dns-agent',
        password: 'TestP@ss123!#',
        algorithm,
        domain: VECTORS.domain,
        dataDirectory: 'jacs_data',
        keyDirectory: 'keys',
        configPath: 'jacs.config.json',
      });
      simple.loadSync('jacs.config.json');
      key = rawKey(simple.getPublicKey(), algorithm);
    });

    after(() => {
      simple.reset();
      process.chdir(originalCwd);
      fs.rmSync(directory, { recursive: true, force: true });
    });

    it('getDnsRecord is the record that verifiers accept', () => {
      const value = buildRecord(info.agentId, key);
      const line = simple.getDnsRecord(VECTORS.domain, 600);
      expect(line).to.equal(`${VECTORS.record_name}. 600 IN TXT "${value}"`);
      // The same record as the native instructions, which the Rust tests give to the resolver.
      const setup = simple.getSetupInstructionsSync(VECTORS.domain, 600);
      expect(line).to.equal(setup.dns_record_bind);
      expect(setup.dns_record_value).to.equal(value);
    });

    it('creation gives the record name and the bare value', () => {
      const value = buildRecord(info.agentId, key);
      expect(info.dnsRecord).to.equal(`${VECTORS.record_name}. 3600 IN TXT "${value}"`);
      expect(info.dnsRecordName).to.equal(VECTORS.record_name);
      expect(info.dnsRecordValue).to.equal(value);
    });

    it('getWellKnownJson is the document that verifiers accept', () => {
      const document = simple.getWellKnownJson();
      const signature = JSON.parse(simple.signMessageSync({ n: 1 }).raw).jacsSignature;
      // What a resolver compares with the signature of a document.
      expect(document.agentId).to.equal(signature.agentID).and.to.equal(info.agentId);
      expect(document.agentVersion).to.equal(signature.agentVersion);
      expect(document.algorithm).to.equal(signature.signingAlgorithm).and.to.equal(algorithm);
      expect(document.publicKeyHash).to.equal(signature.publicKeyHash);
      // What it compares with the DNS record.
      expect(document.publicKey).to.equal(simple.getPublicKey());
      expect(rawKey(document.publicKey, algorithm).equals(key)).to.equal(true);
      expect(document.timestamp).to.be.a('string').and.not.equal('');
    });
  });
}

describe('DNS publication without a new agent file', () => {
  it('quickstart gives the record of the agent that it creates', () => {
    const originalCwd = process.cwd();
    const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-dns-')));
    process.chdir(directory);
    try {
      const info = simple.quickstartSync({ name: 'dns-agent', domain: VECTORS.domain });
      expect(info.dnsRecord).to.equal(simple.getDnsRecord(VECTORS.domain));
      expect(info.dnsRecordName).to.equal(VECTORS.record_name);
      expect(info.dnsRecordValue).to.equal(simple.getSetupInstructionsSync(VECTORS.domain).dns_record_value);
      expect(readRecord(info.dnsRecordValue).agentId).to.equal(info.agentId);
      for (const domain of ['', 'https://agent.example.com', '$(id)']) {
        expect(() => simple.getDnsRecord(domain)).to.throw('bare DNS hostname');
      }
      expect(simple.getDnsRecord(`${VECTORS.domain}.`)).to.equal(info.dnsRecord);
    } finally {
      simple.reset();
      process.chdir(originalCwd);
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it('an ephemeral agent has a record and a key document', () => {
    const agent = new JacsAgent();
    const { agent_id: agentId } = JSON.parse(agent.ephemeralSync('ed25519'));
    const document = JSON.parse(agent.getWellKnownJson());
    expect(document.agentId).to.equal(agentId);
    const setup = JSON.parse(agent.getSetupInstructionsSync(VECTORS.domain, 600));
    const key = rawKey(document.publicKey, 'ring-Ed25519');
    expect(setup.dns_record_value).to.equal(buildRecord(agentId, key));
  });
});
