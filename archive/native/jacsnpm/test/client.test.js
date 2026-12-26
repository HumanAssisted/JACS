/**
 * Tests for JACS JacsClient (instance-based API)
 *
 * Updated for v0.7.0 async-first API:
 * - Static factories: ephemeral() → async, ephemeralSync() → sync
 * - Instance methods: methodName() → async, methodNameSync() → sync
 * - Async tests added for key operations
 */

const { expect } = require('chai');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { portableSignedDocument } = require('./helpers/signed-document');

let clientModule;
try {
  clientModule = require('../client.js');
} catch (e) {
  clientModule = null;
}

let simpleModule;
try {
  simpleModule = require('../simple.js');
} catch (e) {
  simpleModule = null;
}

const FIXTURES_DIR = path.resolve(__dirname, '../../jacs/tests/scratch');
const TEST_CONFIG = path.join(FIXTURES_DIR, 'jacs.config.json');

function resolveConfigRelativePath(configPath, candidate) {
  return path.isAbsolute(candidate)
    ? fs.realpathSync(candidate)
    : fs.realpathSync(path.resolve(path.dirname(configPath), candidate));
}

function mkRealTempDir(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

// Check if fixtures are loadable (password may not match)
let fixturesLoadable = false;
if (clientModule && fs.existsSync(TEST_CONFIG)) {
  try {
    const probe = new clientModule.JacsClient();
    const originalCwd = process.cwd();
    process.chdir(FIXTURES_DIR);
    try {
      probe.loadSync(TEST_CONFIG);
      fixturesLoadable = true;
    } catch (_) {
      // password mismatch or other issue
    } finally {
      process.chdir(originalCwd);
    }
  } catch (_) {}
}

describe('JacsClient', function () {
  this.timeout(15000);

  const available = clientModule !== null;

  before(function () {
    if (!available) {
      console.log('  Skipping JacsClient tests - client.js not compiled');
      this.skip();
    }
  });

  // ---------------------------------------------------------------------------
  // Ephemeral factory (sync)
  // ---------------------------------------------------------------------------

  describe('ephemeralSync factory', () => {
    (available ? it : it.skip)('should create an ephemeral client with an agent ID', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      expect(client.agentId).to.be.a('string').and.not.empty;
      expect(client.name).to.be.a('string');
    });

    (available ? it : it.skip)('two ephemeral clients should have different agent IDs', () => {
      const a = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const b = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      expect(a.agentId).to.not.equal(b.agentId);
    });
  });

  // ---------------------------------------------------------------------------
  // Ephemeral factory (async)
  // ---------------------------------------------------------------------------

  describe('ephemeral (async) factory', () => {
    (available ? it : it.skip)('should create an ephemeral client with an agent ID (async)', async () => {
      const client = await clientModule.JacsClient.ephemeral('ring-Ed25519');
      expect(client.agentId).to.be.a('string').and.not.empty;
      expect(client.name).to.be.a('string');
    });

    (available ? it : it.skip)('two async ephemeral clients should have different agent IDs', async () => {
      const a = await clientModule.JacsClient.ephemeral('ring-Ed25519');
      const b = await clientModule.JacsClient.ephemeral('ring-Ed25519');
      expect(a.agentId).to.not.equal(b.agentId);
    });
  });

  describe('quickstart factory', () => {
    (available ? it : it.skip)('should reject missing quickstart identity fields', async () => {
      let missingOptionsErr = null;
      try {
        await clientModule.JacsClient.quickstart();
      } catch (e) {
        missingOptionsErr = e;
      }
      expect(String(missingOptionsErr)).to.match(/requires options\.name and options\.domain/);

      let missingNameErr = null;
      try {
        await clientModule.JacsClient.quickstart({ domain: 'client-test.example.com' });
      } catch (e) {
        missingNameErr = e;
      }
      expect(String(missingNameErr)).to.match(/requires options\.name/);

      expect(() =>
        clientModule.JacsClient.quickstartSync({ name: 'client-test-agent' })
      ).to.throw(/requires options\.domain/);
    });

    (available ? it : it.skip)('should honor custom configPath when creating a persistent agent', async function () {
      this.timeout(30000);
      const tmpDir = mkRealTempDir('jacs-client-quickstart-');
      const originalCwd = process.cwd();
      const previousPassword = process.env.JACS_PRIVATE_KEY_PASSWORD;
      delete process.env.JACS_PRIVATE_KEY_PASSWORD;

      try {
        process.chdir(tmpDir);
        const client = await clientModule.JacsClient.quickstart({
          name: 'client-test-agent',
          domain: 'client-test.example.com',
          algorithm: 'ring-Ed25519',
          configPath: 'custom/jacs.config.json',
        });

        expect(client.agentId).to.be.a('string').and.not.empty;
        const configPath = path.join(tmpDir, 'custom', 'jacs.config.json');
        expect(fs.existsSync(configPath)).to.equal(true);
        expect(process.env.JACS_PRIVATE_KEY_PASSWORD).to.equal(undefined);

        const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
        const dataDir = resolveConfigRelativePath(configPath, config.jacs_data_directory);
        const keyDir = resolveConfigRelativePath(configPath, config.jacs_key_directory);
        expect(client.info.configPath).to.equal(fs.realpathSync(configPath));
        expect(client.info.dataDirectory).to.equal(dataDir);
        expect(client.info.keyDirectory).to.equal(keyDir);
        expect(fs.existsSync(dataDir)).to.equal(true);
        expect(fs.existsSync(keyDir)).to.equal(true);

        const signed = await client.signMessage({ quickstart: true });
        expect(signed.documentId).to.be.a('string').and.not.empty;
      } finally {
        process.chdir(originalCwd);
        if (previousPassword === undefined) {
          delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        } else {
          process.env.JACS_PRIVATE_KEY_PASSWORD = previousPassword;
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    (available && simpleModule ? it : it.skip)('should return the same resolved metadata through client and simple load paths', async function () {
      this.timeout(30000);
      const tmpDir = mkRealTempDir('jacs-load-parity-');
      const originalCwd = process.cwd();
      const previousPassword = process.env.JACS_PRIVATE_KEY_PASSWORD;
      process.env.JACS_PRIVATE_KEY_PASSWORD = 'TestP@ss123!#';

      try {
        process.chdir(tmpDir);
        await clientModule.JacsClient.quickstart({
          name: 'parity-agent',
          domain: 'parity.example.com',
          algorithm: 'ring-Ed25519',
          configPath: 'nested/jacs.config.json',
        });

        const configPath = path.join(tmpDir, 'nested', 'jacs.config.json');
        const client = new clientModule.JacsClient();
        const clientInfo = await client.load(configPath);
        simpleModule.reset();
        const simpleInfo = await simpleModule.load(configPath);

        expect(simpleInfo.agentId).to.equal(clientInfo.agentId);
        expect(simpleInfo.version).to.equal(clientInfo.version);
        expect(simpleInfo.algorithm).to.equal(clientInfo.algorithm);
        expect(simpleInfo.configPath).to.equal(clientInfo.configPath);
        expect(simpleInfo.publicKeyPath).to.equal(clientInfo.publicKeyPath);
        expect(simpleInfo.privateKeyPath).to.equal(clientInfo.privateKeyPath);
        expect(simpleInfo.dataDirectory).to.equal(clientInfo.dataDirectory);
        expect(simpleInfo.keyDirectory).to.equal(clientInfo.keyDirectory);
      } finally {
        process.chdir(originalCwd);
        if (previousPassword === undefined) {
          delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        } else {
          process.env.JACS_PRIVATE_KEY_PASSWORD = previousPassword;
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    (available ? it : it.skip)('should not reopen config in JS during client load when password is already resolved', async function () {
      this.timeout(30000);
      const tmpDir = mkRealTempDir('jacs-client-native-load-');
      const originalCwd = process.cwd();
      const previousPassword = process.env.JACS_PRIVATE_KEY_PASSWORD;
      process.env.JACS_PRIVATE_KEY_PASSWORD = 'TestP@ss123!#';

      try {
        process.chdir(tmpDir);
        await clientModule.JacsClient.quickstart({
          name: 'client-native-load',
          domain: 'client-native.example.com',
          algorithm: 'ring-Ed25519',
          configPath: 'native/jacs.config.json',
        });

        const configPath = path.join(tmpDir, 'native', 'jacs.config.json');
        const originalReadFileSync = fs.readFileSync;
        fs.readFileSync = function (filePath, ...args) {
          if (path.resolve(String(filePath)) === path.resolve(configPath)) {
            throw new Error('client load() should not reopen config in JS');
          }
          return originalReadFileSync.call(this, filePath, ...args);
        };

        try {
          const client = new clientModule.JacsClient();
          const info = await client.load(configPath);
          expect(info.agentId).to.be.a('string').and.not.empty;
        } finally {
          fs.readFileSync = originalReadFileSync;
        }
      } finally {
        process.chdir(originalCwd);
        if (previousPassword === undefined) {
          delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        } else {
          process.env.JACS_PRIVATE_KEY_PASSWORD = previousPassword;
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('verifyById', () => {
    (available ? it : it.skip)('should use native document lookup for metadata instead of JS filesystem reads', async function () {
      this.timeout(30000);
      const tmpDir = mkRealTempDir('jacs-client-verify-by-id-');
      const originalCwd = process.cwd();
      const previousPassword = process.env.JACS_PRIVATE_KEY_PASSWORD;
      process.env.JACS_PRIVATE_KEY_PASSWORD = 'TestP@ss123!#';

      try {
        process.chdir(tmpDir);
        const client = await clientModule.JacsClient.quickstart({
          name: 'verify-by-id-agent',
          domain: 'verify-by-id.example.com',
          algorithm: 'ring-Ed25519',
        });
        const storedRaw = await client._agent.createDocument(
          JSON.stringify({ jacsType: 'document', jacsLevel: 'raw', content: { verifyById: true } }),
          null,
          null,
          false,
          null,
          null,
        );
        const documentId = String(storedRaw).replace(/^saved\s+/, '');

        const originalReadFileSync = fs.readFileSync;
        fs.readFileSync = function (filePath, ...args) {
          const target = String(filePath);
          if (target.endsWith('jacs.config.json') || target.includes(`${path.sep}documents${path.sep}`)) {
            throw new Error('verifyById should not depend on JS filesystem reads');
          }
          return originalReadFileSync.call(this, filePath, ...args);
        };

        try {
          const result = await client.verifyById(documentId);
          expect(result.valid).to.equal(true);
          expect(result.signerId).to.equal(client.agentId);
          expect(result.timestamp).to.be.a('string').and.not.empty;
        } finally {
          fs.readFileSync = originalReadFileSync;
        }
      } finally {
        process.chdir(originalCwd);
        if (previousPassword === undefined) {
          delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        } else {
          process.env.JACS_PRIVATE_KEY_PASSWORD = previousPassword;
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('exportAgent', () => {
    (available ? it : it.skip)('should use native export instead of JS filesystem reads', async function () {
      this.timeout(30000);
      const tmpDir = mkRealTempDir('jacs-client-export-agent-');
      const originalCwd = process.cwd();
      const previousPassword = process.env.JACS_PRIVATE_KEY_PASSWORD;
      process.env.JACS_PRIVATE_KEY_PASSWORD = 'TestP@ss123!#';

      try {
        process.chdir(tmpDir);
        const client = await clientModule.JacsClient.quickstart({
          name: 'export-agent-client',
          domain: 'export-agent-client.example.com',
          algorithm: 'ring-Ed25519',
        });

        const originalReadFileSync = fs.readFileSync;
        fs.readFileSync = function (filePath, ...args) {
          const target = String(filePath);
          if (target.endsWith('jacs.config.json') || target.includes(`${path.sep}agent${path.sep}`)) {
            throw new Error('exportAgent should not depend on JS filesystem reads');
          }
          return originalReadFileSync.call(this, filePath, ...args);
        };

        try {
          const agentJson = client.exportAgent();
          const agent = JSON.parse(agentJson);
          expect(agent.jacsId).to.equal(client.agentId);
        } finally {
          fs.readFileSync = originalReadFileSync;
        }
      } finally {
        process.chdir(originalCwd);
        if (previousPassword === undefined) {
          delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        } else {
          process.env.JACS_PRIVATE_KEY_PASSWORD = previousPassword;
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  // ---------------------------------------------------------------------------
  // Signing (ephemeral, sync)
  // ---------------------------------------------------------------------------

  describe('signMessageSync on ephemeral', () => {
    (available ? it : it.skip)('should sign data and return SignedDocument', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const signed = client.signMessageSync({ action: 'test', value: 42 });

      expect(signed).to.have.property('raw');
      expect(signed).to.have.property('documentId').that.is.a('string').and.not.empty;
      expect(signed).to.have.property('agentId').that.is.a('string').and.not.empty;
      expect(signed).to.have.property('timestamp').that.is.a('string');

      const doc = JSON.parse(signed.raw);
      expect(doc).to.have.property('jacsSignature');
      expect(doc).to.have.property('jacsId');
    });

    (available ? it : it.skip)('should produce unique document IDs', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const s1 = client.signMessageSync({ seq: 1 });
      const s2 = client.signMessageSync({ seq: 2 });
      const s3 = client.signMessageSync({ seq: 3 });

      expect(s1.documentId).to.not.equal(s2.documentId);
      expect(s2.documentId).to.not.equal(s3.documentId);
    });
  });

  // ---------------------------------------------------------------------------
  // Signing (ephemeral, async)
  // ---------------------------------------------------------------------------

  describe('signMessage (async) on ephemeral', () => {
    (available ? it : it.skip)('should sign data and return SignedDocument (async)', async () => {
      const client = await clientModule.JacsClient.ephemeral('ring-Ed25519');
      const signed = await client.signMessage({ action: 'async-test', value: 99 });

      expect(signed).to.have.property('raw');
      expect(signed).to.have.property('documentId').that.is.a('string').and.not.empty;
      expect(signed).to.have.property('agentId').that.is.a('string').and.not.empty;

      const doc = JSON.parse(signed.raw);
      expect(doc).to.have.property('jacsSignature');
    });
  });

  // ---------------------------------------------------------------------------
  // Sign + verify (fixtures-based, sync)
  // ---------------------------------------------------------------------------

  describe('sign + verify round-trip (fixtures, sync)', () => {
    (available && fixturesLoadable ? it : it.skip)(
      'should sign and verify on fixture-loaded instance',
      () => {
        const client = new clientModule.JacsClient();
        const originalCwd = process.cwd();
        process.chdir(FIXTURES_DIR);
        try {
          client.loadSync(TEST_CONFIG);
          const signed = client.signMessageSync({ action: 'approve', value: 100 });

          const result = client.verifySync(signed.raw);
          expect(result.valid).to.equal(true);
          expect(result.errors).to.be.an('array').that.is.empty;
          expect(result.signerId).to.equal(signed.agentId);
        } finally {
          process.chdir(originalCwd);
        }
      },
    );

    (available && fixturesLoadable ? it : it.skip)(
      'two JacsClient instances loaded from same config should have same agent ID',
      () => {
        const originalCwd = process.cwd();
        process.chdir(FIXTURES_DIR);
        try {
          const a = new clientModule.JacsClient();
          a.loadSync(TEST_CONFIG);
          const b = new clientModule.JacsClient();
          b.loadSync(TEST_CONFIG);
          expect(a.agentId).to.equal(b.agentId);

          const sA = a.signMessageSync({ from: 'a' });
          const sB = b.signMessageSync({ from: 'b' });
          expect(sA.documentId).to.not.equal(sB.documentId);
        } finally {
          process.chdir(originalCwd);
        }
      },
    );
  });

  // ---------------------------------------------------------------------------
  // Sign + verify (fixtures-based, async)
  // ---------------------------------------------------------------------------

  describe('sign + verify round-trip (fixtures, async)', () => {
    (available && fixturesLoadable ? it : it.skip)(
      'should sign and verify on fixture-loaded instance (async)',
      async () => {
        const client = new clientModule.JacsClient();
        const originalCwd = process.cwd();
        process.chdir(FIXTURES_DIR);
        try {
          await client.load(TEST_CONFIG);
          const signed = await client.signMessage({ action: 'approve-async', value: 200 });

          const result = await client.verify(signed.raw);
          expect(result.valid).to.equal(true);
          expect(result.errors).to.be.an('array').that.is.empty;
          expect(result.signerId).to.equal(signed.agentId);
        } finally {
          process.chdir(originalCwd);
        }
      },
    );
  });

  describe('legacy-v1 verification attribution', () => {
    (available ? it : it.skip)('suppresses mutable legacy metadata on async and sync verification', async () => {
      const client = new clientModule.JacsClient();
      client.agent = {
        verifyDocument: async () => true,
        verifyDocumentSync: () => true,
      };
      const legacy = JSON.stringify({
        content: { approved: true },
        jacsSignature: {
          agentID: 'attacker-selected-agent',
          publicKeyHash: 'attacker-selected-key',
          date: '2099-01-01T00:00:00Z',
        },
      });

      for (const result of [await client.verify(legacy), client.verifySync(legacy)]) {
        expect(result.valid).to.equal(true);
        expect(result.signerId).to.equal('');
        expect(result.timestamp).to.equal('');
      }
    });

    (available ? it : it.skip)('suppresses mutable legacy metadata on async and sync ID lookup', async () => {
      const legacy = JSON.stringify({
        jacsSignature: {
          agentID: 'attacker-selected-agent',
          publicKeyHash: 'attacker-selected-key',
          date: '2099-01-01T00:00:00Z',
        },
      });
      const client = new clientModule.JacsClient();
      client.agent = {
        verifyDocument: async (document) => document === legacy,
        verifyDocumentSync: (document) => document === legacy,
        getDocumentById: async () => legacy,
        getDocumentByIdSync: () => legacy,
      };

      for (const result of [await client.verifyById('legacy:1'), client.verifyByIdSync('legacy:1')]) {
        expect(result.valid).to.equal(true);
        expect(result.signerId).to.equal('');
        expect(result.timestamp).to.equal('');
      }
    });

    (available ? it : it.skip)('never returns parsed provenance when verification fails', async () => {
      const client = new clientModule.JacsClient();
      client.agent = {
        verifyDocument: async () => { throw new Error('invalid signature'); },
        verifyDocumentSync: () => { throw new Error('invalid signature'); },
      };
      const tampered = JSON.stringify({
        content: { approved: false },
        jacsSignature: {
          signatureContentVersion: '2',
          agentID: 'unverified-agent',
          date: '2099-01-01T00:00:00Z',
        },
      });

      for (const result of [await client.verify(tampered), client.verifySync(tampered)]) {
        expect(result.valid).to.equal(false);
        expect(result.signerId).to.equal('');
        expect(result.timestamp).to.equal('');
      }
    });
  });

  describe('native boolean verification contract', () => {
    const forgedV2 = JSON.stringify(portableSignedDocument(
      { approved: true },
      {
        agentId: 'forged-agent',
        timestamp: '2099-01-01T00:00:00Z',
      },
    ));

    for (const nativeResult of [false, 'true', 1, {}, null, undefined]) {
      (available ? it : it.skip)(
        `rejects direct and self verification result ${JSON.stringify(nativeResult)}`,
        async () => {
          const client = new clientModule.JacsClient();
          client.info = { agentId: 'locally-loaded-agent' };
          client.agent = {
            verifyDocument: async () => nativeResult,
            verifyDocumentSync: () => nativeResult,
            verifyAgent: async () => nativeResult,
            verifyAgentSync: () => nativeResult,
          };

          for (const result of [
            await client.verify(forgedV2),
            client.verifySync(forgedV2),
            await client.verifySelf(),
            client.verifySelfSync(),
          ]) {
            expect(result.valid).to.equal(false);
            expect(result.signerId).to.equal('');
            expect(result.timestamp).to.equal('');
            expect(result.data).to.equal(undefined);
          }
        },
      );
    }

    (available ? it : it.skip)('returns no attribution of a stored document after false/nonboolean results', async () => {
      for (const nativeResult of [false, 'true', 1, {}, null, undefined]) {
        let reads = 0;
        const client = new clientModule.JacsClient();
        client.agent = {
          verifyDocument: async (document) => document === forgedV2 && nativeResult,
          verifyDocumentSync: (document) => document === forgedV2 && nativeResult,
          getDocumentById: async () => { reads += 1; return forgedV2; },
          getDocumentByIdSync: () => { reads += 1; return forgedV2; },
        };

        for (const result of [
          await client.verifyById('forged:1'),
          client.verifyByIdSync('forged:1'),
        ]) {
          expect(result.valid).to.equal(false);
          expect(result.signerId).to.equal('');
          expect(result.timestamp).to.equal('');
        }
        expect(reads).to.equal(2);
      }
    });

    (available ? it : it.skip)('throws on false verification results in strict mode', async () => {
      const client = new clientModule.JacsClient({ strict: true });
      client.agent = {
        verifyDocument: async () => false,
        verifyDocumentSync: () => false,
        verifyAgent: async () => false,
        verifyAgentSync: () => false,
      };

      let error;
      try {
        await client.verify(forgedV2);
      } catch (err) {
        error = err;
      }
      expect(error).to.be.an('error');
      expect(error.message).to.match(/literal true|strict mode/i);
      expect(() => client.verifySync(forgedV2)).to.throw(/literal true|strict mode/i);

      error = undefined;
      try {
        await client.verifySelf();
      } catch (err) {
        error = err;
      }
      expect(error).to.be.an('error');
      expect(error.message).to.match(/literal true|strict mode/i);
      expect(() => client.verifySelfSync()).to.throw(/literal true|strict mode/i);
    });
  });

  // ---------------------------------------------------------------------------
  // Isolation
  // ---------------------------------------------------------------------------

  describe('isolation from global simple API', () => {
    (available && simpleModule ? it : it.skip)(
      'JacsClient instance should not affect simple module global state',
      () => {
        delete require.cache[require.resolve('../simple.js')];
        const freshSimple = require('../simple.js');
        freshSimple.reset();

        const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
        const signed = client.signMessageSync({ isolated: true });
        expect(signed.documentId).to.be.a('string').and.not.empty;

        expect(freshSimple.isLoaded()).to.be.false;
      },
    );
  });

  // ---------------------------------------------------------------------------
  // verifySelf
  // ---------------------------------------------------------------------------

  describe('verifySelfSync', () => {
    (available ? it : it.skip)('should verify ephemeral agent integrity', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const result = client.verifySelfSync();
      expect(result.valid).to.equal(true);
    });
  });

  describe('verifySelf (async)', () => {
    (available ? it : it.skip)('should verify ephemeral agent integrity (async)', async () => {
      const client = await clientModule.JacsClient.ephemeral('ring-Ed25519');
      const result = await client.verifySelf();
      expect(result.valid).to.equal(true);
    });
  });

  // ---------------------------------------------------------------------------
  // reset / dispose
  // ---------------------------------------------------------------------------

  describe('reset / dispose', () => {
    (available ? it : it.skip)('should clear internal state', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      expect(client.agentId).to.not.equal('');

      client.reset();

      expect(client.agentId).to.equal('');
      expect(() => client.signMessageSync({ fail: true })).to.throw(/No agent loaded/);
    });

    (available ? it : it.skip)('dispose should also clear state', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      client.dispose();
      expect(client.agentId).to.equal('');
    });

    // Runs `use(configPath, setPassword)` with a stored agent and its password
    // in the environment.
    const withStoredAgent = async (use) => {
      const directory = mkRealTempDir('jacs-unlocked-key-');
      const names = [
        'JACS_PRIVATE_KEY_PASSWORD', 'JACS_KEYCHAIN_BACKEND', 'JACS_PASSWORD_FILE',
        'JACS_KEEP_KEY_UNLOCKED',
      ];
      const saved = { ...process.env };
      const password = 'TestP@ss123!#';
      const setPassword = (value) => {
        if (value === undefined) delete process.env.JACS_PRIVATE_KEY_PASSWORD;
        else process.env.JACS_PRIVATE_KEY_PASSWORD = value;
      };
      try {
        for (const name of names) delete process.env[name];
        process.env.JACS_KEYCHAIN_BACKEND = 'disabled';
        setPassword(password);
        const configPath = path.join(directory, 'jacs.config.json');
        require('../index.js').createAgentSync(
          'unlocked-key', password, 'ring-Ed25519', path.join(directory, 'jacs_data'),
          path.join(directory, 'jacs_keys'), configPath, null, null, null, null,
        );
        await use(configPath, setPassword, password);
      } finally {
        for (const name of names) {
          if (saved[name] === undefined) delete process.env[name];
          else process.env[name] = saved[name];
        }
        fs.rmSync(directory, { recursive: true, force: true });
      }
    };
    const inMemory = (...agents) => agents.map(
      (agent) => JSON.parse(agent.diagnostics()).private_key_in_memory,
    );

    (available ? it : it.skip)('native agents keep their key only on request', async () => {
      await withStoredAgent(async (configPath) => {
        const { JacsAgent, JacsSimpleAgent } = require('../index.js');
        const agent = new JacsAgent();
        agent.loadSync(configPath);
        const simple = JacsSimpleAgent.load(configPath);
        const signing = [
          [agent, async () => agent.signStringSync('text')],
          [agent, () => agent.signString('text')],
          [simple, async () => simple.signMessage('{"n": 1}')],
        ];
        for (const [signer, sign] of signing) {
          await sign();
          expect(inMemory(signer)).to.deep.equal([false]);
          signer.setKeepKeyUnlocked(true);
          await sign();
          expect(inMemory(signer)).to.deep.equal([true]);
          signer.forgetUnlockedKey();
          expect(inMemory(signer)).to.deep.equal([false]);
          await sign();
          expect(inMemory(signer)).to.deep.equal([true]);
          signer.setKeepKeyUnlocked(false);
          expect(inMemory(signer)).to.deep.equal([false]);
          await sign();
          expect(inMemory(signer)).to.deep.equal([false]);
        }
      });
    });

    // The client and the module-level functions have the same methods. Both use
    // two native agents, which are private.
    const apis = {
      JacsClient: () => {
        const client = new clientModule.JacsClient();
        return { api: client, agents: () => [client.agent, client.simpleAgent] };
      },
      'jacs/simple': () => {
        delete require.cache[require.resolve('../simple.js')];
        const { JacsAgent, JacsSimpleAgent } = require('../index.js');
        // Notes the agents while they work.
        const agents = [];
        const watch = (index, { prototype }, method) => {
          const original = prototype[method];
          prototype[method] = function (...args) {
            agents[index] = this;
            return original.apply(this, args);
          };
          return () => { prototype[method] = original; };
        };
        const restore = [
          watch(0, JacsAgent, 'createDocumentSync'),
          watch(1, JacsSimpleAgent, 'signText'),
        ];
        return {
          api: require('../simple.js'),
          agents: () => [...agents],
          restore: () => restore.forEach((undo) => undo()),
        };
      },
    };
    for (const [name, open] of Object.entries(apis)) {
      (available ? it : it.skip)(`${name} keeps the key only on request`, async () => {
        await withStoredAgent(async (configPath) => {
          const { api, agents, restore } = open();
          try {
            // A file that has the signature already would not be signed again.
            let files = 0;
            const sign = async () => {
              api.signMessageSync({ n: 1 });
              const text = path.join(path.dirname(configPath), `${files += 1}.md`);
              fs.writeFileSync(text, 'text\n');
              await api.signText(text);
            };
            expect(() => api.forgetUnlockedKey()).to.throw(/No agent loaded/);
            expect(() => api.setKeepKeyUnlocked(true)).to.throw(/No agent loaded/);

            api.loadSync(configPath);
            await sign();
            expect(inMemory(...agents())).to.deep.equal([false, false]);
            api.setKeepKeyUnlocked(true);
            await sign();
            expect(inMemory(...agents())).to.deep.equal([true, true]);
            api.forgetUnlockedKey();
            expect(inMemory(...agents())).to.deep.equal([false, false]);

            // It stays on when another agent is loaded. The old one keeps no key.
            await sign();
            const old = agents();
            api.loadSync(configPath);
            expect(inMemory(...old)).to.deep.equal([false, false]);
            await sign();
            expect(inMemory(...agents())).to.deep.equal([true, true]);

            // Also not when a reset agent signs once more.
            const last = agents();
            api.reset();
            expect(inMemory(...last)).to.deep.equal([false, false]);
            last[0].signStringSync('text');
            expect(inMemory(...last)).to.deep.equal([false, false]);

            api.loadSync(configPath);
            await sign();
            expect(inMemory(...agents())).to.deep.equal([false, false]);
          } finally {
            restore?.();
            api.reset();
          }
        });
      });
    }

    (available ? it : it.skip)('a loaded client needs the password for every signature', async () => {
      await withStoredAgent(async (configPath, setPassword, password) => {
        const { JacsAgent, JacsSimpleAgent } = require('../index.js');
        const agent = new JacsAgent();
        agent.loadSync(configPath);
        const simple = JacsSimpleAgent.load(configPath);
        agent.setKeepKeyUnlocked(true);
        simple.setKeepKeyUnlocked(true);
        const signing = [
          async () => agent.signStringSync('text'),
          () => agent.signString('text'),
          async () => simple.signMessage('{"n": 1}'),
        ];
        for (const sign of signing) {
          expect(await sign()).to.be.a('string');
          for (const wrong of ['Wr0ng!TestP@ss', undefined]) {
            setPassword(wrong);
            let error = null;
            try { await sign(); } catch (e) { error = e; }
            expect(String(error)).to.match(/could not decrypt private key/);
            setPassword(password);
          }
          simple.forgetUnlockedKey();
          expect(await sign()).to.be.a('string');
        }
      });
    });

    (available ? it : it.skip)('simple.reset() should clear global state', () => {
      delete require.cache[require.resolve('../simple.js')];
      const freshSimple = require('../simple.js');
      freshSimple.reset();
      expect(freshSimple.isLoaded()).to.be.false;
    });
  });

  // ---------------------------------------------------------------------------
  // Strict mode
  // ---------------------------------------------------------------------------

  describe('strict mode', () => {
    (available ? it : it.skip)('should return valid=false for tampered doc (non-strict)', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const signed = client.signMessageSync({ original: true });
      const doc = JSON.parse(signed.raw);
      doc.content = { tampered: true };
      const tampered = JSON.stringify(doc);

      const result = client.verifySync(tampered);
      expect(result.valid).to.equal(false);
    });
  });

  // ---------------------------------------------------------------------------
  // Agreements (fixture-based, sync)
  // ---------------------------------------------------------------------------

  describe('agreements (fixture-based, sync)', () => {
    (available && fixturesLoadable ? it : it.skip)(
      'should create, sign, and check a single-agent agreement',
      () => {
        const client = new clientModule.JacsClient();
        const originalCwd = process.cwd();
        process.chdir(FIXTURES_DIR);
        try {
          client.loadSync(TEST_CONFIG);
          const agentId = client.agentId;

          const agreement = client.createAgreementSync(
            { proposal: 'approve budget', amount: 5000 },
            [agentId],
            { question: 'Do you approve?', context: 'Q4 budget review' },
          );

          expect(agreement).to.have.property('raw');
          expect(agreement.documentId).to.be.a('string').and.not.empty;

          let checkError = null;
          try {
            client.checkAgreementSync(agreement);
          } catch (e) {
            checkError = e;
          }
          expect(checkError).to.not.equal(null);
          expect(String(checkError)).to.match(/not all agents have signed/i);

          const signed = client.signAgreementSync(agreement);
          expect(signed.documentId).to.be.a('string').and.not.empty;

          const status = client.checkAgreementSync(signed);
          expect(status.complete).to.equal(false); // v1 inspection never reconstructs completion
          expect(status.pending).to.be.an('array').that.is.empty;

          // The agreement is added after signing and has its own signatures.
          const verified = client.verifySync(signed.raw);
          expect([verified.valid, verified.errors]).to.deep.equal([true, []]);
          expect(verified.unsignedSections).to.deep.equal(['jacsAgreement']);
        } finally {
          process.chdir(originalCwd);
        }
      },
    );

    (available && fixturesLoadable ? it : it.skip)(
      'should support agreement with options (quorum)',
      () => {
        const client = new clientModule.JacsClient();
        const originalCwd = process.cwd();
        process.chdir(FIXTURES_DIR);
        try {
          client.loadSync(TEST_CONFIG);
          const agentId = client.agentId;

          const agreement = client.createAgreementSync(
            { proposal: 'quorum test' },
            [agentId],
            { question: 'Approve?', quorum: 1 },
          );

          expect(agreement.documentId).to.be.a('string').and.not.empty;

          const signed = client.signAgreementSync(agreement);
          const status = client.checkAgreementSync(signed);
          expect(status.complete).to.equal(false); // v1 inspection never reconstructs completion
        } finally {
          process.chdir(originalCwd);
        }
      },
    );
  });

  // ---------------------------------------------------------------------------
  // Error handling
  // ---------------------------------------------------------------------------

  describe('error handling', () => {
    (available ? it : it.skip)('should throw for operations before loading', () => {
      const client = new clientModule.JacsClient();
      expect(() => client.signMessageSync({ data: 1 })).to.throw(/No agent loaded/);
      expect(() => client.verifySync('{}')).to.throw(/No agent loaded/);
      expect(() => client.verifySelfSync()).to.throw(/No agent loaded/);
    });

    (available ? it : it.skip)('should return valid=false for invalid JSON in verify', () => {
      const client = clientModule.JacsClient.ephemeralSync('ring-Ed25519');
      const result = client.verifySync('not-json');
      expect(result.valid).to.equal(false);
      expect(result.errors).to.have.length.greaterThan(0);
    });

    (available ? it : it.skip)('should reject non-existent config in load', () => {
      const client = new clientModule.JacsClient();
      expect(() => client.loadSync('/nonexistent/jacs.config.json')).to.throw(
        /Config file not found/,
      );
    });
  });

  // ---------------------------------------------------------------------------
  // Inline text + image bindings (Task 11 — PRD §3.1, §3.2, §4.1, §4.2).
  // ---------------------------------------------------------------------------

  describe('inline text + image (ephemeral)', () => {
    (available ? it : it.skip)('signText / verifyText round trip', async () => {
      const client = await clientModule.JacsClient.ephemeral();
      const tmp = mkRealTempDir('jacs-client-text-');
      try {
        const target = path.join(tmp, 'r.md');
        fs.writeFileSync(target, 'hello\n');
        await client.signText(target);
        const result = await client.verifyText(target);
        expect(result.status).to.equal('signed');
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });

    (available ? it : it.skip)('verifyText permissive on unsigned file returns missing_signature', async () => {
      const client = await clientModule.JacsClient.ephemeral();
      const tmp = mkRealTempDir('jacs-client-text-');
      try {
        const target = path.join(tmp, 'plain.md');
        fs.writeFileSync(target, 'hi\n');
        const result = await client.verifyText(target);
        expect(result.status).to.equal('missing_signature');
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });

    (available ? it : it.skip)('verifyText strict on unsigned file rejects /no JACS signature found/', async () => {
      const client = await clientModule.JacsClient.ephemeral();
      const tmp = mkRealTempDir('jacs-client-text-');
      try {
        const target = path.join(tmp, 'strict.md');
        fs.writeFileSync(target, 'hi\n');
        let caught;
        try {
          await client.verifyText(target, { strict: true });
        } catch (e) {
          caught = e;
        }
        expect(caught, 'expected strict verifyText to reject').to.exist;
        expect(caught.message).to.match(/no JACS signature found/);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });

    (available ? it : it.skip)('signImage + verifyImage round trip on a tiny PNG fixture', async () => {
      const fixture = path.resolve(__dirname, 'fixtures/images/unsigned_16x16.png');
      if (!fs.existsSync(fixture)) {
        this.skip();
        return;
      }
      const client = await clientModule.JacsClient.ephemeral();
      const tmp = mkRealTempDir('jacs-client-img-');
      try {
        const src = path.join(tmp, 'in.png');
        const dst = path.join(tmp, 'out.png');
        fs.copyFileSync(fixture, src);
        await client.signImage(src, dst);
        const r = await client.verifyImage(dst);
        expect(r.status).to.equal('valid');
        const payload = await client.extractMediaSignature(dst);
        expect(payload).to.be.a('string');
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  });

});
