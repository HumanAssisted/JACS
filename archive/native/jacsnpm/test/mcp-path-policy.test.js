/**
 * PRD §4.2.6 / Issue 022 — Node parameterised drift test for MCP path policy.
 *
 * Consumes the same JSON fixture as the Rust + Python tests so the three
 * languages enforce identical policy. The fixture is shared at
 * jacs-mcp/tests/fixtures/mcp_path_policy_cases.json.
 *
 * The Rust delegate (jacsMcpResolveInputPath, exposed via NAPI) is what
 * we're exercising; Node is a thin shell.
 */

const { expect } = require('chai');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const { jacsMcpResolveInputPath } = require('../index.js');

function fixturePath() {
  // jacsnpm/test/ -> jacsnpm/ -> JACS/ -> jacs-mcp/tests/fixtures/...
  return path.resolve(__dirname, '..', '..', 'jacs-mcp', 'tests', 'fixtures', 'mcp_path_policy_cases.json');
}

function loadFixture() {
  const text = fs.readFileSync(fixturePath(), 'utf8');
  const parsed = JSON.parse(text);
  if (parsed.schema_version !== 1) {
    throw new Error('fixture schema_version must be 1');
  }
  return parsed.cases;
}

/** Decode `\\uXXXX` escapes for cases that need to carry control chars. */
function decodeUnicodeEscapes(s) {
  return s.replace(/\\u([0-9a-fA-F]{4})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function resolvedRawPath(c) {
  if (c.raw_path !== undefined) return c.raw_path;
  if (c.raw_path_escaped !== undefined) return decodeUnicodeEscapes(c.raw_path_escaped);
  throw new Error(`[case ${c.id}] requires raw_path or raw_path_escaped`);
}

/** Other names of a file on macOS that the system does not resolve to the usual one. */
function otherNames(file) {
  if (process.platform !== 'darwin') return [];
  const names = [`/System/Volumes/Data${file}`, `/.nofollow${file}`];
  if (fs.existsSync(file)) {
    const { dev, ino } = fs.statSync(file);
    names.push(`/.vol/${dev}/${ino}`);
  }
  return names;
}

function withEnv(envOverrides, body) {
  const saved = {};
  for (const k of Object.keys(envOverrides)) {
    saved[k] = process.env[k];
    if (envOverrides[k] === '') {
      delete process.env[k];
    } else {
      process.env[k] = envOverrides[k];
    }
  }
  try {
    body();
  } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = saved[k];
      }
    }
  }
}

describe('MCP path policy — shared fixture (Node)', function () {
  const cases = loadFixture();

  it('runs every fixture case', function () {
    expect(cases.length).to.be.greaterThan(0);

    for (const c of cases) {
      const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-mcp-policy-'));
      try {
        // Materialise setup (file or symlink) when requested.
        if (c.setup) {
          if (c.setup.kind === 'file') {
            const target = path.join(baseDir, c.setup.name);
            fs.mkdirSync(path.dirname(target), { recursive: true });
            fs.writeFileSync(target, c.setup.contents || '');
          } else if (c.setup.kind === 'symlink') {
            if (process.platform === 'win32') continue; // unix-only matrix entry
            const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-mcp-policy-outside-'));
            const target = c.setup.target_outside_base !== false
              ? path.join(outsideDir, 'attacker_target')
              : path.join(baseDir, 'inside_target');
            fs.writeFileSync(target, 'sensitive');
            fs.symlinkSync(target, path.join(baseDir, c.setup.name));
            // outsideDir is leaked intentionally — test process exits soon.
          } else {
            throw new Error(`[case ${c.id}] unknown setup kind: ${c.setup.kind}`);
          }
        }

        const env = Object.assign({ JACS_MCP_BASE_DIR: baseDir }, c.env || {});
        // Default-clear gating env vars not in the case.
        if (env.JACS_MCP_OVERWRITE_OK === undefined) env.JACS_MCP_OVERWRITE_OK = '';
        if (env.JACS_MCP_FOLLOW_SYMLINKS === undefined) env.JACS_MCP_FOLLOW_SYMLINKS = '';

        withEnv(env, () => {
          const raw = resolvedRawPath(c);
          const kind = c.kind;

          if (c.expect === 'accept') {
            expect(() => jacsMcpResolveInputPath(raw, kind))
              .to.not.throw(`[case ${c.id}] expected accept, threw`);
          } else if (c.expect === 'reject') {
            let caught;
            try {
              jacsMcpResolveInputPath(raw, kind);
            } catch (e) {
              caught = e;
            }
            expect(caught, `[case ${c.id}] expected reject, did not throw`).to.exist;
            if (c.reason_substring_lowercase) {
              expect(String(caught).toLowerCase()).to.include(c.reason_substring_lowercase,
                `[case ${c.id}] error did not contain expected substring`);
            }
          } else {
            throw new Error(`[case ${c.id}] unknown expect: ${c.expect}`);
          }
        });
      } finally {
        try {
          fs.rmSync(baseDir, { recursive: true, force: true });
        } catch (_) { /* noop */ }
      }
    }
  });
});

describe('MCP file tools and the agent\'s own files (Node)', function () {
  this.timeout(60000);

  const { JacsClient } = require('../client.js');
  const { handleJacsMcpToolCall } = require('../mcp.js');
  const saved = {};
  let root;
  let outside;
  let client;

  function setEnv(name, value) {
    if (!(name in saved)) saved[name] = process.env[name];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }

  async function call(tool, args) {
    const result = await handleJacsMcpToolCall(client, tool, args);
    return JSON.parse(result.content[0].text);
  }

  async function signedFile(filePath) {
    const result = await call('jacs_sign_file', { file_path: filePath, embed: true });
    expect(result, `${filePath}: ${result.error}`).to.have.property('success', true);
    const [file, ...others] = JSON.parse(result.raw).jacsFiles;
    expect(others).to.have.length(0);
    const content = zlib.gunzipSync(Buffer.from(file.contents, 'base64')).toString();
    return { path: file.path, content };
  }

  before(async function () {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-mcp-files-')));
    outside = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-mcp-files-outside-')));
    fs.writeFileSync(path.join(outside, 'private.txt'), 'private');
    for (const name of ['report.txt', 'docs/report.txt', 'documents/contract.txt', 'jacs_data/user.txt', 'trusted/agent.json']) {
      fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
      fs.writeFileSync(path.join(root, name), name);
    }
    setEnv('JACS_KEYCHAIN_BACKEND', 'disabled');
    setEnv('JACS_PRIVATE_KEY_PASSWORD', 'TestP@ss123!#');
    setEnv('JACS_TRUST_STORE_DIR', path.join(root, 'trusted'));
    setEnv('JACS_MCP_BASE_DIR', root);
    setEnv('JACS_MCP_FOLLOW_SYMLINKS', undefined);
    setEnv('JACS_MCP_OVERWRITE_OK', undefined);
    client = await JacsClient.quickstart({
      name: 'mcp-files-agent',
      domain: 'mcp-files.example.com',
      algorithm: 'ring-Ed25519',
      configPath: path.join(root, 'jacs.config.json'),
    });
    await client.signMessage({ stored: true });
  });

  afterEach(function () {
    setEnv('JACS_MCP_BASE_DIR', root);
  });

  after(function () {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    for (const folder of [root, outside]) fs.rmSync(folder, { recursive: true, force: true });
  });

  it('jacs_sign_file signs the file that the caller names, wherever it lies', async function () {
    fs.symlinkSync(path.join(outside, 'private.txt'), path.join(root, 'link.txt'));
    const files = [
      ['docs/report.txt', 'docs/report.txt', 'docs/report.txt'],
      ['./docs/report.txt', './docs/report.txt', 'docs/report.txt'],
      ['documents/contract.txt', 'documents/contract.txt', 'documents/contract.txt'],
      ['link.txt', 'link.txt', 'private'],
      ['docs/../docs/report.txt', 'report.txt', 'docs/report.txt'],
      [path.join(root, 'docs/report.txt'), 'report.txt', 'docs/report.txt'],
      [path.join(outside, 'private.txt'), 'private.txt', 'private'],
      [path.join(root, 'jacs_data/user.txt'), 'user.txt', 'jacs_data/user.txt'],
    ];
    // Relative paths start at the folder of the configuration, not at the base directory.
    for (const base of [root, path.join(root, 'docs'), outside, '/']) {
      setEnv('JACS_MCP_BASE_DIR', base);
      for (const [name, recorded, content] of files) {
        expect(await signedFile(name), name).to.deep.equal({ path: recorded, content });
      }
    }
  });

  it('jacs_sign_file refers to a file in the data directory without embedding it', async function () {
    const signed = await call('jacs_sign_file', { file_path: path.join(root, 'jacs_data/user.txt') });
    expect(signed).to.have.property('success', true);
    expect(JSON.parse(signed.raw).jacsFiles[0]).to.include({ path: 'user.txt', embed: false });
    expect(await client.verify(signed.raw)).to.have.property('valid', true);
  });

  it('jacs_sign_file refuses a path that names no regular file', async function () {
    for (const name of ['missing.txt', path.join(outside, 'missing.txt'), '/dev/null', '']) {
      const result = await call('jacs_sign_file', { file_path: name, embed: true });
      expect(result, name).to.have.property('success', false);
      expect(result.error, name).to.match(/not an existing regular file/);
    }
  });

  it('jacs_sign_file signs every file in a folder, but none of the agent\'s own', async function () {
    const folder = path.join(outside, 'folder-to-sign');
    fs.mkdirSync(path.join(folder, 'more'), { recursive: true });
    fs.writeFileSync(path.join(folder, 'a.txt'), 'a');
    fs.writeFileSync(path.join(folder, 'more/b.txt'), 'b');
    fs.symlinkSync(path.join(outside, 'private.txt'), path.join(folder, 'more/c.txt'));
    fs.mkdirSync(path.join(root, 'empty'));
    // The working directory has a folder of this name, the project has not.
    fs.mkdirSync(path.join(root, 'test'));

    const inFolder = ['a.txt', 'more/b.txt', 'more/c.txt'].map((name) => `folder-to-sign/${name}`);
    for (const [name, expected] of [
      ['docs', ['docs/report.txt']],
      ['./docs/', ['docs/report.txt']],
      ['docs/../docs', ['docs/report.txt']],
      [path.join(root, 'docs'), ['docs/report.txt']],
      [folder, inFolder],
      ['empty', []],
      ['test', []],
    ]) {
      const result = await call('jacs_sign_file', { file_path: name, embed: true });
      expect(result, `${name}: ${result.error}`).to.have.property('success', true);
      const files = JSON.parse(result.raw).jacsFiles ?? [];
      expect(files.map((file) => file.path).sort(), name).to.deep.equal(expected);
      expect(await client.verify(result.raw), name).to.have.property('valid', true);
    }

    const key = path.join(root, 'jacs_keys/jacs.private.pem.enc');
    const link = path.join(folder, 'more/d.txt');
    const refused = async (name, reason) => {
      const result = await call('jacs_sign_file', { file_path: name, embed: true });
      expect(result, name).to.have.property('success', false);
      expect(result, name).to.not.have.property('raw');
      expect(result.error, name).to.match(/protected config\/key\/trust\/document storage/);
      if (reason) expect(result.error, name).to.include(reason);
    };
    for (const [make, target, reason] of [
      ['symlinkSync', key, "'more/d.txt'"],
      ['linkSync', key, "'more/d.txt'"],
      // Which of the files in there it names first depends on the file system.
      ['symlinkSync', path.dirname(key), "'more/d.txt/"],
    ]) {
      fs[make](target, link);
      await refused(folder, reason);
      fs.unlinkSync(link);
    }
    for (const name of ['.', root, 'docs/..', 'jacs_keys', 'jacs_data']) await refused(name);
  });

  it('signing in place checks the name of the backup, too', async function () {
    setEnv('JACS_MCP_OVERWRITE_OK', '1');
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
    fs.writeFileSync(path.join(root, 'secret'), 'text\n');
    fs.writeFileSync(path.join(root, 'secret.bak'), 'TestP@ss123!#');
    fs.writeFileSync(path.join(root, 'in.png'), png);
    setEnv('JACS_PASSWORD_FILE', path.join(root, 'secret.bak'));
    const signText = { file_path: 'secret' };
    const signImage = { input_path: 'in.png', output_path: 'secret' };
    try {
      for (const [tool, args] of [['jacs_sign_text', signText], ['jacs_sign_image', signImage]]) {
        const result = await call(tool, args);
        expect(result, tool).to.have.property('success', false);
        expect(result.error, tool).to.match(/protected config\/key\/trust\/document storage/);
      }
      expect(fs.readFileSync(path.join(root, 'secret'), 'utf8')).to.equal('text\n');
      expect(fs.readFileSync(path.join(root, 'secret.bak'), 'utf8')).to.equal('TestP@ss123!#');
      // Without a backup there is nothing in the way.
      const signed = await call('jacs_sign_text', { ...signText, no_backup: true });
      expect(signed, signed.error).to.have.property('success', true);
      fs.rmSync(path.join(root, 'secret'));
      const written = await call('jacs_sign_image', signImage);
      expect(written, written.error).to.have.property('success', true);
      expect(fs.readFileSync(path.join(root, 'secret.bak'), 'utf8')).to.equal('TestP@ss123!#');
    } finally {
      setEnv('JACS_MCP_OVERWRITE_OK', undefined);
      setEnv('JACS_PASSWORD_FILE', undefined);
    }
  });

  it('no file tool touches the configuration, keys, stored documents or trust store', async function () {
    const stored = fs.readdirSync(path.join(root, 'documents')).find((name) => name.includes(':'));
    const agent = fs.readdirSync(path.join(root, 'jacs_data', 'agent'))[0];
    const publicKey = fs.readdirSync(path.join(root, 'jacs_data', 'public_keys'))[0];
    expect(stored).to.be.a('string');
    const own = [
      'jacs.config.json',
      'jacs_keys/jacs.private.pem.enc',
      'jacs_keys/jacs.public.pem',
      'jacs_keys/jacs.keyring.json',
      'JACS_KEYS/jacs.private.pem.enc',
      `jacs_data/agent/${agent}`,
      `jacs_data/public_keys/${publicKey}`,
      `documents/${stored}`,
      'trusted/agent.json',
    ];
    const before = own.filter((name) => fs.existsSync(path.join(root, name)))
      .map((name) => [name, fs.readFileSync(path.join(root, name))]);
    expect(before.length).to.be.at.least(own.length - 1);

    // Another spelling, a link or a hard link outside the folder names the same file.
    fs.symlinkSync(root, path.join(outside, 'folder'));
    const names = [...own, 'jacs_keys', './jacs_keys/../jacs_keys/jacs.private.pem.enc']
      .flatMap((name) => [name, path.join(root, name), path.join(outside, 'folder', name)]);
    for (const [index, [name]] of before.entries()) {
      fs.symlinkSync(path.join(root, name), path.join(outside, `link-${index}.txt`));
      fs.linkSync(path.join(root, name), path.join(outside, `hard-${index}.txt`));
      names.push(path.join(outside, `link-${index}.txt`), path.join(outside, `hard-${index}.txt`));
    }
    names.push(...own.flatMap((name) => otherNames(path.join(root, name))), ...otherNames(root));
    for (const base of [root, '/']) {
      setEnv('JACS_MCP_BASE_DIR', base);
      for (const name of names) {
        const result = await call('jacs_sign_file', { file_path: name, embed: true });
        expect(result, `jacs_sign_file ${name}`).to.have.property('success', false);
        expect(result, `jacs_sign_file ${name}`).to.not.have.property('raw');
      }
    }
    setEnv('JACS_MCP_BASE_DIR', root);
    const calls = own.flatMap((name) => [
      ['jacs_sign_text', { file_path: name }],
      ['jacs_verify_text', { file_path: name }],
      ['jacs_sign_image', { input_path: name, output_path: 'out.png' }],
      ['jacs_verify_image', { file_path: name }],
      ['jacs_extract_media_signature', { file_path: name }],
    ]).concat(['jacs_keys/new.png', 'jacs_data/public_keys/new.png', 'trusted/new.png', 'jacs.config.json.bak'].map(
      (name) => ['jacs_sign_image', { input_path: 'report.txt', output_path: name }],
    ));
    for (const [tool, args] of calls) {
      const result = await call(tool, args);
      const label = `${tool} ${JSON.stringify(args)}`;
      expect(result, label).to.have.property('success', false);
      expect(result.error, label).to.match(/protected config\/key\/trust\/document storage/);
    }
    // With the whole disk as the base directory, no other name helps either.
    setEnv('JACS_MCP_BASE_DIR', '/');
    setEnv('JACS_MCP_OVERWRITE_OK', '1');
    try {
      for (const name of [...own, 'jacs.config.json.bak', 'jacs_keys/new.png']) {
        for (const other of otherNames(path.join(root, name))) {
          const raw = other.slice(1);
          for (const [tool, args] of [
            ['jacs_sign_text', { file_path: raw }],
            ['jacs_verify_text', { file_path: raw }],
            ['jacs_sign_image', { input_path: path.join(root, 'report.txt').slice(1), output_path: raw }],
          ]) {
            const result = await call(tool, args);
            expect(result, `${tool} ${raw}`).to.have.property('success', false);
            expect(result.error, `${tool} ${raw}`).to.match(/protected|could not canonicalise/);
          }
        }
      }
    } finally {
      setEnv('JACS_MCP_OVERWRITE_OK', undefined);
    }
    for (const [name, bytes] of before) {
      expect(fs.readFileSync(path.join(root, name)).equals(bytes), name).to.equal(true);
    }
  });
});
