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

const { JacsSimpleAgent, jacsMcpResolveInputPath } = require('../index.js');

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
  const { getJacsMcpToolDefinitions, handleJacsMcpToolCall } = require('../mcp.js');
  const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
  const saved = {};
  let root;
  let outside;
  let client;

  function setEnv(name, value) {
    if (!(name in saved)) saved[name] = process.env[name];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }

  /** What a server without any other setting has. A test may change them. */
  function resetSettings() {
    setEnv('JACS_MCP_BASE_DIR', root);
    for (const name of ['FOLLOW_SYMLINKS', 'OVERWRITE_OK', 'SIGN_FILE_DIR', 'ALLOW_DATA_DIR', 'ALLOW_KEY_DIR']) {
      setEnv(`JACS_MCP_${name}`, undefined);
    }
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
    resetSettings();
    client = await JacsClient.quickstart({
      name: 'mcp-files-agent',
      domain: 'mcp-files.example.com',
      algorithm: 'ring-Ed25519',
      configPath: path.join(root, 'jacs.config.json'),
    });
    await client.signMessage({ stored: true });
  });

  afterEach(resetSettings);

  after(function () {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    for (const folder of [root, outside]) fs.rmSync(folder, { recursive: true, force: true });
  });

  async function refusedFile(filePath, ...reasons) {
    const result = await call('jacs_sign_file', { file_path: filePath, embed: true });
    expect(result, filePath).to.have.property('success', false);
    expect(result, filePath).to.not.have.property('raw');
    for (const reason of reasons) expect(result.error, filePath).to.include(reason);
  }

  it('jacs_sign_file signs files inside the base directory', async function () {
    fs.symlinkSync('docs/report.txt', path.join(root, 'link.txt'));
    fs.symlinkSync('docs', path.join(root, 'linked'));
    fs.symlinkSync(root, path.join(root, 'base_link'));
    for (const [name, recorded] of [
      // Recorded as version 0.17.0 did.
      ['docs/report.txt', 'docs/report.txt'],
      ['./docs/report.txt', './docs/report.txt'],
      ['documents/contract.txt', 'documents/contract.txt'],
      [path.join(root, 'docs/report.txt'), 'report.txt'],
      [path.join(root, 'linked/report.txt'), 'report.txt'],
      // Links and `..` are resolved first, so the document names the real file.
      ['link.txt', 'docs/report.txt'],
      [path.join(root, 'link.txt'), 'report.txt'],
      ['linked/report.txt', 'docs/report.txt'],
      ['base_link/docs/report.txt', 'docs/report.txt'],
      [`docs/../../${path.basename(root)}/docs/report.txt`, 'docs/report.txt'],
    ]) {
      const file = await signedFile(name);
      expect(file.path, name).to.equal(recorded);
      expect(file.content, name).to.equal(name.includes('contract') ? 'documents/contract.txt' : 'docs/report.txt');
    }
    fs.unlinkSync(path.join(root, 'base_link'));
  });

  it('jacs_sign_file embeds the file unless the caller says otherwise', async function () {
    const { inputSchema } = getJacsMcpToolDefinitions().find((tool) => tool.name === 'jacs_sign_file');
    expect(inputSchema.properties.embed.description).to.include('default true').and.include('data directory');
    for (const file_path of ['docs/report.txt', path.join(outside, 'private.txt')]) {
      setEnv('JACS_MCP_BASE_DIR', file_path.startsWith(outside) ? outside : root);
      const signed = await call('jacs_sign_file', { file_path });
      expect(signed, signed.error).to.have.property('success', true);
      expect(JSON.parse(signed.raw).jacsFiles[0]).to.have.property('embed', true);
      expect(await client.verify(signed.raw)).to.have.property('valid', true);
    }
    // Programs decide for themselves.
    const byProgram = await client.signFile(path.join(root, 'docs/report.txt'));
    expect(JSON.parse(byProgram.raw).jacsFiles[0]).to.have.property('embed', false);
  });

  it('jacs_sign_file refers to a file in the data directory without embedding it', async function () {
    for (const [base, name] of [
      [root, path.join(root, 'jacs_data/user.txt')],
      [path.join(root, 'jacs_data'), path.join(root, 'jacs_data/user.txt')],
      [path.join(root, 'jacs_data'), 'user.txt'],
    ]) {
      setEnv('JACS_MCP_BASE_DIR', base);
      const signed = await call('jacs_sign_file', { file_path: name, embed: false });
      expect(signed, signed.error).to.have.property('success', true);
      expect(JSON.parse(signed.raw).jacsFiles[0]).to.include({ path: 'user.txt', embed: false });
      expect(await client.verify(signed.raw)).to.have.property('valid', true);
    }
  });

  it('jacs_sign_file finds relative paths below the base directory', async function () {
    setEnv('JACS_MCP_BASE_DIR', path.join(root, 'docs'));
    expect(await signedFile('report.txt')).to.deep.equal({
      path: 'report.txt',
      content: 'docs/report.txt',
    });
    await refusedFile(path.join(root, 'report.txt'), 'JACS_MCP_BASE_DIR');
  });

  it('jacs_sign_file refuses what lies outside the base directory', async function () {
    fs.symlinkSync(path.join(outside, 'private.txt'), path.join(root, 'out.txt'));
    fs.symlinkSync(outside, path.join(root, 'out'));
    for (const name of [
      outside,
      path.join(outside, 'private.txt'),
      path.relative(root, path.join(outside, 'private.txt')),
      'out.txt',
      'out',
      'out/private.txt',
      path.join(root, 'out/private.txt'),
      'missing.txt',
      path.join(outside, 'missing.txt'),
      '/dev/null',
      '',
    ]) {
      await refusedFile(name, 'not an existing regular file', 'JACS_MCP_BASE_DIR');
    }
    setEnv('JACS_MCP_BASE_DIR', path.join(root, 'no-such-folder'));
    await refusedFile('docs/report.txt', 'MCP path policy', 'JACS_MCP_BASE_DIR');
  });

  it('JACS_MCP_BASE_DIR=/ gives back any file of the user', async function () {
    setEnv('JACS_MCP_BASE_DIR', '/');
    const outLink = path.join(root, 'out.txt');
    if (!fs.existsSync(outLink)) {
      fs.symlinkSync(path.join(outside, 'private.txt'), outLink);
    }
    const expected = { path: 'private.txt', content: 'private' };
    for (const name of [path.join(outside, 'private.txt'), 'out.txt', '../' + path.basename(outside) + '/private.txt']) {
      expect(await signedFile(name), name).to.deep.equal(expected);
    }
    expect(await signedFile('docs/report.txt')).to.deep.equal({ path: 'docs/report.txt', content: 'docs/report.txt' });
    await refusedFile('jacs.config.json', 'protected');
    await refusedFile(path.join(root, 'jacs_keys/jacs.private.pem.enc'), 'protected');
  });

  it('jacs_sign_file signs every file in a folder, but none of the agent\'s own', async function () {
    const folder = path.join(root, 'folder-to-sign');
    fs.mkdirSync(path.join(folder, 'more'), { recursive: true });
    fs.writeFileSync(path.join(folder, 'a.txt'), 'a');
    fs.writeFileSync(path.join(folder, 'more/b.txt'), 'b');
    fs.symlinkSync(path.join(root, 'report.txt'), path.join(folder, 'more/c.txt'));
    fs.symlinkSync(folder, path.join(root, 'folder-link'));
    fs.mkdirSync(path.join(root, 'empty'));
    // The working directory has a folder of this name, the project has not.
    fs.mkdirSync(path.join(root, 'test'));

    const inFolder = ['a.txt', 'more/b.txt', 'more/c.txt'].map((name) => `folder-to-sign/${name}`);
    for (const [name, expected] of [
      ['docs', ['docs/report.txt']],
      ['./docs/', ['docs/report.txt']],
      ['docs/../docs', ['docs/report.txt']],
      [path.join(root, 'docs'), ['docs/report.txt']],
      ['folder-to-sign', inFolder],
      [folder, inFolder],
      ['folder-link', inFolder],
      ['empty', []],
      ['test', []],
    ]) {
      const result = await call('jacs_sign_file', { file_path: name });
      expect(result, `${name}: ${result.error}`).to.have.property('success', true);
      const files = JSON.parse(result.raw).jacsFiles ?? [];
      expect(files.map((file) => file.path).sort(), name).to.deep.equal(expected);
      expect(await client.verify(result.raw), name).to.have.property('valid', true);
    }

    const key = path.join(root, 'jacs_keys/jacs.private.pem.enc');
    const link = path.join(folder, 'more/d.txt');
    const own = 'protected config/key/trust/document storage';
    for (const [make, target, ...reasons] of [
      ['symlinkSync', key, own, "'more/d.txt'"],
      ['linkSync', key, own, "'more/d.txt'"],
      ['symlinkSync', path.dirname(key), own, "'more/d.txt'"],
      ['symlinkSync', path.join(outside, 'private.txt'), 'JACS_MCP_BASE_DIR', "'more/d.txt'"],
      ['symlinkSync', outside, 'JACS_MCP_SIGN_FILE_DIR', "'more/d.txt'"],
    ]) {
      fs[make](target, link);
      await refusedFile(folder, ...reasons);
      await refusedFile('folder-to-sign', ...reasons);
      fs.unlinkSync(link);
    }
    for (const name of ['.', root, 'docs/..', 'jacs_keys', 'jacs_data']) await refusedFile(name, own);
  });

  it('writes into the data directory only with JACS_MCP_ALLOW_DATA_DIR', async function () {
    const text = path.join(root, 'jacs_data/notes.md');
    fs.writeFileSync(text, 'text\n');
    fs.writeFileSync(path.join(root, 'picture.png'), PNG);
    fs.writeFileSync(path.join(root, 'jacs_data/picture.png'), PNG);
    const writing = [
      ['jacs_sign_text', { file_path: 'jacs_data/notes.md' }],
      ['jacs_sign_text', { file_path: 'jacs_data/notes.md', no_backup: true }],
      ['jacs_sign_image', { input_path: 'picture.png', output_path: 'jacs_data/new.png' }],
    ];
    for (const value of [undefined, 'false']) {
      setEnv('JACS_MCP_ALLOW_DATA_DIR', value);
      for (const [tool, args] of writing) {
        const result = await call(tool, args);
        expect(result, tool).to.have.property('success', false);
        expect(result.error, tool).to.include('protected').and.include('JACS_MCP_ALLOW_DATA_DIR=true');
      }
    }
    expect(fs.readFileSync(text, 'utf8')).to.equal('text\n');
    expect(fs.existsSync(path.join(root, 'jacs_data/new.png'))).to.equal(false);
    // Reading stays possible.
    const image = await call('jacs_sign_image', { input_path: 'jacs_data/picture.png', output_path: 'signed.png' });
    expect(image, image.error).to.have.property('success', true);
    expect(await call('jacs_verify_text', { file_path: 'jacs_data/notes.md' })).to.not.have.property('error');

    setEnv('JACS_MCP_ALLOW_DATA_DIR', 'true');
    for (const [tool, args] of writing) {
      const result = await call(tool, args);
      expect(result, result.error).to.have.property('success', true);
    }
    expect(await call('jacs_verify_text', { file_path: 'jacs_data/notes.md' })).to.have.property('valid', true);
    // The files of JACS in there stay closed.
    for (const folder of ['agent', 'public_keys', 'quarantine']) {
      const refused = await call('jacs_sign_image', { input_path: 'picture.png', output_path: `jacs_data/${folder}/new.png` });
      expect(refused.error, folder).to.include('protected');
    }
    fs.writeFileSync(path.join(root, 'jacs_data/agent/own.md'), 'text\n');
    for (const no_backup of [true, false]) {
      const refused = await call('jacs_sign_text', { file_path: 'jacs_data/agent/own.md', no_backup });
      expect(refused.error).to.include('protected');
    }
    for (const name of ['agent/own.md', 'new.png']) fs.rmSync(path.join(root, 'jacs_data', name));
  });

  it('a server that runs in / needs a base directory', async function () {
    const before = process.cwd();
    setEnv('JACS_MCP_BASE_DIR', undefined);
    const report = path.join(root, 'docs/report.txt');
    try {
      process.chdir('/');
      for (const [tool, args] of [
        ['jacs_sign_file', { file_path: report }],
        ['jacs_sign_text', { file_path: report.slice(1) }],
        ['jacs_verify_text', { file_path: report.slice(1) }],
      ]) {
        const result = await call(tool, args);
        expect(result, tool).to.have.property('success', false);
        expect(result.error, tool).to.include('JACS_MCP_BASE_DIR');
      }
      // The operator can still choose the whole disk.
      setEnv('JACS_MCP_BASE_DIR', '/');
      expect(await call('jacs_verify_text', { file_path: report.slice(1) })).to.have.property('success', true);
      expect(await signedFile(report)).to.deep.equal({ path: 'report.txt', content: 'docs/report.txt' });
      // Or a folder for this tool alone.
      setEnv('JACS_MCP_BASE_DIR', undefined);
      setEnv('JACS_MCP_SIGN_FILE_DIR', root);
      expect(await signedFile(report)).to.deep.equal({ path: 'report.txt', content: 'docs/report.txt' });
    } finally {
      process.chdir(before);
    }
  });

  // The settings that the changelog names for the earlier use.
  it('one server can do everything that version 0.17.0 could', async function () {
    const project = path.join(root, 'server');
    const far = path.join(outside, 'far');
    for (const [name, content] of [
      ['notes.md', 'text\n'], ['docs/a.txt', 'a'], ['jacs_data/d.md', 'text\n'], ['jacs_data/user.txt', 'user'],
      ['photos/a.png', PNG], ['peers/x.txt', 'x'], ['jacs_data/peers/x.txt', 'x'],
    ]) {
      fs.mkdirSync(path.dirname(path.join(project, name)), { recursive: true });
      fs.writeFileSync(path.join(project, name), content);
    }
    fs.mkdirSync(path.join(far, 'keys'), { recursive: true });
    fs.writeFileSync(path.join(far, 'o.txt'), 'o');
    fs.symlinkSync(path.join(far, 'keys'), path.join(project, 'far_keys'));
    fs.symlinkSync(path.join(far, 'o.txt'), path.join(project, 'link.txt'));
    const before = process.cwd();
    const first = client;
    try {
      process.chdir(project);
      setEnv('JACS_MCP_BASE_DIR', undefined);
      client = await JacsClient.quickstart({
        name: 'mcp-server-agent', domain: 'mcp-files.example.com', algorithm: 'ring-Ed25519',
        configPath: path.join(project, 'jacs.config.json'),
      });
      // A signer whose key only the caller has. Also place a copy in `jacs_keys`
      // so rejecting `key_dir: 'jacs_keys'` proves policy enforcement, not a missing key.
      const signer = await JacsSimpleAgent.ephemeral('ed25519');
      await signer.signText(path.join(project, 'peers/x.txt'), true);
      const { signatures: [{ signer_id: id }] } = await signer.verifyText(path.join(project, 'peers/x.txt'), {});
      for (const folder of ['.', 'peers', 'jacs_data/peers', 'jacs_keys', path.join(far, 'keys')]) {
        fs.writeFileSync(path.resolve(project, folder, `${id.replace(/:/g, '%3A')}.public.pem`), signer.getPublicKeyPem());
      }

      const signFile = ['notes.md', './docs/../docs/a.txt', 'docs', 'docs/', path.join(project, 'docs/a.txt'),
        path.join(far, 'o.txt'), path.relative(project, path.join(far, 'o.txt')), 'link.txt', far]
        .map((file_path) => ['jacs_sign_file', { file_path }]);
      const keyDirs = [path.join(far, 'keys'), path.join(project, 'peers'), 'peers', 'peers/', './peers', '.',
        'docs/../peers', path.relative(project, path.join(far, 'keys')), 'far_keys', 'jacs_data/peers']
        .map((key_dir) => ['jacs_verify_text', { file_path: 'peers/x.txt', key_dir }]);
      const working = [
        ['jacs_sign_text', { file_path: 'notes.md' }],
        ['jacs_verify_text', { file_path: 'notes.md' }],
        ['jacs_sign_image', { input_path: 'photos/a.png', output_path: 'signed.png' }],
        ['jacs_verify_image', { file_path: 'signed.png' }],
        ['jacs_extract_media_signature', { file_path: 'signed.png' }],
        ['jacs_sign_file', { file_path: path.join(project, 'jacs_data/user.txt'), embed: false }],
      ];
      // Writing into jacs_data requires JACS_MCP_ALLOW_DATA_DIR=true; verifying an
      // already-signed user file in jacs_data is tested after signing succeeds.
      const inDataWrites = [
        ['jacs_sign_text', { file_path: 'jacs_data/d.md' }],
        ['jacs_sign_image', { input_path: 'photos/a.png', output_path: 'jacs_data/signed.png' }],
      ];
      const POLICY_ERROR = /MCP path policy|protected|key_dir override|JACS_MCP_/i;
      const expectAll = async (calls, expected) => {
        for (const [tool, args] of calls) {
          const result = await call(tool, args);
          if (expected) {
            expect(result.success, `${tool} ${JSON.stringify(args)}: ${result.error}`).to.equal(true);
            if (tool === 'jacs_verify_text') {
              expect(result.valid, `${tool} ${JSON.stringify(args)}`).to.equal(true);
            }
            if (tool === 'jacs_verify_image') {
              expect(result.status, `${tool} ${JSON.stringify(args)}`).to.equal('valid');
            }
            if (result.raw) expect(await client.verify(result.raw), args.file_path).to.have.property('valid', true);
          } else {
            expect(result.success, `${tool} ${JSON.stringify(args)} should fail`).to.equal(false);
            expect(result.error, `${tool} ${JSON.stringify(args)}`).to.match(POLICY_ERROR);
          }
        }
      };
      // What no setting opens: the agent's own files, and the other tools elsewhere.
      const closed = [
        ['jacs_sign_file', { file_path: 'jacs.config.json' }],
        ['jacs_sign_file', { file_path: '.' }],
        ['jacs_sign_text', { file_path: 'jacs.config.json' }],
        ['jacs_sign_image', { input_path: 'photos/a.png', output_path: 'jacs_data/public_keys/a.png' }],
        ['jacs_sign_text', { file_path: path.join(far, 'o.txt') }],
        ['jacs_sign_text', { file_path: path.relative(project, path.join(far, 'o.txt')) }],
        ['jacs_sign_text', { file_path: 'link.txt' }],
        ['jacs_verify_text', { file_path: 'peers/x.txt', key_dir: 'jacs_keys' }],
      ];

      const settings = {
        JACS_MCP_SIGN_FILE_DIR: ['/', signFile.slice(-4)],
        JACS_MCP_ALLOW_DATA_DIR: ['true', inDataWrites],
        JACS_MCP_ALLOW_KEY_DIR: ['/', keyDirs.slice(0, -1)],
      };
      // Without them, and with each one alone, only the calls behind it work.
      await expectAll(working, true);
      for (const chosen of [undefined, ...Object.keys(settings)]) {
        for (const [name, [value]] of Object.entries(settings)) setEnv(name, name === chosen ? value : undefined);
        fs.rmSync(path.join(project, 'jacs_data/signed.png'), { force: true });
        await expectAll(closed, false);
        for (const [name, [, calls]] of Object.entries(settings)) await expectAll(calls, name === chosen);
        if (chosen === 'JACS_MCP_ALLOW_DATA_DIR') {
          await expectAll([['jacs_verify_image', { file_path: 'jacs_data/signed.png' }]], true);
        }
      }
      // One server with all of them.
      for (const [name, [value]] of Object.entries(settings)) setEnv(name, value);
      for (const name of ['signed.png', 'jacs_data/signed.png']) fs.rmSync(path.join(project, name), { force: true });
      await expectAll([
        ...working,
        ...signFile,
        ...inDataWrites,
        ['jacs_verify_image', { file_path: 'jacs_data/signed.png' }],
        ...keyDirs,
      ], true);
      await expectAll(closed, false);
    } finally {
      process.chdir(before);
      client = first;
    }
  });

  it('a key_dir is none of the folders where the agent keeps its own files', async function () {
    fs.writeFileSync(path.join(root, 'plain.md'), 'text\n');
    fs.mkdirSync(path.join(root, 'peers'));
    setEnv('JACS_MCP_ALLOW_KEY_DIR', 'true');
    const verify = (key_dir) => call('jacs_verify_text', { file_path: 'plain.md', key_dir });
    expect(await verify('peers')).to.have.property('success', true);
    const own = ['jacs_keys', 'jacs_data/agent', 'jacs_data/public_keys', 'trusted'];
    for (const folder of [...own, 'jacs_data']) {
      const refused = await verify(folder);
      expect(refused, folder).to.have.property('success', false);
      expect(refused.error, folder).to.include('protected');
    }
    // The user may keep keys beside them, in the data directory itself.
    setEnv('JACS_MCP_ALLOW_DATA_DIR', 'true');
    expect(await verify('jacs_data')).to.have.property('success', true);
    for (const folder of own) {
      expect((await verify(folder)).error, folder).to.include('protected');
    }
  });

  it('signing in place checks the name of the backup, too', async function () {
    setEnv('JACS_MCP_OVERWRITE_OK', '1');
    fs.writeFileSync(path.join(root, 'secret'), 'text\n');
    fs.writeFileSync(path.join(root, 'secret.bak'), 'TestP@ss123!#');
    fs.writeFileSync(path.join(root, 'in.png'), PNG);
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
    ]).concat(['jacs_keys/new.png', 'jacs_data/new.png', 'trusted/new.png', 'jacs.config.json.bak'].map(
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
