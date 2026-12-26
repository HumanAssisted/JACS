/**
 * MCP jacs_verify_text and jacs_verify_image (Node): a changed file is no
 * success, and a key directory from the caller needs the operator's permission.
 */

const { expect } = require('chai');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { JacsSimpleAgent } = require('../index.js');
const { JacsClient } = require('../client.js');
const { handleJacsMcpToolCall } = require('../mcp.js');

const PNG = path.resolve(__dirname, 'fixtures/images/unsigned_16x16.png');

describe('MCP verify tools (Node)', function () {
  this.timeout(60000);

  const ENV = ['JACS_MCP_BASE_DIR', 'JACS_MCP_ALLOW_KEY_DIR', 'JACS_TRUST_STORE_DIR'];
  const saved = Object.fromEntries(ENV.map((name) => [name, process.env[name]]));
  let root;
  let verifier;

  async function call(tool, args) {
    const result = await handleJacsMcpToolCall(verifier, tool, args);
    return JSON.parse(result.content[0].text);
  }

  before(async function () {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-mcp-verify-')));
    process.env.JACS_MCP_BASE_DIR = root;
    process.env.JACS_TRUST_STORE_DIR = path.join(root, 'trusted');
    verifier = await JacsClient.ephemeral('ed25519');

    // The verifier does not know the key of this signer.
    const signer = await JacsSimpleAgent.ephemeral('ed25519');
    const signed = path.join(root, 'signed.md');
    fs.writeFileSync(signed, 'Pay 10 to Bob.\n');
    await signer.signText(signed, true);
    await signer.signImage(PNG, path.join(root, 'signed.png'), {});
    const { signatures: [{ signer_id: signerId }] } = await signer.verifyText(signed, {});
    fs.mkdirSync(path.join(root, 'keys'));
    fs.symlinkSync('keys', path.join(root, 'linked'));
    fs.writeFileSync(
      path.join(root, 'keys', `${signerId.replace(/:/g, '%3A')}.public.pem`),
      signer.getPublicKeyPem(),
    );
  });

  beforeEach(function () {
    delete process.env.JACS_MCP_ALLOW_KEY_DIR;
  });

  after(function () {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(root, { recursive: true, force: true });
  });

  const verified = {
    jacs_verify_text: ['signed.md', (result) => result.signatures[0].status],
    jacs_verify_image: ['signed.png', (result) => result.status],
  };
  for (const [tool, [file, status]] of Object.entries(verified)) {
    it(`${tool} uses a key_dir only with JACS_MCP_ALLOW_KEY_DIR`, async function () {
      expect(status(await call(tool, { file_path: file }))).to.equal('key_not_found');

      for (const value of [undefined, 'false', '']) {
        if (value !== undefined) process.env.JACS_MCP_ALLOW_KEY_DIR = value;
        for (const keyDir of ['keys', path.join(root, 'keys')]) {
          const refused = await call(tool, { file_path: file, key_dir: keyDir });
          expect(refused).to.have.property('success', false);
          expect(refused.error).to.include('JACS_MCP_ALLOW_KEY_DIR=true');
        }
      }

      process.env.JACS_MCP_ALLOW_KEY_DIR = 'true';
      for (const keyDir of ['keys', 'keys/', './keys', 'keys/../keys', path.join(root, 'keys'), 'linked']) {
        expect(status(await call(tool, { file_path: file, key_dir: keyDir })), keyDir).to.equal('valid');
      }
      // Without a key in there, the other sources count, as without a key_dir.
      for (const keyDir of ['.', 'missing']) {
        expect(status(await call(tool, { file_path: file, key_dir: keyDir })), keyDir).to.equal('key_not_found');
      }
      for (const keyDir of ['../keys', 'keys/../../keys', '..', '/']) {
        const refused = await call(tool, { file_path: file, key_dir: keyDir });
        expect(refused, keyDir).to.have.property('success', false);
        expect(refused.error, keyDir).to.include('JACS_MCP_ALLOW_KEY_DIR');
      }
    });
  }

  it('jacs_verify_text reports a changed file as invalid', async function () {
    const file = path.join(root, 'order.md');
    const verify = async (args = {}) => {
      const answer = await call('jacs_verify_text', { file_path: 'order.md', ...args });
      const { success, valid, result, signatures } = answer;
      return { success, valid, result, signatures: signatures?.map((entry) => entry.status) };
    };
    const sign = () => call('jacs_sign_text', { file_path: 'order.md', no_backup: true });
    const edit = (from, to) => fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(from, to));

    fs.writeFileSync(file, 'Pay 10 to Bob.\n');
    await sign();
    const signed = await verify();
    edit('Pay 10', 'Pay 9000');
    const changed = await verify();
    expect(changed.signatures).to.deep.equal(['hash_mismatch']);
    expect(changed.success).to.equal(false);
    expect(changed.valid).to.equal(false);
    expect(signed).to.deep.equal({
      success: true, valid: true, result: 'signed', signatures: ['valid'],
    });

    // Signed again after the change.
    await sign();
    const again = await verify();
    expect(again).to.include({ success: true, valid: true, result: 'signed' });
    expect(again.signatures).to.include('valid');

    // A file without a signature is no error unless `strict` asks for one.
    fs.writeFileSync(file, 'Pay 10 to Bob.\n');
    expect(await verify()).to.deep.equal({
      success: true, valid: false, result: 'missing_signature', signatures: [],
    });
    expect(await verify({ strict: true })).to.have.property('success', false);
  });

  it('jacs_verify_text passes on the verdict of the client', async function () {
    fs.writeFileSync(path.join(root, 'verdict.md'), 'text');
    const answer = async (result) => {
      const client = { verifyText: async () => result };
      const reply = await handleJacsMcpToolCall(client, 'jacs_verify_text', { file_path: 'verdict.md' });
      const { success, valid } = JSON.parse(reply.content[0].text);
      return [success, valid];
    };
    const entry = [{ status: 'valid' }];
    expect(await answer({ status: 'signed', valid: true, signatures: entry })).to.deep.equal([true, true]);
    expect(await answer({ status: 'malformed', valid: false, signatures: entry })).to.deep.equal([false, false]);
    expect(await answer({ status: 'missing_signature', valid: false })).to.deep.equal([true, false]);
    expect(await answer({ status: 'signed', signatures: [{ status: 'key_not_found' }] })).to.deep.equal([false, false]);
    expect(await answer({ status: 'malformed', error: 'bad block' })).to.deep.equal([false, false]);
  });

  it('the tools name the signer and the backup', async function () {
    fs.writeFileSync(path.join(root, 'note.md'), 'Pay 10 to Bob.\n');
    const note = await call('jacs_sign_text', { file_path: 'note.md' });
    expect(note).to.include({ signers_added: 1, backup_path: path.join(root, 'note.md.bak') });
    const { signatures: [{ signer_id: signer }] } = await call('jacs_verify_text', { file_path: 'note.md' });

    fs.copyFileSync(PNG, path.join(root, 'photo.png'));
    const signed = await call('jacs_sign_image', { input_path: 'photo.png', output_path: 'photo-signed.png' });
    expect(signed).to.include({ signer_id: signer, out_path: path.join(root, 'photo-signed.png') });
    expect(await call('jacs_verify_image', { file_path: 'photo-signed.png' })).to.include({
      success: true, status: 'valid', signer_id: signer,
    });
  });

  it('jacs_verify_image succeeds only for a valid signature or none', async function () {
    fs.copyFileSync(PNG, path.join(root, 'plain.png'));
    const { success, status } = await call('jacs_verify_image', { file_path: 'plain.png' });
    expect([success, status]).to.deep.equal([true, 'missing_signature']);

    for (const [verdict, expected] of [
      ['valid', true],
      ['missing_signature', true],
      ['hash_mismatch', false],
      ['invalid_signature', false],
      ['key_not_found', false],
      ['malformed', false],
    ]) {
      const client = { verifyImage: async () => ({ status: verdict }) };
      const reply = await handleJacsMcpToolCall(client, 'jacs_verify_image', { file_path: 'plain.png' });
      expect(JSON.parse(reply.content[0].text)).to.include({ success: expected, status: verdict });
      expect(JSON.parse(reply.content[0].text)).to.not.have.property('unsigned_display_data');
    }

    const result = { status: 'valid', unsigned_display_data: ['color'], missing_display_data: ['orientation'] };
    const client = { verifyImage: async () => result };
    const reply = await handleJacsMcpToolCall(client, 'jacs_verify_image', { file_path: 'plain.png' });
    expect(JSON.parse(reply.content[0].text)).to.deep.include({ success: true, ...result });
  });

  it('jacs_sign_image names what a small picture has no room for', async function () {
    fs.copyFileSync(PNG, path.join(root, 'icon.png'));
    // A new name: the tools do not write over a file that exists.
    const args = { input_path: 'icon.png', output_path: 'signed-icon.png', robust: true };
    for (const outcome of [{ robust: true }, { robust: true, unsigned_display_data: ['size'] }]) {
      const client = { signImage: async () => outcome };
      const reply = JSON.parse((await handleJacsMcpToolCall(client, 'jacs_sign_image', args)).content[0].text);
      expect(reply).to.include({ success: true, robust: true });
      expect(reply.unsigned_display_data).to.deep.equal(outcome.unsigned_display_data);
    }
  });
});
