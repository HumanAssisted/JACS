/**
 * The loader picks the native library for the running platform, and explains
 * what to do when its npm package is missing.
 *
 * Each case copies index.js into a scratch node_modules with stand-in packages,
 * so no case depends on the addon that was built on this machine.
 */

const { expect } = require('chai');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RELEASED = {
  'darwin-arm64': { platform: 'darwin', arch: 'arm64' },
  'darwin-x64': { platform: 'darwin', arch: 'x64' },
  'linux-arm64-gnu': { platform: 'linux', arch: 'arm64', glibc: '2.28' },
  'linux-x64-gnu': { platform: 'linux', arch: 'x64', glibc: '2.28' },
  'linux-x64-musl': { platform: 'linux', arch: 'x64' },
};

describe('native library loader', function () {
  let modules;

  beforeEach(function () {
    // Node reports real paths in errors; the macOS temporary folder is a link.
    modules = path.join(fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-loader-'))), 'node_modules');
    fs.mkdirSync(path.join(modules, '@hai.ai/jacs'), { recursive: true });
    fs.copyFileSync(path.join(__dirname, '../index.js'), path.join(modules, '@hai.ai/jacs/index.js'));
    writeManifest(Object.fromEntries(Object.keys(RELEASED).map((name) => [`@hai.ai/jacs-${name}`, '1.2.3'])));
  });

  afterEach(function () {
    fs.rmSync(path.dirname(modules), { recursive: true, force: true });
  });

  function writeManifest(optionalDependencies) {
    const manifest = { name: '@hai.ai/jacs', version: '1.2.3', main: 'index.js', optionalDependencies };
    fs.writeFileSync(path.join(modules, '@hai.ai/jacs/package.json'), JSON.stringify(manifest));
  }

  function installPlatformPackage(name, source = `exports.hashString = () => '${name}';`) {
    const folder = path.join(modules, `@hai.ai/jacs-${name}`);
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, 'package.json'), JSON.stringify({ main: 'library.js' }));
    fs.writeFileSync(path.join(folder, 'library.js'), source);
  }

  /** Load the copied index.js as if Node ran on the given machine. */
  function load({ platform, arch, glibc }) {
    const saved = ['platform', 'arch', 'report'].map((key) => [key, Object.getOwnPropertyDescriptor(process, key)]);
    const report = { getReport: () => ({ header: glibc ? { glibcVersionRuntime: glibc } : {} }) };
    for (const [key, value] of Object.entries({ platform, arch, report })) {
      Object.defineProperty(process, key, { value, configurable: true });
    }
    try {
      return require(path.join(modules, '@hai.ai/jacs'));
    } finally {
      for (const [key, descriptor] of saved) Object.defineProperty(process, key, descriptor);
    }
  }

  function loadError(machine) {
    try {
      load(machine);
    } catch (error) {
      return error;
    }
    throw new Error('expected the loader to fail');
  }

  for (const [name, machine] of Object.entries(RELEASED)) {
    it(`loads the ${name} package on that platform only`, function () {
      Object.keys(RELEASED).forEach((other) => installPlatformPackage(other));
      expect(load(machine).hashString()).to.equal(name);
    });

    it(`explains a missing ${name} package`, function () {
      Object.keys(RELEASED).filter((other) => other !== name).forEach((other) => installPlatformPackage(other));
      const error = loadError(machine);
      expect(error.code).to.equal('MODULE_NOT_FOUND');
      expect(error.message).to.include(`@hai.ai/jacs-${name} is not installed`)
        .and.include('--omit=optional')
        .and.include('npm install --include=optional');
      expect(error.cause.message).to.include(`@hai.ai/jacs-${name}`);
    });
  }

  it('prefers a locally built library over the installed package', function () {
    installPlatformPackage('linux-x64-gnu');
    const local = path.join(modules, '@hai.ai/jacs/jacs.linux-x64-gnu.node');
    fs.mkdirSync(local);
    fs.writeFileSync(path.join(local, 'index.js'), `exports.hashString = () => 'local build';`);
    expect(load(RELEASED['linux-x64-gnu']).hashString()).to.equal('local build');
  });

  it('lists the released platforms on a platform without a package', function () {
    for (const machine of [{ platform: 'win32', arch: 'x64' }, { platform: 'linux', arch: 'arm64' }]) {
      const { message } = loadError(machine);
      expect(message).to.match(/no native library for (win32-x64-msvc|linux-arm64-musl)\./);
      expect(message).to.include(Object.keys(RELEASED).join(', '));
    }
  });

  it('lists the bundled libraries of a package that holds all of them', function () {
    writeManifest(undefined);
    fs.writeFileSync(path.join(modules, '@hai.ai/jacs/jacs.linux-x64-gnu.node'), '');
    fs.writeFileSync(path.join(modules, '@hai.ai/jacs/jacs.darwin-arm64.node'), '');
    const { message } = loadError({ platform: 'win32', arch: 'x64' });
    expect(message).to.include('no native library for win32-x64-msvc. It has one for: darwin-arm64, linux-x64-gnu.');
  });

  it('points a source checkout to the build', function () {
    writeManifest(undefined);
    expect(loadError(RELEASED['darwin-arm64']).message).to.include('npm run build');
  });

  it('keeps the original error of an installed library that cannot load', function () {
    installPlatformPackage('linux-x64-gnu',
      `throw Object.assign(new Error("version 'GLIBC_2.38' not found (required by @hai.ai/jacs-linux-x64-gnu)"), { code: 'ERR_DLOPEN_FAILED' });`);
    const error = loadError(RELEASED['linux-x64-gnu']);
    expect(error.code).to.equal('ERR_DLOPEN_FAILED');
    expect(error.message).to.include('GLIBC_2.38');
  });
});
