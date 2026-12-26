/**
 * The loader picks the native library for the running platform, and explains
 * what to do when its npm package is missing.
 *
 * Each case copies the loader into a scratch node_modules with stand-in packages
 * and replaces what it reads about the machine, so no case depends on this
 * machine or on the addon that was built here.
 */

const { expect } = require('chai');
const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RELEASED = {
  'darwin-arm64': { platform: 'darwin', arch: 'arm64' },
  'darwin-x64': { platform: 'darwin', arch: 'x64' },
  'linux-arm64-gnu': { platform: 'linux', arch: 'arm64', glibc: '2.28' },
  'linux-arm64-musl': { platform: 'linux', arch: 'arm64', musl: true },
  'linux-x64-gnu': { platform: 'linux', arch: 'x64', glibc: '2.28' },
  'linux-x64-musl': { platform: 'linux', arch: 'x64', musl: true },
};
// What a dynamically linked Linux program names near its start.
const INTERPRETERS = { glibc: '\x7fELF\0/lib64/ld-linux-x86-64.so.2\0', musl: '\x7fELF\0/lib/ld-musl-x86_64.so.1\0' };

describe('native library loader', function () {
  let modules;

  beforeEach(function () {
    // Node reports real paths in errors; the macOS temporary folder is a link.
    modules = path.join(fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'jacs-loader-'))), 'node_modules');
    fs.mkdirSync(path.join(modules, '@hai.ai/jacs/scripts'), { recursive: true });
    for (const file of ['index.js', 'scripts/linux-libc.js']) {
      fs.copyFileSync(path.join(__dirname, '..', file), path.join(modules, '@hai.ai/jacs', file));
    }
    writeManifest(Object.fromEntries(Object.keys(RELEASED).map((name) => [`@hai.ai/jacs-${name}`, '1.2.3'])));
  });

  afterEach(function () {
    fs.rmSync(path.dirname(modules), { recursive: true, force: true });
  });

  function writeManifest(optionalDependencies, name = '@hai.ai/jacs') {
    const manifest = { name, version: '1.2.3', main: 'index.js', optionalDependencies };
    fs.writeFileSync(path.join(modules, '@hai.ai/jacs/package.json'), JSON.stringify(manifest));
  }

  function installPlatformPackage(name, source = `exports.hashString = () => '${name}';`, version = '1.2.3') {
    const folder = path.join(modules, `@hai.ai/jacs-${name}`);
    fs.mkdirSync(folder);
    fs.writeFileSync(
      path.join(folder, 'package.json'),
      JSON.stringify({ name: `@hai.ai/jacs-${name}`, version, main: 'library.js' }),
    );
    fs.writeFileSync(path.join(folder, 'library.js'), source);
  }

  /**
   * Load the copied index.js as if Node ran on the given machine. `files` holds
   * the system files that say something about its C library; `report` replaces
   * Node's process report.
   */
  function load({ platform, arch, glibc, musl, files = {}, ...machine }) {
    const report = 'report' in machine ? machine.report : {
      getReport: () => ({
        header: glibc ? { glibcVersionRuntime: glibc } : {},
        sharedObjects: musl ? ['/usr/local/bin/node', '/lib/ld-musl-x86_64.so.1'] : [],
      }),
    };
    const saved = ['platform', 'arch', 'report'].map((key) => [key, Object.getOwnPropertyDescriptor(process, key)]);
    for (const [key, value] of Object.entries({ platform, arch, report })) {
      Object.defineProperty(process, key, { value, configurable: true });
    }
    const system = fs.mkdtempSync(path.join(path.dirname(modules), 'system-'));
    const { openSync } = fs;
    fs.openSync = (file, ...options) => {
      if (!/^\/(proc|etc|usr)\//.test(file)) return openSync(file, ...options);
      const copy = path.join(system, path.basename(file));
      if (file in files) fs.writeFileSync(copy, files[file]);
      return openSync(copy, ...options);
    };
    const { execSync } = childProcess;
    childProcess.execSync = () => { throw new Error('the loader must not start a program'); };
    try {
      Object.keys(require.cache).filter((file) => file.startsWith(modules)).forEach((file) => delete require.cache[file]);
      return require(path.join(modules, '@hai.ai/jacs'));
    } finally {
      fs.openSync = openSync;
      childProcess.execSync = execSync;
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
      expect(error.message).to.include(`@hai.ai/jacs-${name} is not installed`).and.include('--omit=optional');
      const { platform, arch, glibc } = machine;
      const libc = platform === 'linux' ? ` --libc=${glibc ? 'glibc' : 'musl'}` : '';
      const commands = error.message.split('\n').filter((line) => line.startsWith('  '));
      expect(commands).to.deep.equal([
        `  npm install --no-save @hai.ai/jacs-${name}@1.2.3`,
        `  npm ci --os=${platform} --cpu=${arch}${libc}`,
      ]);
      expect(error.cause.message).to.include(`@hai.ai/jacs-${name}`);
    });
  }

  // Electron and other embedded runtimes can lack a usable process report, and a
  // small container has no `which` and sometimes no `ldd`.
  const REPORTS = {
    'no process report': undefined,
    'a process report that fails': { getReport: () => { throw new Error('disabled'); } },
    'an empty process report': { getReport: () => ({}) },
    'a process report without the C library': { getReport: () => ({ header: {}, sharedObjects: [] }) },
  };
  for (const [name, report] of Object.entries(REPORTS)) {
    it(`finds the C library with ${name}`, function () {
      Object.keys(RELEASED).forEach((other) => installPlatformPackage(other));
      const expected = [
        [{ '/proc/self/exe': INTERPRETERS.glibc, '/etc/alpine-release': '3.22.0' }, 'linux-x64-gnu'],
        [{ '/proc/self/exe': INTERPRETERS.musl, '/usr/bin/ldd': 'GNU libc' }, 'linux-x64-musl'],
        [{ '/etc/alpine-release': '3.22.0' }, 'linux-x64-musl'],
        [{ '/usr/bin/ldd': '# This file is part of the GNU C Library. (GNU libc)' }, 'linux-x64-gnu'],
        [{ '/usr/bin/ldd': 'exec /lib/ld-musl-x86_64.so.1 --list' }, 'linux-x64-musl'],
        [{}, 'linux-x64-gnu'],
      ];
      for (const [files, library] of expected) {
        const loaded = load({ platform: 'linux', arch: 'x64', report, files });
        expect(loaded.hashString(), JSON.stringify(files)).to.equal(library);
      }
    });
  }

  it('believes the running Node, not the distribution', function () {
    Object.keys(RELEASED).forEach((other) => installPlatformPackage(other));
    const machine = { ...RELEASED['linux-x64-gnu'], files: { '/etc/alpine-release': '3.22.0' } };
    expect(load(machine).hashString()).to.equal('linux-x64-gnu');
  });

  it('prefers a locally built library over the installed package', function () {
    installPlatformPackage('linux-x64-gnu');
    const local = path.join(modules, '@hai.ai/jacs/jacs.linux-x64-gnu.node');
    fs.mkdirSync(local);
    fs.writeFileSync(path.join(local, 'index.js'), `exports.hashString = () => 'local build';`);
    expect(load(RELEASED['linux-x64-gnu']).hashString()).to.equal('local build');
  });

  it('lists the released platforms on a platform without a package', function () {
    writeManifest({ '@hai.ai/jacs-darwin-x64': '1.2.3', '@hai.ai/jacs-linux-x64-gnu': '1.2.3', other: '1.0.0' });
    for (const machine of [{ platform: 'win32', arch: 'x64' }, RELEASED['linux-arm64-musl']]) {
      const { message } = loadError(machine);
      expect(message).to.match(/no native library for (win32-x64-msvc|linux-arm64-musl)\./);
      expect(message).to.include('It has one for: darwin-x64, linux-x64-gnu.');
    }
  });

  it('reads no manifest but its own', function () {
    // A bundler can put the loader next to the package.json of an application.
    writeManifest({ '@hai.ai/jacs-linux-x64-gnu': '9.9.9' }, 'my-app');
    const { message } = loadError(RELEASED['linux-x64-gnu']);
    expect(message).to.include('found no native library for linux-x64-gnu').and.not.include('9.9.9');
  });

  it('asks for no package that npm does not have on macOS', function () {
    ['darwin-universal', 'darwin-arm64'].forEach((name) => installPlatformPackage(name));
    expect(load(RELEASED['darwin-arm64']).hashString()).to.equal('darwin-arm64');
  });

  it('prefers a universal macOS library that was built here', function () {
    installPlatformPackage('darwin-arm64');
    const local = path.join(modules, '@hai.ai/jacs/jacs.darwin-universal.node');
    fs.mkdirSync(local);
    fs.writeFileSync(path.join(local, 'index.js'), `exports.hashString = () => 'universal';`);
    expect(load(RELEASED['darwin-arm64']).hashString()).to.equal('universal');
    fs.writeFileSync(path.join(local, 'index.js'), `throw new Error('built for something else');`);
    expect(load(RELEASED['darwin-arm64']).hashString()).to.equal('darwin-arm64');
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

  it('refuses an omitted optional arm64 musl package even when a hoisted copy exists', function () {
    const withoutArm64Musl = Object.fromEntries(
      Object.keys(RELEASED)
        .filter((name) => name !== 'linux-arm64-musl')
        .map((name) => [`@hai.ai/jacs-${name}`, '1.2.3']),
    );
    writeManifest(withoutArm64Musl);
    installPlatformPackage('linux-arm64-musl', `exports.hashString = () => 'older-hoisted';`);
    const error = loadError(RELEASED['linux-arm64-musl']);
    expect(error.code).to.equal('MODULE_NOT_FOUND');
    expect(error.message).to.include('no native library for linux-arm64-musl');
  });

  it('refuses a declared platform package whose installed version does not match', function () {
    writeManifest(Object.fromEntries(
      Object.keys(RELEASED).map((name) => [`@hai.ai/jacs-${name}`, '1.2.3']),
    ));
    const dir = path.join(modules, '@hai.ai/jacs-darwin-arm64');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: '@hai.ai/jacs-darwin-arm64', version: '0.16.0', main: 'index.js' }),
    );
    fs.writeFileSync(path.join(dir, 'index.js'), `exports.hashString = () => 'stale-version';`);
    const error = loadError(RELEASED['darwin-arm64']);
    expect(error.message).to.include('Incompatible platform package');
    expect(error.message).to.include('1.2.3');
    expect(error.message).to.include('0.16.0');
  });

  it('detects musl from partial process reports without header and libc.musl-aarch64.so.1', function () {
    Object.keys(RELEASED).forEach((other) => installPlatformPackage(other));
    const loaded = load({
      platform: 'linux',
      arch: 'arm64',
      report: { getReport: () => ({ sharedObjects: ['/lib/libc.musl-aarch64.so.1'] }) },
      files: {},
    });
    expect(loaded.hashString()).to.equal('linux-arm64-musl');
  });

  it('does not throw when closing a probed system file fails', function () {
    Object.keys(RELEASED).forEach((other) => installPlatformPackage(other));
    const { closeSync } = fs;
    let closedOnce = false;
    fs.closeSync = (fd) => {
      if (!closedOnce) {
        closedOnce = true;
        closeSync(fd);
        throw new Error('simulated EIO on close');
      }
      return closeSync(fd);
    };
    try {
      const loaded = load({
        platform: 'linux',
        arch: 'x64',
        report: undefined,
        files: { '/proc/self/exe': INTERPRETERS.musl },
      });
      expect(loaded.hashString()).to.equal('linux-x64-musl');
    } finally {
      fs.closeSync = closeSync;
    }
  });
});
