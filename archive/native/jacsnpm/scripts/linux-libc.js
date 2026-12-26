'use strict';

const fs = require('fs');

/** Return the first 64 KiB of a file as text, or '' if it cannot be read. */
function startOf(file) {
  let descriptor;
  try {
    descriptor = fs.openSync(file, 'r');
    const buffer = Buffer.alloc(64 * 1024);
    return buffer.toString('latin1', 0, fs.readSync(descriptor, buffer, 0, buffer.length, 0));
  } catch (_) {
    return '';
  } finally {
    if (descriptor !== undefined) {
      try {
        fs.closeSync(descriptor);
      } catch (_) {}
    }
  }
}

/**
 * Return the C library of the running Linux process: 'glibc', 'musl' or 'unknown'.
 *
 * index.js calls this whenever @hai.ai/jacs loads, also in Electron and in
 * containers without a shell. So it never throws and starts no other program.
 */
function linuxLibc() {
  try {
    const report = process.report && typeof process.report.getReport === 'function'
      ? process.report.getReport()
      : null;
    if (report && report.header && report.header.glibcVersionRuntime) return 'glibc';
    if (
      report
      && Array.isArray(report.sharedObjects)
      && report.sharedObjects.some((entry) => /(?:^|[/\\])(?:ld-|libc\.)?musl[^/\\]*\.so/i.test(entry))
    ) {
      return 'musl';
    }
  } catch (_) {
    // An embedding runtime can disable or shorten process reports.
  }
  // The start of a program names the dynamic loader that it runs with.
  const [, loader] = /\/ld-(musl|linux)-/.exec(startOf('/proc/self/exe')) || [];
  if (loader) return loader === 'musl' ? 'musl' : 'glibc';
  if (startOf('/etc/alpine-release')) return 'musl';
  const ldd = startOf('/usr/bin/ldd');
  if (/musl/i.test(ldd)) return 'musl';
  if (/glibc|gnu libc/i.test(ldd)) return 'glibc';
  return 'unknown';
}

module.exports = { linuxLibc };
