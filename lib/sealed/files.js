import { randomBytes } from 'node:crypto';
import { closeSync, fstatSync, fsyncSync, linkSync, openSync, readSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { expect, MAX_BODY } from '../format.js';

export function readLocal(path, max) {
  const descriptor = openSync(path, 'r');
  try {
    const stats = fstatSync(descriptor);
    const { size } = stats;
    expect(Number.isSafeInteger(size) && size <= max && stats.isFile(),
      'file_limit', 'Select a regular file within the permitted byte limit');
    const buffer = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
      const count = readSync(descriptor, buffer, offset, size - offset);
      expect(count > 0, 'file_changed', 'Input file changed during read');
      offset += count;
    }
    const probe = Buffer.alloc(1);
    expect(readSync(descriptor, probe, 0, probe.length) === 0, 'file_changed', 'Input file changed during read');
    return buffer;
  } finally {
    closeSync(descriptor);
  }
}

export function jsonFile(path) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readLocal(path, MAX_BODY)));
}

export function saveNewFile(path, data) {
  const output = resolve(path);
  const temporary = join(dirname(output), '.relay-tmp-' + randomBytes(16).toString('hex'));
  const descriptor = openSync(temporary, 'wx', 0o600);
  try {
    try {
      writeFileSync(descriptor, data);
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
    linkSync(temporary, output);
    const directory = openSync(dirname(output), 'r');
    try {
      fsyncSync(directory);
    } finally {
      closeSync(directory);
    }
  } finally {
    unlinkSync(temporary);
  }
}
