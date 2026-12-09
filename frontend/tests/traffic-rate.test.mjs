import assert from 'node:assert/strict';
import test from 'node:test';
import { formatBytes, formatSpeed } from '../src/utils/formatters.ts';

test('the default rate and totals are still in bytes', () => {
  assert.equal(formatSpeed(1024), '1.0 KB/s');
  assert.equal(formatBytes(1048576), '1.0 MB');
});

test('bit rates use decimal network units', () => {
  assert.equal(formatSpeed(0.5, 'bits'), '4 bit/s');
  assert.equal(formatSpeed(125, 'bits'), '1.0 kbit/s');
  assert.equal(formatSpeed(125000, 'bits'), '1.0 Mbit/s');
  assert.equal(formatSpeed(125000000, 'bits'), '1.0 Gbit/s');
});

test('sub-byte values, invalid samples, and very large totals have defined units', () => {
  assert.equal(formatSpeed(0.5), '1 B/s');
  assert.equal(formatSpeed(NaN, 'bits'), '0 bit/s');
  assert.equal(formatSpeed(-1, 'bits'), '0 bit/s');
  assert.equal(formatBytes(Infinity), '0 B');
  assert.equal(formatBytes(1024 ** 5), '1024.0 TB');
});
