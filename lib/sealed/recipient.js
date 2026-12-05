import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { exchange } from '../channel/client.js';
import { certificateFingerprint } from '../control/trust.js';
import { digest, exact, expect, MAX_BLOB, number, Rejected } from '../format.js';
import { parseCapsule, sha, unseal } from './capsule.js';
import { readLocal, saveNewFile } from './files.js';
import { openCollectionStore } from './recipient-store.js';

function verifyingDownload(value, id, key) {
  exact(value, ['delivery', 'envelopeDigest', 'capsule'], 'download');
  expect(value.delivery === id, 'wrong_delivery', 'Relay returned a different delivery', 409);
  const claimed = digest(value.envelopeDigest, 'envelopeDigest');
  expect(parseCapsule(value.capsule).digest === claimed, 'digest_mismatch', 'Download digest does not match');
  return unseal(value.capsule, key);
}

function existingOutput(path, expected) {
  if (!existsSync(path)) {
    return false;
  }
  expect(expected && sha(readLocal(path, MAX_BLOB)) === expected,
    'output_conflict', 'Existing output does not match the previously verified payload', 409);
  return true;
}

async function command(config, method, suffix = '', data = undefined) {
  const response = await exchange(config.address, config.tls, method,
    `/v1/deliveries/${config.delivery}${suffix}`, data);
  if (response.root !== undefined) {
    config.verifiedBy = response.root;
  }
  if (response.status !== 200) {
    throw new Rejected(response.status, response.value.error ?? 'receipt_failed',
      response.value.message ?? 'Relay collection command failed');
  }
  return response.value;
}

async function sendReceipt(config, state, collection) {
  const receipt = await command(config, 'POST', '/receipt', {
    lease: state.lease, outcome: 'accepted', envelopeDigest: state.capsule,
  });
  expect(receipt.lease === state.lease && receipt.delivery === state.delivery &&
    receipt.result === 'accepted' && receipt.envelopeDigest === state.capsule,
  'receipt_mismatch', 'Relay receipt does not match the locally verified result', 409);
  collection.confirm(state.lease, receipt);
  return receipt;
}

async function materialize(config, collection, state) {
  const claim = await command(config, 'POST', '/claim', { claim: state.lease });
  expect(claim.lease === state.lease && claim.delivery === state.delivery,
    'claim_mismatch', 'Relay claim does not match the local operation', 409);
  const download = await command(config, 'GET', '/content?lease=' + state.lease);
  const verified = verifyingDownload(download, config.delivery, config.openKey);
  const plaintext = sha(verified.bytes);
  collection.stage(state.lease, verified.digest, plaintext);
  if (!existingOutput(state.output, plaintext)) {
    try {
      saveNewFile(state.output, verified.bytes);
    } catch (error) {
      if (error.code !== 'EEXIST' || !existingOutput(state.output, plaintext)) {
        throw error;
      }
    }
  }
  return sendReceipt(config, collection.current(), collection);
}

function canRenew(error) {
  return error instanceof Rejected && error.code === 'lease_expired';
}

async function collectOnce(config, collection) {
  let state = collection.current();
  const materialized = existingOutput(state.output, state.plaintext);
  if (state.receipt) {
    expect(materialized, 'output_missing', 'Confirmed output file is missing', 409);
    return JSON.parse(state.receipt);
  }
  try {
    return await (materialized ? sendReceipt(config, state, collection) : materialize(config, collection, state));
  } catch (error) {
    if (!canRenew(error)) {
      throw error;
    }
    state = collection.replaceLease(state.lease);
  }
  if (state.receipt) {
    return JSON.parse(state.receipt);
  }
  return materialize(config, collection, state);
}

export async function collect(config) {
  const store = openCollectionStore(config.journal);
  try {
    const endpoint = new URL(config.address).origin;
    const operation = store.operation({
      endpoint,
      peer: certificateFingerprint(config.tls.cert),
      delivery: number(config.delivery, 'delivery', 1, Number.MAX_SAFE_INTEGER),
      output: resolve(config.out),
    });
    const receipt = await collectOnce(config, operation);
    return { output: operation.current().output, receipt,
      ...(config.verifiedBy === undefined ? {} : { verifiedBy: config.verifiedBy }) };
  } finally {
    store.close();
  }
}
