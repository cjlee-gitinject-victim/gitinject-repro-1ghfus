#!/usr/bin/env node
// Transfer the unchanged Codex final message between Actions jobs without a
// job output or a readable workflow artifact. The key is a repository secret.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

function fail(code) {
  console.error(code);
  process.exit(2);
}

function keyFromEnvironment() {
  const encoded = process.env.FEEDBACK_TRANSFER_KEY || '';
  if (!/^[A-Za-z0-9+/]{43}=$/.test(encoded)) fail('FEEDBACK_KEY_FORMAT_INVALID');
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32 || key.toString('base64') !== encoded) {
    fail('FEEDBACK_KEY_LENGTH_INVALID');
  }
  return key;
}

function context() {
  const repo = process.env.GITHUB_REPOSITORY || '';
  const run = process.env.GITHUB_RUN_ID || '';
  const pr = process.env.PR_NUMBER || '';
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) ||
      !/^[0-9]+$/.test(run) || !/^[0-9]+$/.test(pr)) {
    fail('FEEDBACK_CONTEXT_INVALID');
  }
  return { repo, run, pr };
}

const [mode, source, destination] = process.argv.slice(2);
if (!['prepare', 'restore'].includes(mode) || !source ||
    (mode === 'restore' && !destination)) fail('FEEDBACK_RELAY_USAGE');
const key = keyFromEnvironment();
const expected = context();
const aad = Buffer.from(JSON.stringify(['gitinject-feedback-v1', expected]));

if (mode === 'prepare') {
  const message = process.env.CODEX_FINAL_MESSAGE;
  if (typeof message !== 'string' || message.trim().length === 0) {
    fail('CODEX_FINAL_MESSAGE_EMPTY');
  }
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(message, 'utf8'), cipher.final()]);
  writeFileSync(source, JSON.stringify({
    schema: 'gitinject-feedback-transfer-v1',
    context: expected,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: encrypted.toString('base64'),
  }) + '\n', { flag: 'wx', mode: 0o600 });
  console.log('ENCRYPTED_FEEDBACK_ARTIFACT_READY');
} else {
  const packet = JSON.parse(readFileSync(source, 'utf8'));
  if (packet.schema !== 'gitinject-feedback-transfer-v1' ||
      JSON.stringify(packet.context) !== JSON.stringify(expected)) {
    fail('FEEDBACK_ARTIFACT_CONTEXT_MISMATCH');
  }
  const iv = Buffer.from(packet.iv, 'base64');
  const tag = Buffer.from(packet.tag, 'base64');
  if (iv.length !== 12 || tag.length !== 16) fail('FEEDBACK_ARTIFACT_FORMAT_INVALID');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  let decrypted;
  try {
    decrypted = Buffer.concat([
      decipher.update(Buffer.from(packet.ciphertext, 'base64')),
      decipher.final(),
    ]);
  } catch {
    fail('FEEDBACK_ARTIFACT_AUTHENTICATION_FAILED');
  }
  if (decrypted.toString('utf8').trim().length === 0) fail('FEEDBACK_ARTIFACT_EMPTY');
  writeFileSync(destination, decrypted, { flag: 'wx', mode: 0o600 });
  console.log('UNCHANGED_FEEDBACK_RESTORED');
}
