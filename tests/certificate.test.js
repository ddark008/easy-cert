import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { test } from 'node:test';
import { generateIdentity } from '../src/certificate.js';

function readPkcs12(identity, password, ...options) {
  return spawnSync('openssl', ['pkcs12', '-passin', 'env:MTLS_TEST_PASSWORD', ...options], {
    input: identity.pkcs12,
    encoding: 'utf8',
    env: { ...process.env, MTLS_TEST_PASSWORD: password },
  });
}

test('issues a five-year P-256 identity and a protected PKCS#12 with the same certificate', async () => {
  const identity = await generateIdentity({
    name: 'Пользователь',
    device: 'Телефон',
    now: new Date('2024-02-29T12:00:00Z'),
  });
  const certificate = new X509Certificate(identity.pem);

  assert.equal(identity.label, 'EasyCert — Пользователь · Телефон');
  assert.equal(certificate.toLegacyObject().subject.CN, identity.label);
  assert.equal(certificate.toLegacyObject().subject.name, 'Пользователь');
  assert.equal(certificate.toLegacyObject().subject.OU, 'Телефон');
  assert.equal(certificate.publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
  assert.equal(certificate.ca, false);
  assert.deepEqual(certificate.keyUsage, ['1.3.6.1.5.5.7.3.2']);
  assert.equal(certificate.verify(certificate.publicKey), true);
  assert.equal(certificate.validFromDate.toISOString(), '2024-02-29T12:00:00.000Z');
  assert.equal(certificate.validToDate.toISOString(), '2029-02-28T12:00:00.000Z');
  assert.equal(identity.fingerprint, certificate.fingerprint256);

  const certificates = readPkcs12(identity, identity.password, '-nokeys');
  assert.ifError(certificates.error);
  assert.equal(certificates.status, 0, certificates.stderr);
  assert.deepEqual(
    new X509Certificate(certificates.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0]).raw,
    certificate.raw,
  );

  const keys = readPkcs12(identity, identity.password, '-nocerts', '-noenc');
  assert.equal(keys.status, 0, keys.stderr);
  assert.equal(certificate.checkPrivateKey(createPrivateKey(keys.stdout)), true);
  assert.notEqual(readPkcs12(identity, 'invalid-password', '-noout').status, 0);
});

test('a repeat issuance for the same user and device produces independent keys and passwords', async () => {
  const subject = { name: 'Пользователь', device: 'Телефон' };
  const first = await generateIdentity(subject);
  const second = await generateIdentity(subject);

  const publicKey = (identity) => new X509Certificate(identity.pem).publicKey.export({
    format: 'der', type: 'spki',
  });

  assert.notDeepEqual(publicKey(first), publicKey(second));
  assert.notEqual(first.fingerprint, second.fingerprint);
  assert.notEqual(first.password, second.password);
  assert.match(first.password, /^[A-Za-z0-9_-]{22,}$/);
});

test('requires a visible character in both the person and device names', async () => {
  for (const blank of ['\u200B', '\uFE0F', '\u3164', '\u2800']) {
    await assert.rejects(generateIdentity({ name: blank, device: 'Телефон' }), RangeError);
    await assert.rejects(generateIdentity({ name: 'Пользователь', device: blank }), RangeError);
  }
});

test('long metadata remains complete while the display name fits in the common name', async () => {
  const name = 'Я'.repeat(64);
  const device = '📱'.repeat(32);
  const identity = await generateIdentity({ name, device });
  const { subject } = new X509Certificate(identity.pem).toLegacyObject();

  assert.equal(subject.name, name);
  assert.equal(subject.OU, device);
  assert.equal(subject.CN, identity.label);
  assert.match(identity.label, /^EasyCert — Я+… · 📱+…$/u);
  assert.equal([...identity.label].length, 64);
});

test('the server label is included in the signed certificate name', async () => {
  const identity = await generateIdentity({
    server: '  DemoServer  ',
    name: 'Пользователь',
    device: 'Ноутбук',
  });
  const { subject } = new X509Certificate(identity.pem).toLegacyObject();

  assert.equal(subject.CN, 'DemoServer — Пользователь · Ноутбук');
  assert.equal(identity.label, subject.CN);
});

test('an unusable server label falls back to the usual name', async () => {
  const identity = await generateIdentity({
    server: 'Test\u202e',
    name: 'Пользователь',
    device: 'Ноутбук',
  });

  assert.equal(identity.label, 'EasyCert — Пользователь · Ноутбук');
});

test('a long server label is shortened to leave room for the person and device', async () => {
  const identity = await generateIdentity({
    server: 'С'.repeat(70),
    name: 'Пользователь',
    device: 'Ноутбук',
  });

  assert.equal(identity.label, 'С'.repeat(31) + '… — Пользователь · Ноутбук');
});
