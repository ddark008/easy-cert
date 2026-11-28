import { BitString, Integer, OctetString, Sequence, Set as Asn1Set, Utf8String } from 'asn1js';
import {
  Attribute, AttributeTypeAndValue, AuthenticatedSafe, BasicConstraints,
  CertBag, Certificate, Extension, ExtKeyUsage, PFX, PKCS8ShroudedKeyBag,
  PrivateKeyInfo, RelativeDistinguishedNames, SafeBag, SafeContents, Time,
} from 'pkijs';

const identityAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
const clientAuthOid = '1.3.6.1.5.5.7.3.2';
const pkcs12Iterations = 2048;

function isSubjectValue(value) {
  return Boolean(value && value.length <= 64 && !/[\p{Cc}\p{Bidi_Control}]/u.test(value));
}

function subjectValue(input) {
  const value = input.trim();
  // The blank Braille pattern is classified as a symbol.
  const hasVisibleCharacter = /(?![\p{Default_Ignorable_Code_Point}\u2800])[\p{L}\p{N}\p{P}\p{S}]/u.test(value);
  if (!isSubjectValue(value) || !hasVisibleCharacter) {
    throw new RangeError('Имя и название устройства должны содержать от 1 до 64 видимых символов.');
  }
  return value;
}

function subjectField(oid, value) {
  return new AttributeTypeAndValue({ type: oid, value: new Utf8String({ value }) });
}

function shorten(value, limit) {
  const characters = [...value];
  return characters.length <= limit ? value : characters.slice(0, limit - 1).join('') + '…';
}

export function resolveServerName(input) {
  const name = shorten(input?.trim() ?? '', 32);
  return isSubjectValue(name) ? name : 'EasyCert';
}

function certificateLabel(server, name, device) {
  const prefix = server + ' — ';
  const separator = ' · ';
  const available = 64 - [...prefix].length - separator.length;
  const nameLimit = Math.max(Math.floor(available / 2), available - [...device].length);
  const displayName = shorten(name, nameLimit);
  const displayDevice = shorten(device, available - [...displayName].length);
  return prefix + displayName + separator + displayDevice;
}

function certificateTime(date) {
  const year = date.getUTCFullYear();
  return new Time({ type: year >= 1950 && year < 2050 ? 0 : 1, value: date });
}

function extension(extnID, value, critical = false) {
  return new Extension({ extnID, critical, extnValue: value.toBER(false) });
}

export async function generateIdentity({ server, name, device, now = new Date() }) {
  const personName = subjectValue(name);
  const deviceName = subjectValue(device);
  const label = certificateLabel(resolveServerName(server), personName, deviceName);
  const attributes = [
    subjectField('2.5.4.3', label),
    subjectField('2.5.4.41', personName),
    subjectField('2.5.4.11', deviceName),
  ];
  // PKIjs writes a bare typesAndValues array as a single RDN.
  const distinguishedName = RelativeDistinguishedNames.fromBER(new Sequence({
    value: attributes.map(attribute => new Asn1Set({ value: [attribute.toSchema()] })),
  }).toBER(false));
  const issuedAt = new Date(now);
  issuedAt.setUTCMilliseconds(0);
  const expiresAt = new Date(issuedAt);
  expiresAt.setUTCFullYear(issuedAt.getUTCFullYear() + 5);
  if (expiresAt.getUTCMonth() !== issuedAt.getUTCMonth()) {
    expiresAt.setUTCDate(0);
  }

  const serial = crypto.getRandomValues(new Uint8Array(16));
  serial[0] = (serial[0] & 0x7f) || 1;
  const keyPair = await crypto.subtle.generateKey(identityAlgorithm, true, ['sign', 'verify']);
  const certificate = new Certificate({
    version: 2,
    serialNumber: new Integer({ valueHex: serial.buffer }),
    notBefore: certificateTime(issuedAt),
    notAfter: certificateTime(expiresAt),
    issuer: distinguishedName,
    subject: distinguishedName,
    extensions: [
      extension('2.5.29.19', new BasicConstraints({ cA: false }).toSchema(), true),
      extension('2.5.29.15', new BitString({
        valueHex: Uint8Array.of(0x80).buffer,
        unusedBits: 7,
      }), true),
      extension('2.5.29.37', new ExtKeyUsage({ keyPurposes: [clientAuthOid] }).toSchema()),
    ],
  });
  await certificate.subjectPublicKeyInfo.importKey(keyPair.publicKey);
  await certificate.sign(keyPair.privateKey, 'SHA-256');

  const der = certificate.toSchema().toBER(false);
  const digest = await crypto.subtle.digest('SHA-256', der);
  const fingerprint = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0'))
    .join(':').toUpperCase();
  const password = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0'))
    .join('');
  const pkcs12 = await packageIdentity(certificate, keyPair.privateKey, digest, password);
  const base64 = btoa(String.fromCharCode(...new Uint8Array(der)));
  const lines = base64.match(/.{1,64}/g);
  const pem = ['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----', ''].join('\n');
  return { pkcs12, pem, fingerprint, password, label };
}

async function packageIdentity(certificate, key, digest, password) {
  const passwordBytes = new TextEncoder().encode(password).buffer;
  const privateKey = await crypto.subtle.exportKey('pkcs8', key);
  const encryptedKey = new PKCS8ShroudedKeyBag({ parsedValue: PrivateKeyInfo.fromBER(privateKey) });
  await encryptedKey.makeInternalValues({
    password: passwordBytes,
    contentEncryptionAlgorithm: { name: 'AES-CBC', length: 256 },
    hmacHashAlgorithm: 'SHA-256',
    iterationCount: pkcs12Iterations,
  });

  // PKCS#12 importers use localKeyId to associate the certificate with its private key.
  const attributes = [new Attribute({
    type: '1.2.840.113549.1.9.21',
    values: [new OctetString({ valueHex: digest })],
  })];
  const bags = [
    new SafeBag({
      bagId: '1.2.840.113549.1.12.10.1.3',
      bagValue: new CertBag({ parsedValue: certificate }),
      bagAttributes: attributes,
    }),
    new SafeBag({
      bagId: '1.2.840.113549.1.12.10.1.2',
      bagValue: encryptedKey,
      bagAttributes: attributes,
    }),
  ];
  const authenticatedSafe = new AuthenticatedSafe({
    parsedValue: { safeContents: bags.map(bag => ({
      privacyMode: 0,
      value: new SafeContents({ safeBags: [bag] }),
    })) },
  });
  await authenticatedSafe.makeInternalValues({ safeContents: [{}, {}] });
  const container = new PFX({ parsedValue: { integrityMode: 0, authenticatedSafe } });
  await container.makeInternalValues({
    password: passwordBytes,
    iterations: pkcs12Iterations,
    pbkdf2HashAlgorithm: { name: 'SHA-256' },
    hmacHashAlgorithm: 'SHA-256',
  });
  return new Uint8Array(container.toSchema().toBER(false));
}
