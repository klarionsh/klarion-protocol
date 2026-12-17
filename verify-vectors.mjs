import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.join(__dirname, 'vectors', 'conformance-vectors.json');

function hmacHex(secret, msg) {
  return crypto.createHmac('sha256', secret).update(msg, 'utf8').digest('hex');
}

function computeJa4h(method, headers) {
  let m = (method || 'ge').trim().toLowerCase().slice(0, 2);
  while (m.length < 2) m += 'x';
  let hasCookie = false;
  let hasReferer = false;
  let lang = '0000';
  const ordered = [];
  for (const [rawK, rawV] of headers) {
    const k = String(rawK || '').trim().toLowerCase();
    if (!k) continue;
    if (k === 'cookie') {
      hasCookie = true;
      continue;
    }
    if (k === 'referer') {
      hasReferer = true;
      continue;
    }
    if (k === 'accept-language') {
      const alpha = String(rawV || '').toLowerCase().replace(/[^a-z]+/g, '');
      if (alpha.length >= 2) {
        lang = alpha.slice(0, 4).padEnd(4, '0');
      }
    }
    ordered.push(k);
  }
  const cnt = String(Math.min(99, ordered.length)).padStart(2, '0');
  const hash = crypto.createHash('sha256').update(ordered.join(','), 'utf8').digest('hex').slice(0, 12);
  return `${m}11${hasCookie ? 'c' : 'n'}${hasReferer ? 'r' : 'n'}${cnt}${lang}_${hash}`;
}

const data = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

// 1. Verify HMAC request signing & v1 response MAC vectors
for (const v of data.signingVectors) {
  const reqSig = hmacHex(v.secret, `${v.timestampMs}\n${v.nonce}\n${v.rawRequestBody}`);
  assert.equal(reqSig, v.expectedRequestSignature, `request signature mismatch for ${v.name}`);

  const respMac = `v1=${hmacHex(
    v.secret,
    `klarion.guard/decision-response/v1\n${v.httpStatus}\n${v.timestampMs}\n${v.nonce}\n${reqSig}\n${v.rawResponseBody}`
  )}`;
  assert.equal(respMac, v.expectedResponseMac, `response MAC mismatch for ${v.name}`);
}

// 2. Verify JA4H vectors
for (const j of data.ja4hVectors) {
  const actual = computeJa4h(j.method, j.headers);
  assert.equal(actual, j.expectedJa4h, `JA4H mismatch for ${j.name}`);
}

console.log(
  `PASS: verified ${data.signingVectors.length} HMAC/response-MAC vectors and ${data.ja4hVectors.length} JA4H vectors`
);
