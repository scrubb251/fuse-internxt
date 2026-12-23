// Reference implementation: code copied from internxt/cli (src/services/crypto.service.ts)
// and internxt/inxt-js (src/lib/utils/crypto/crypto.ts). Reads a JSON request on stdin and prints
// the results; tests/test_crypto_crosscheck.py compares them with the Python implementation.
const crypto = require('crypto');
const { mnemonicToSeed } = require('bip39');

function getKeyAndIvFrom(secret, salt) {
  const password = Buffer.concat([Buffer.from(secret, 'utf8'), salt]);
  const h = [];
  let d = password;
  for (let i = 0; i < 3; i++) { h[i] = crypto.createHash('md5').update(d).digest(); d = Buffer.concat([h[i], password]); }
  return { key: Buffer.concat([h[0], h[1]]), iv: h[2] };
}
function enc(text, secret, salt) {
  const { key, iv } = getKeyAndIvFrom(secret, salt);
  const c = crypto.createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([Buffer.from('Salted__'), salt, c.update(text, 'utf8'), c.final()]).toString('hex');
}
function dec(hex, secret) {
  const b = Buffer.from(hex, 'hex');
  const { key, iv } = getKeyAndIvFrom(secret, b.subarray(8, 16));
  const d = crypto.createDecipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([d.update(b.subarray(16)), d.final()]).toString('utf8');
}
function det(k, d) { return crypto.createHash('sha512').update(k).update(d).digest(); }

(async () => {
  const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
  const seed = await mnemonicToSeed(inp.mnemonic);
  const bk = det(seed, Buffer.from(inp.bucket, 'hex'));
  const index = Buffer.from(inp.index, 'hex');
  const key = det(bk.subarray(0, 32), index).subarray(0, 32);
  const iv = index.subarray(0, 16);
  const c = crypto.createCipheriv('aes-256-ctr', key, iv);
  const ct = Buffer.concat([c.update(Buffer.from(inp.plain, 'hex')), c.final()]);
  const hash = crypto.createHash('ripemd160').update(crypto.createHash('sha256').update(ct).digest()).digest('hex');
  const pbk = crypto.pbkdf2Sync(inp.password, Buffer.from(inp.salt, 'hex'), 10000, 32, 'sha1').toString('hex');
  console.log(JSON.stringify({
    enc: enc(inp.text, '6KYQBP847D4ATSFA', Buffer.from(inp.cbcsalt, 'hex')),
    dec: dec(inp.pyenc, inp.secret),
    key: key.toString('hex'), ct: ct.toString('hex'), hash, pbk,
  }));
})();
