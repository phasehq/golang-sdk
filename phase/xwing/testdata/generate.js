// Makes xwing_libsodium_vectors.json: X-Wing values computed by libsodium,
// the library the Console's browser code uses, for the Go tests to match.
//
//   node generate.js <path to the libsodium-wrappers-sumo package> > xwing_libsodium_vectors.json
//
// It first checks that libsodium itself reproduces the specification's test
// vectors (xwing_spec_vectors.json) and the values in libsodium's own C test
// suite (test/default/kem_xwing.c and kem_xwing.exp), and stops if it does not.
// Every input is fixed, so the output is the same on each run.
const fs = require('fs')
const path = require('path')
const packagePath = path.resolve(process.argv[2] || 'libsodium-wrappers-sumo')
const s = require(packagePath)
const hex = (b) => s.to_hex(b)
const unhex = (h) => s.from_hex(h)
const b64 = (b) => s.to_base64(b, s.base64_variants.ORIGINAL)
const decapsulate = (ct, sk) => {
  try {
    return hex(s.crypto_kem_xwing_dec(ct, sk))
  } catch (e) {
    return 'rejected'
  }
}

;(async () => {
  await s.ready
  const out = {
    source: 'libsodium ' + s.sodium_version_string() + ' (libsodium-wrappers-sumo ' + require(path.join(packagePath, 'package.json')).version + '). Made by generate.js.',
  }

  // The specification's vectors: libsodium must reproduce them.
  const spec = JSON.parse(fs.readFileSync(path.join(__dirname, 'xwing_spec_vectors.json'), 'utf8')).vectors
  spec.forEach((v, i) => {
    const pair = s.crypto_kem_xwing_seed_keypair(unhex(v.seed))
    const made = s.crypto_kem_xwing_enc_deterministic(pair.publicKey, unhex(v.eseed))
    if (hex(pair.publicKey) !== v.pk || hex(made.ciphertext) !== v.ct || hex(made.sharedSecret) !== v.ss || decapsulate(unhex(v.ct), pair.privateKey) !== v.ss)
      throw new Error('libsodium does not reproduce specification vector ' + i)
  })

  // libsodium's own test suite. The prefixes and secrets are copied from its files.
  const suite = [
    { name: 'IETF KAT vector 0', seed: '00'.repeat(32), eseed: '64'.repeat(64), pkPrefix: '3d209f716752f6408e7f89bceef97ac388530045377927644ef046c0a7cae978', ctPrefix: 'd81018a94f8078e02105beaa814e003390befa4589bb614f7739', ss: 'e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a' },
    { name: 'IETF KAT vector 1', seed: '01'.repeat(32), eseed: '65'.repeat(64), pkPrefix: 'ec7b50cddc8360f98b189bac73d395ef947b37d8453886a253269f7b18b9eb78', ctPrefix: '600ecf4026683898d0e339eeea9ebd437a4a802952bf32bfa326', ss: '750300db25bff9620e893c2c6fcab9bf04d7f2e543b5b39420485626fa274908' },
    { name: 'IETF KAT vector 2', seed: '02'.repeat(32), eseed: '66'.repeat(64), pkPrefix: '08118d8819772292c976ec971ee3039195800c823544484595cc63450b9db941', ctPrefix: '413c55d5710bae6376761dada807daffd4dc45f9f70d825e0d46', ss: '87292f18b2e7af74bb8839ddee15e832d2f4bfac14dc84f824906d951436aafa' },
    { name: 'tv_kem_xwing', seed: hex(Uint8Array.from({ length: 32 }, (_, i) => i)), eseed: hex(Uint8Array.from({ length: 64 }, (_, i) => i + 64)), pkPrefix: '6f54098a0a0e641146614b6960ba60d8603d62f447f9ab499b47bd6906cc40b0', ctPrefix: '332c248ecac774a5b9e28b7018565b7e07b57733b8e68a432084b39b9221e497', ss: 'f285b028f4de617b6adf9eccbd811327848dd44ac7078c15390b16682576ad8c' },
  ]
  out.libsodiumTestSuite = suite.map((v) => {
    const pair = s.crypto_kem_xwing_seed_keypair(unhex(v.seed))
    const made = s.crypto_kem_xwing_enc_deterministic(pair.publicKey, unhex(v.eseed))
    if (!hex(pair.publicKey).startsWith(v.pkPrefix) || !hex(made.ciphertext).startsWith(v.ctPrefix) || hex(made.sharedSecret) !== v.ss)
      throw new Error('libsodium.js does not match its C test suite: ' + v.name)
    return { ...v, pk: b64(pair.publicKey), ct: b64(made.ciphertext) }
  })

  // More cases from fixed seeds, each with one bit flipped in either half of the ciphertext.
  out.generated = []
  for (let i = 0; i < 48; i++) {
    const seed = s.crypto_generichash(32, 'phase xwing test vector seed ' + i, null)
    const eseed = s.crypto_generichash(64, 'phase xwing test vector eseed ' + i, null)
    const pair = s.crypto_kem_xwing_seed_keypair(seed)
    if (hex(pair.privateKey) !== hex(seed)) throw new Error('the private key is not the seed')
    const made = s.crypto_kem_xwing_enc_deterministic(pair.publicKey, eseed)
    if (decapsulate(made.ciphertext, pair.privateKey) !== hex(made.sharedSecret)) throw new Error('round trip failed')
    const pick = s.crypto_generichash(8, 'phase xwing test vector tamper ' + i, null)
    const postQuantum = { at: ((pick[0] << 8) | pick[1]) % 1088, xor: 1 << (pick[3] % 8) }
    const classical = { at: 1088 + (pick[2] % 32), xor: 1 << (pick[4] % 8) }
    for (const flip of [postQuantum, classical]) {
      const altered = made.ciphertext.slice()
      altered[flip.at] ^= flip.xor
      flip.ss = decapsulate(altered, pair.privateKey)
    }
    out.generated.push({ seed: hex(seed), eseed: hex(eseed), pk: b64(pair.publicKey), ct: b64(made.ciphertext), ss: hex(made.sharedSecret), alteredPostQuantum: postQuantum, alteredClassical: classical })
  }

  // Awkward X25519 values in the ciphertext's last 32 bytes: points of low
  // order, and encodings at or above the field's prime.
  const base = out.generated[0]
  const points = [
    ['zero', '00'.repeat(32)],
    ['one', '01' + '00'.repeat(31)],
    ['a point of order 8', 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'],
    ['another point of order 8', '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157'],
    ['p - 1', 'ec' + 'ff'.repeat(30) + '7f'],
    ['p', 'ed' + 'ff'.repeat(30) + '7f'],
    ['p + 1', 'ee' + 'ff'.repeat(30) + '7f'],
    ['the base point written as p + 9', 'f6' + 'ff'.repeat(30) + '7f'],
    ['the base point with the unused top bit set', '09' + '00'.repeat(30) + '80'],
    ['all ones', 'ff'.repeat(32)],
  ]
  out.classicalEdgeCases = {
    seed: base.seed,
    ct: base.ct,
    cases: points.map(([name, point]) => {
      const altered = s.from_base64(base.ct, s.base64_variants.ORIGINAL)
      altered.set(unhex(point), 1088)
      return { name, point, ss: decapsulate(altered, unhex(base.seed)) }
    }),
  }

  process.stdout.write(JSON.stringify(out, null, 1) + '\n')
})().catch((e) => {
  console.error('FAILED: ' + e.message)
  process.exit(1)
})
