// Cross-check Go ECE output (agent/internal/rescue) with wormhole-crypto's ece.js, the library that
// @file-kiwi/node uses. Vectors: ECE_VECTORS_OUT=/tmp/v.json go test ./internal/rescue -run ECE
// usage: npm pack wormhole-crypto@0.3.1 && tar xzf wormhole-crypto-0.3.1.tgz
//        node scripts/ece_crosscheck.mjs package/lib/ece.js /tmp/v.json
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const [, , eceJs, vecPath] = process.argv
const { encryptStream, decryptStream } = await import(pathToFileURL(eceJs).href)
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'))
const toStream = buf => new ReadableStream({ start (c) { if (buf.length) c.enqueue(buf); c.close() } })
const collect = async s => new Uint8Array(await new Response(s).arrayBuffer())
let ok = 0
for (const v of JSON.parse(readFileSync(vecPath, 'utf8'))) {
  const key = await crypto.subtle.importKey('raw', hex(v.Key), 'HKDF', false, ['deriveBits', 'deriveKey'])
  const enc = await collect(encryptStream(toStream(hex(v.Plain)), key, 65536, hex(v.Salt)))
  if (Buffer.from(enc).toString('hex') !== v.Cipher) throw new Error(`encrypt mismatch for ${v.Plain.length / 2} bytes`)
  if (v.Plain.length) {
    const dec = await collect(decryptStream(toStream(hex(v.Cipher)), key, 65536))
    if (Buffer.from(dec).toString('hex') !== v.Plain) throw new Error(`decrypt mismatch for ${v.Plain.length / 2} bytes`)
  }
  ok++
}
console.log(`ece.js agrees with Go on ${ok} vectors (byte-identical ciphertext)`)
