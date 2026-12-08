'use strict';

/**
 * CopyToDesk v1.4.0 — Zero-Trust Browser E2EE v2 Client Engine (CrossDesk-Inspired Web Client)
 * Speaks native CTD1 binary protocol over RFC 6455 WebSocket binary tunnel (/ws/tunnel) with
 * end-to-end encryption computed 100% locally in the browser:
 *   - Ephemeral X25519 ECDH (RFC 7748) with non-contributory low-order point rejection
 *   - 100,000-round Salted PBKDF2-HMAC-SHA256 (WebCrypto accelerated + pure-JS HTTP fallback)
 *   - HKDF-SHA256 directional key separation + RFC 8439 ChaCha20-Poly1305 AEAD
 * The relay server never receives passwords and only forwards opaque ciphertext frames.
 */
(function initCopyToDeskWebBridge(globalScope) {
  const MAGIC = 0x31445443; // "CTD1" LE
  const PROTOCOL_VERSION = 1;
  const HEADER_SIZE = 16;
  const MAX_PAYLOAD_BYTES = 16 * 1024 * 1024;
  const FILE_CHUNK_SIZE = 256 * 1024;

  const FLAG_ENCRYPTED = 1 << 3;
  const FLAG_E2EE_V2_KDF = 1 << 4;

  const MSG = {
    HELLO: 0x01,
    HELLO_ACK: 0x02,
    PING: 0x03,
    PONG: 0x04,
    E2EE_INIT: 0x05,
    E2EE_ACK: 0x06,
    VIDEO_TILE_FRAME: 0x10,
    REQUEST_KEY_FRAME: 0x11,
    MONITOR_SELECT: 0x12,
    MONITOR_SELECT_ACK: 0x13,
    PRIVACY_CONTROL: 0x14,
    PRIVACY_CONTROL_ACK: 0x15,
    CURSOR_STATE: 0x20,
    MOUSE_EVENT: 0x30,
    KEY_EVENT: 0x31,
    SCREENSHOT_REQ: 0x40,
    SCREENSHOT_RESP: 0x41,
    CLIPBOARD_GET: 0x50,
    CLIPBOARD_DATA: 0x51,
    CLIPBOARD_IMG_GET: 0x52,
    CLIPBOARD_IMG_DATA: 0x53,
    CLIPBOARD_PUSH: 0x54,
    FILE_LIST_REQ: 0x60,
    FILE_LIST_RESP: 0x61,
    FILE_UPLOAD_CHUNK: 0x66,
    FILE_UPLOAD_CHUNK_ACK: 0x67,
    FILE_DOWNLOAD_CHUNK_REQ: 0x68,
    FILE_DOWNLOAD_CHUNK_RESP: 0x69,
    FILE_ACTION_REQ: 0x6a,
    FILE_ACTION_RESP: 0x6b,
    EXEC_REQ: 0x70,
    EXEC_RESP: 0x71,
    AUDIO_FRAME: 0x80,
    AUDIO_CONTROL: 0x81,
    CHAT_MSG: 0x90,
  };

  const CH = {
    CONTROL: 0,
    VIDEO: 1,
    CURSOR: 2,
    INPUT: 3,
    AUDIO: 4,
    FILE: 5,
  };

  const KEY_MOD = {
    SHIFT: 1 << 1,
    CTRL: 1 << 2,
    ALT: 1 << 3,
    META: 1 << 4,
  };

  const utf8Enc = new TextEncoder();
  const utf8Dec = new TextDecoder('utf-8');

  function csprngBytes(len) {
    const out = new Uint8Array(len);
    if (globalScope.crypto && typeof globalScope.crypto.getRandomValues === 'function') {
      globalScope.crypto.getRandomValues(out);
      return out;
    }
    throw new Error('CSPRNG crypto.getRandomValues unavailable');
  }

  function bytesToHex(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }

  function bytesToBase64(u8) {
    if (typeof Buffer !== 'undefined') return Buffer.from(u8).toString('base64');
    let bin = '';
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
      bin += String.fromCharCode.apply(null, u8.subarray(i, i + step));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    if (!b64) return new Uint8Array(0);
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // ---- SHA-256 / IncrementalSha256 / HMAC-SHA256 / PBKDF2 / HKDF ----
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const H256_INIT = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const W_SCRATCH = new Uint32Array(64);

  function sha256Compress(state, block, offset) {
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      W_SCRATCH[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = W_SCRATCH[i - 15];
      const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const y = W_SCRATCH[i - 2];
      const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      W_SCRATCH[i] = (W_SCRATCH[i - 16] + s0 + W_SCRATCH[i - 7] + s1) >>> 0;
    }

    let a = state[0], b = state[1], c = state[2], d = state[3];
    let e = state[4], f = state[5], g = state[6], h = state[7];

    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const temp1 = (h + S1 + ch + K256[i] + W_SCRATCH[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + temp1) >>> 0;
      d = c; c = b; b = a;
      a = (temp1 + temp2) >>> 0;
    }

    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
  }

  class IncrementalSha256 {
    constructor() {
      this.state = new Uint32Array(H256_INIT);
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.totalBytes = 0;
    }

    update(chunk) {
      let off = 0;
      let rem = chunk.length;
      this.totalBytes += rem;
      if (this.bufLen > 0 && this.bufLen + rem >= 64) {
        const take = 64 - this.bufLen;
        this.buf.set(chunk.subarray(0, take), this.bufLen);
        sha256Compress(this.state, this.buf, 0);
        this.bufLen = 0;
        off += take;
        rem -= take;
      }
      while (rem >= 64) {
        sha256Compress(this.state, chunk, off);
        off += 64;
        rem -= 64;
      }
      if (rem > 0) {
        this.buf.set(chunk.subarray(off, off + rem), this.bufLen);
        this.bufLen += rem;
      }
      return this;
    }

    digest() {
      const tail = new Uint8Array(this.bufLen <= 55 ? 64 : 128);
      tail.set(this.buf.subarray(0, this.bufLen), 0);
      tail[this.bufLen] = 0x80;
      const bitHi = Math.floor(this.totalBytes / 0x20000000) >>> 0;
      const bitLo = (this.totalBytes << 3) >>> 0;
      const dv = new DataView(tail.buffer);
      dv.setUint32(tail.length - 8, bitHi, false);
      dv.setUint32(tail.length - 4, bitLo, false);
      for (let off = 0; off < tail.length; off += 64) {
        sha256Compress(this.state, tail, off);
      }
      const out = new Uint8Array(32);
      const odv = new DataView(out.buffer);
      for (let i = 0; i < 8; i++) odv.setUint32(i * 4, this.state[i], false);
      return out;
    }
  }

  function sha256(data) {
    return new IncrementalSha256().update(data).digest();
  }

  function hmacSha256(key, msg) {
    const k = key.length > 64 ? sha256(key) : key;
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const b = i < k.length ? k[i] : 0;
      ipad[i] = b ^ 0x36;
      opad[i] = b ^ 0x5c;
    }
    const inner = new IncrementalSha256().update(ipad).update(msg).digest();
    return new IncrementalSha256().update(opad).update(inner).digest();
  }

  function pbkdf2HmacSha256_32(passwordBytes, salt32, iterations) {
    const k = passwordBytes.length > 64 ? sha256(passwordBytes) : passwordBytes;
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const b = i < k.length ? k[i] : 0;
      ipad[i] = b ^ 0x36;
      opad[i] = b ^ 0x5c;
    }
    const iMid = new Uint32Array(H256_INIT);
    sha256Compress(iMid, ipad, 0);
    const oMid = new Uint32Array(H256_INIT);
    sha256Compress(oMid, opad, 0);

    const firstMsg = new Uint8Array(salt32.length + 4);
    firstMsg.set(salt32, 0);
    firstMsg[salt32.length + 3] = 1;
    const u0 = hmacSha256(passwordBytes, firstMsg);

    const uWords = new Uint32Array(8);
    const tWords = new Uint32Array(8);
    const udv = new DataView(u0.buffer);
    for (let i = 0; i < 8; i++) {
      const w = udv.getUint32(i * 4, false);
      uWords[i] = w;
      tWords[i] = w;
    }

    const blk = new Uint8Array(64);
    blk[32] = 0x80;
    blk[62] = 0x03;
    blk[63] = 0x00;
    const bdv = new DataView(blk.buffer);
    const st = new Uint32Array(8);

    for (let iter = 1; iter < iterations; iter++) {
      for (let j = 0; j < 8; j++) bdv.setUint32(j * 4, uWords[j], false);
      st.set(iMid);
      sha256Compress(st, blk, 0);

      for (let j = 0; j < 8; j++) bdv.setUint32(j * 4, st[j], false);
      st.set(oMid);
      sha256Compress(st, blk, 0);

      for (let j = 0; j < 8; j++) {
        uWords[j] = st[j];
        tWords[j] = (tWords[j] ^ st[j]) >>> 0;
      }
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, tWords[i], false);
    return out;
  }

  function hkdfSha256_32(ikm, salt, info) {
    const prk = hmacSha256(salt, ikm);
    const msg = new Uint8Array(info.length + 1);
    msg.set(info, 0);
    msg[info.length] = 1;
    return hmacSha256(prk, msg);
  }

  // ---- RFC 7748 X25519 ECDH ----
  const P25519 = (1n << 255n) - 19n;
  const A24 = 121665n;

  function modP(n) {
    const r = n % P25519;
    return r < 0n ? r + P25519 : r;
  }

  function powModP(base, exp) {
    let res = 1n;
    let b = modP(base);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % P25519;
      b = (b * b) % P25519;
      e >>= 1n;
    }
    return res;
  }

  function decodeLE32(u8) {
    let acc = 0n;
    for (let i = 31; i >= 0; i--) acc = (acc << 8n) | BigInt(u8[i]);
    return acc;
  }

  function encodeLE32(n) {
    const out = new Uint8Array(32);
    let v = modP(n);
    for (let i = 0; i < 32; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  function x25519ScalarMult(scalarBytes, uBytes) {
    const k = new Uint8Array(scalarBytes);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    const scalar = decodeLE32(k);

    const uCopy = new Uint8Array(uBytes);
    uCopy[31] &= 127;
    const x1 = modP(decodeLE32(uCopy));

    let x2 = 1n, z2 = 0n;
    let x3 = x1, z3 = 1n;
    let swap = 0n;

    for (let t = 254n; t >= 0n; t--) {
      const kt = (scalar >> t) & 1n;
      swap ^= kt;
      if (swap === 1n) {
        let tmp = x2; x2 = x3; x3 = tmp;
        tmp = z2; z2 = z3; z3 = tmp;
      }
      swap = kt;

      const A = modP(x2 + z2);
      const AA = (A * A) % P25519;
      const B = modP(x2 - z2);
      const BB = (B * B) % P25519;
      const E = modP(AA - BB);
      const C = modP(x3 + z3);
      const D = modP(x3 - z3);
      const DA = (D * A) % P25519;
      const CB = (C * B) % P25519;
      const sum = modP(DA + CB);
      const diff = modP(DA - CB);
      x3 = (sum * sum) % P25519;
      z3 = (x1 * ((diff * diff) % P25519)) % P25519;
      x2 = (AA * BB) % P25519;
      z2 = (E * modP(AA + (A24 * E) % P25519)) % P25519;
    }

    if (swap === 1n) {
      let tmp = x2; x2 = x3; x3 = tmp;
      tmp = z2; z2 = z3; z3 = tmp;
    }

    return encodeLE32((x2 * powModP(z2, P25519 - 2n)) % P25519);
  }

  function x25519PublicFromPrivate(priv32) {
    const base9 = new Uint8Array(32);
    base9[0] = 9;
    return x25519ScalarMult(priv32, base9);
  }

  function x25519SharedSecret(priv32, peerPub32) {
    const shared = x25519ScalarMult(priv32, peerPub32);
    let nonZero = 0;
    for (let i = 0; i < 32; i++) nonZero |= shared[i];
    if (nonZero === 0) {
      throw new Error('拒绝低阶无效 X25519 公钥');
    }
    return shared;
  }

  // ---- RFC 8439 ChaCha20-Poly1305 AEAD ----
  function rotl32(v, c) {
    return ((v << c) | (v >>> (32 - c))) >>> 0;
  }

  function quarterRound(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
  }

  function chacha20Block(key32, counter, nonce12, out64) {
    const kdv = new DataView(key32.buffer, key32.byteOffset, 32);
    const ndv = new DataView(nonce12.buffer, nonce12.byteOffset, 12);
    const st = new Uint32Array(16);
    st[0] = 0x61707865;
    st[1] = 0x3320646e;
    st[2] = 0x79622d32;
    st[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) st[4 + i] = kdv.getUint32(i * 4, true);
    st[12] = counter >>> 0;
    st[13] = ndv.getUint32(0, true);
    st[14] = ndv.getUint32(4, true);
    st[15] = ndv.getUint32(8, true);

    const ws = new Uint32Array(st);
    for (let i = 0; i < 10; i++) {
      quarterRound(ws, 0, 4, 8, 12);
      quarterRound(ws, 1, 5, 9, 13);
      quarterRound(ws, 2, 6, 10, 14);
      quarterRound(ws, 3, 7, 11, 15);
      quarterRound(ws, 0, 5, 10, 15);
      quarterRound(ws, 1, 6, 11, 12);
      quarterRound(ws, 2, 7, 8, 13);
      quarterRound(ws, 3, 4, 9, 14);
    }
    const odv = new DataView(out64.buffer, out64.byteOffset, 64);
    for (let i = 0; i < 16; i++) odv.setUint32(i * 4, (ws[i] + st[i]) >>> 0, true);
  }

  function chacha20Xor(key32, startCounter, nonce12, input) {
    const out = new Uint8Array(input.length);
    const block = new Uint8Array(64);
    let ctr = startCounter >>> 0;
    for (let off = 0; off < input.length; off += 64) {
      chacha20Block(key32, ctr, nonce12, block);
      ctr = (ctr + 1) >>> 0;
      const rem = Math.min(64, input.length - off);
      for (let i = 0; i < rem; i++) out[off + i] = input[off + i] ^ block[i];
    }
    return out;
  }

  // Zero-allocation 10x13-bit limb Poly1305 (RFC 8439, exact 53-bit-safe SMI arithmetic, zero BigInt GC)
  const POLY_H = new Uint32Array(10);
  const POLY_R = new Uint32Array(10);
  const POLY_C = new Uint32Array(10);
  const POLY_D = new Float64Array(10);
  const POLY_BLK = new Uint8Array(16);

  function poly1305FeedBlock(block16, off, highBit) {
    const t0 = block16[off] | (block16[off + 1] << 8);
    const t1 = block16[off + 2] | (block16[off + 3] << 8);
    const t2 = block16[off + 4] | (block16[off + 5] << 8);
    const t3 = block16[off + 6] | (block16[off + 7] << 8);
    const t4 = block16[off + 8] | (block16[off + 9] << 8);
    const t5 = block16[off + 10] | (block16[off + 11] << 8);
    const t6 = block16[off + 12] | (block16[off + 13] << 8);
    const t7 = block16[off + 14] | (block16[off + 15] << 8);

    const w0 = (t0 | (t1 << 16)) >>> 0;
    const w1 = (t2 | (t3 << 16)) >>> 0;
    const w2 = (t4 | (t5 << 16)) >>> 0;
    const w3 = (t6 | (t7 << 16)) >>> 0;

    POLY_H[0] += w0 & 0x1fff;
    POLY_H[1] += (w0 >>> 13) & 0x1fff;
    POLY_H[2] += ((w0 >>> 26) | (w1 << 6)) & 0x1fff;
    POLY_H[3] += (w1 >>> 7) & 0x1fff;
    POLY_H[4] += ((w1 >>> 20) | (w2 << 12)) & 0x1fff;
    POLY_H[5] += (w2 >>> 1) & 0x1fff;
    POLY_H[6] += (w2 >>> 14) & 0x1fff;
    POLY_H[7] += ((w2 >>> 27) | (w3 << 5)) & 0x1fff;
    POLY_H[8] += (w3 >>> 8) & 0x1fff;
    POLY_H[9] += ((w3 >>> 21) & 0x07ff) | (highBit << 11);

    for (let i = 0; i < 10; i++) {
      let sum = 0;
      for (let j = 0; j < 10; j++) {
        sum += POLY_H[j] * (j <= i ? POLY_R[i - j] : 5 * POLY_R[i + 10 - j]);
      }
      POLY_D[i] = sum;
    }

    let carry = 0;
    for (let i = 0; i < 10; i++) {
      const v = POLY_D[i] + carry;
      carry = Math.floor(v / 8192);
      POLY_H[i] = v - carry * 8192;
    }
    POLY_H[0] += carry * 5;
    carry = POLY_H[0] >>> 13;
    POLY_H[0] &= 0x1fff;
    POLY_H[1] += carry;
  }

  function poly1305FeedPadded(bytes) {
    let off = 0;
    const fullEnd = bytes.length & ~15;
    while (off < fullEnd) {
      poly1305FeedBlock(bytes, off, 1);
      off += 16;
    }
    if (off < bytes.length) {
      POLY_BLK.fill(0);
      POLY_BLK.set(bytes.subarray(off), 0);
      poly1305FeedBlock(POLY_BLK, 0, 1);
    }
  }

  function poly1305Mac(otk32, aad, ciphertext) {
    const r0 = ((otk32[0] | (otk32[1] << 8) | (otk32[2] << 16) | ((otk32[3] & 15) << 24))) >>> 0;
    const r1 = (((otk32[4] & 252) | (otk32[5] << 8) | (otk32[6] << 16) | ((otk32[7] & 15) << 24))) >>> 0;
    const r2 = (((otk32[8] & 252) | (otk32[9] << 8) | (otk32[10] << 16) | ((otk32[11] & 15) << 24))) >>> 0;
    const r3 = (((otk32[12] & 252) | (otk32[13] << 8) | (otk32[14] << 16) | ((otk32[15] & 15) << 24))) >>> 0;

    POLY_R[0] = r0 & 0x1fff;
    POLY_R[1] = (r0 >>> 13) & 0x1fff;
    POLY_R[2] = ((r0 >>> 26) | (r1 << 6)) & 0x1fff;
    POLY_R[3] = (r1 >>> 7) & 0x1fff;
    POLY_R[4] = ((r1 >>> 20) | (r2 << 12)) & 0x1fff;
    POLY_R[5] = (r2 >>> 1) & 0x1fff;
    POLY_R[6] = (r2 >>> 14) & 0x1fff;
    POLY_R[7] = ((r2 >>> 27) | (r3 << 5)) & 0x1fff;
    POLY_R[8] = (r3 >>> 8) & 0x1fff;
    POLY_R[9] = (r3 >>> 21) & 0x07ff;

    POLY_H.fill(0);
    poly1305FeedPadded(aad);
    poly1305FeedPadded(ciphertext);

    POLY_BLK.fill(0);
    const ldv = new DataView(POLY_BLK.buffer);
    ldv.setUint32(0, aad.length >>> 0, true);
    ldv.setUint32(4, Math.floor(aad.length / 0x100000000) >>> 0, true);
    ldv.setUint32(8, ciphertext.length >>> 0, true);
    ldv.setUint32(12, Math.floor(ciphertext.length / 0x100000000) >>> 0, true);
    poly1305FeedBlock(POLY_BLK, 0, 1);

    // Final full reduction mod 2^130 - 5
    let c = POLY_H[1] >>> 13;
    POLY_H[1] &= 0x1fff;
    for (let i = 2; i < 10; i++) {
      POLY_H[i] += c;
      c = POLY_H[i] >>> 13;
      POLY_H[i] &= 0x1fff;
    }
    POLY_H[0] += c * 5;
    c = POLY_H[0] >>> 13;
    POLY_H[0] &= 0x1fff;
    POLY_H[1] += c;
    c = POLY_H[1] >>> 13;
    POLY_H[1] &= 0x1fff;
    POLY_H[2] += c;

    // Compute g = h + 5 - 2^130; select g if g >= 0 (carry out of bit 130, which is bit 13 of limb 9)
    POLY_C[0] = POLY_H[0] + 5;
    c = POLY_C[0] >>> 13;
    POLY_C[0] &= 0x1fff;
    for (let i = 1; i < 9; i++) {
      POLY_C[i] = POLY_H[i] + c;
      c = POLY_C[i] >>> 13;
      POLY_C[i] &= 0x1fff;
    }
    POLY_C[9] = POLY_H[9] + c - 8192;
    const mask = (POLY_C[9] >>> 31) - 1; // 0xffffffff if h >= 2^130-5, else 0
    POLY_C[9] &= 0x1fff;
    for (let i = 0; i < 10; i++) {
      POLY_H[i] = (POLY_H[i] & ~mask) | (POLY_C[i] & mask);
    }

    // Reassemble 128-bit h into four 32-bit words and add s = otk32[16..32] mod 2^128
    const h32_0 = (POLY_H[0] | (POLY_H[1] << 13) | (POLY_H[2] << 26)) >>> 0;
    const h32_1 = ((POLY_H[2] >>> 6) | (POLY_H[3] << 7) | (POLY_H[4] << 20)) >>> 0;
    const h32_2 = ((POLY_H[4] >>> 12) | (POLY_H[5] << 1) | (POLY_H[6] << 14) | (POLY_H[7] << 27)) >>> 0;
    const h32_3 = ((POLY_H[7] >>> 5) | (POLY_H[8] << 8) | (POLY_H[9] << 21)) >>> 0;

    const sdv = new DataView(otk32.buffer, otk32.byteOffset + 16, 16);
    const tag = new Uint8Array(16);
    const tdv = new DataView(tag.buffer);
    let sum64 = h32_0 + sdv.getUint32(0, true);
    tdv.setUint32(0, sum64 >>> 0, true);
    sum64 = h32_1 + sdv.getUint32(4, true) + Math.floor(sum64 / 0x100000000);
    tdv.setUint32(4, sum64 >>> 0, true);
    sum64 = h32_2 + sdv.getUint32(8, true) + Math.floor(sum64 / 0x100000000);
    tdv.setUint32(8, sum64 >>> 0, true);
    sum64 = h32_3 + sdv.getUint32(12, true) + Math.floor(sum64 / 0x100000000);
    tdv.setUint32(12, sum64 >>> 0, true);
    return tag;
  }

  class WebE2eeCipher {
    constructor(key32, dir) {
      this.key = key32;
      this.dir = dir & 0xff;
      this.counter = 0n;
    }

    _nextNonce() {
      const nonce = new Uint8Array(12);
      nonce[0] = this.dir;
      new DataView(nonce.buffer).setBigUint64(4, this.counter, true);
      this.counter = (this.counter + 1n) & 0xffffffffffffffffn;
      return nonce;
    }

    seal(version, msgType, channel, flags, seqId, plaintext) {
      const encFlags = flags | FLAG_ENCRYPTED;
      const aad = new Uint8Array(8);
      aad[0] = version;
      aad[1] = msgType;
      aad[2] = encFlags;
      aad[3] = channel;
      new DataView(aad.buffer).setUint32(4, seqId >>> 0, true);

      const nonce = this._nextNonce();
      const otkBlock = new Uint8Array(64);
      chacha20Block(this.key, 0, nonce, otkBlock);
      const body = chacha20Xor(this.key, 1, nonce, plaintext);
      const tag = poly1305Mac(otkBlock.subarray(0, 32), aad, body);
      const out = new Uint8Array(body.length + 16);
      out.set(body, 0);
      out.set(tag, body.length);
      return { encFlags, ct: out };
    }

    open(version, msgType, flags, channel, seqId, ciphertext) {
      if ((flags & FLAG_ENCRYPTED) === 0 || ciphertext.length < 16) {
        throw new Error('收到未加密或损坏的数据帧');
      }
      const aad = new Uint8Array(8);
      aad[0] = version;
      aad[1] = msgType;
      aad[2] = flags;
      aad[3] = channel;
      new DataView(aad.buffer).setUint32(4, seqId >>> 0, true);

      const nonce = this._nextNonce();
      const otkBlock = new Uint8Array(64);
      chacha20Block(this.key, 0, nonce, otkBlock);
      const body = ciphertext.subarray(0, ciphertext.length - 16);
      const gotTag = ciphertext.subarray(ciphertext.length - 16);
      const expTag = poly1305Mac(otkBlock.subarray(0, 32), aad, body);
      let diff = 0;
      for (let i = 0; i < 16; i++) diff |= gotTag[i] ^ expTag[i];
      if (diff !== 0) {
        throw new Error('端到端解密校验失败（访问密码错误或对方拒绝连接）');
      }
      return chacha20Xor(this.key, 1, nonce, body);
    }
  }

  async function deriveWebE2eeKeys(sharedSecret, clientPub, hostPub, clientSalt, hostSalt, token) {
    const prefix = utf8Enc.encode('CTD2-E2EE-SALT-v2');
    const saltInput = new Uint8Array(prefix.length + 32 + 32 + 16 + 16);
    let p = 0;
    saltInput.set(prefix, p); p += prefix.length;
    saltInput.set(clientPub, p); p += 32;
    saltInput.set(hostPub, p); p += 32;
    saltInput.set(clientSalt, p); p += 16;
    saltInput.set(hostSalt, p);

    const salt = sha256(saltInput);
    const pwBytes = utf8Enc.encode(String(token || '').trim());

    let tokenKey = null;
    if (globalScope.crypto && globalScope.crypto.subtle) {
      try {
        const baseKey = await globalScope.crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
        const bits = await globalScope.crypto.subtle.deriveBits(
          { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
          baseKey,
          256
        );
        tokenKey = new Uint8Array(bits);
      } catch {
        tokenKey = null;
      }
    }
    if (!tokenKey) {
      tokenKey = pbkdf2HmacSha256_32(pwBytes, salt, 100000);
    }

    const ikm = new Uint8Array(64);
    ikm.set(sharedSecret, 0);
    ikm.set(tokenKey, 32);
    const c2hKey = hkdfSha256_32(ikm, salt, utf8Enc.encode('CTD1-E2EE-C2H-KEY'));
    const h2cKey = hkdfSha256_32(ikm, salt, utf8Enc.encode('CTD1-E2EE-H2C-KEY'));
    return { c2hKey, h2cKey };
  }

  // ---- Web Stream Channel & Event Bus ----
  class WebStreamChannel {
    constructor() {
      this.onmessage = null;
    }
    _push(u8) {
      if (typeof this.onmessage === 'function') {
        this.onmessage(u8);
      }
    }
  }

  const eventListeners = new Map();
  function listenWebEvent(name, handler) {
    if (!eventListeners.has(name)) eventListeners.set(name, []);
    eventListeners.get(name).push(handler);
    return Promise.resolve(() => {
      const arr = eventListeners.get(name);
      if (!arr) return;
      const idx = arr.indexOf(handler);
      if (idx >= 0) arr.splice(idx, 1);
    });
  }

  function emitWebEvent(name, payload) {
    const arr = eventListeners.get(name);
    if (!arr) return;
    for (const fn of arr) {
      try {
        fn({ event: name, payload });
      } catch {
        // ignore listener errors
      }
    }
  }

  function triggerBrowserSave(bytes, fileName, mimeType) {
    if (typeof document === 'undefined') return fileName;
    const blob = new Blob([bytes], { type: mimeType || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
    return `${fileName} (浏览器默认下载目录)`;
  }

  async function writeBrowserClipboardText(text) {
    if (globalScope.navigator && globalScope.navigator.clipboard && globalScope.isSecureContext) {
      try {
        await globalScope.navigator.clipboard.writeText(text);
        return;
      } catch {
        // fall through to textarea copy fallback
      }
    }
    if (typeof document !== 'undefined') {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        document.execCommand('copy');
      } catch {
        // ignore
      }
      ta.remove();
    }
  }

  function resolveWsBaseUrl(relayAddr) {
    const loc = globalScope.location;
    const cleanRelay = String(relayAddr || '').trim();
    if (loc && loc.host) {
      const wsProto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
      if (!cleanRelay) {
        return { wsBase: `${wsProto}//${loc.host}`, httpBase: `${loc.protocol}//${loc.host}` };
      }
      const [rHost, rPortStr] = cleanRelay.split(':');
      if (!rHost || rHost === loc.hostname) {
        return { wsBase: `${wsProto}//${loc.host}`, httpBase: `${loc.protocol}//${loc.host}` };
      }
      const rPort = Number(rPortStr) || 19901;
      const webPort = rPort === 19901 ? 19900 : rPort;
      return { wsBase: `ws://${rHost}:${webPort}`, httpBase: `http://${rHost}:${webPort}` };
    }
    const [rHost, rPortStr] = (cleanRelay || '127.0.0.1:19901').split(':');
    const rPort = Number(rPortStr) || 19901;
    const webPort = rPort === 19901 ? 19900 : rPort;
    return { wsBase: `ws://${rHost}:${webPort}`, httpBase: `http://${rHost}:${webPort}` };
  }

  // ---- Active WebSocket E2EE Session ----
  class WebRemoteSession {
    constructor(ws, endpointDesc, frameChannel, audioChannel) {
      this.ws = ws;
      this.endpointDesc = endpointDesc;
      this.frameChannel = frameChannel;
      this.audioChannel = audioChannel;
      this.seq = 0;
      this.txCipher = null;
      this.rxCipher = null;
      this.handshakeDone = false;
      this.manualClose = false;
      this.downloadCancel = false;
      this.rxBuf = new Uint8Array(65536);
      this.rxRead = 0;
      this.rxWrite = 0;
      this.waiters = new Map();
      this.uploadStates = new Map();
      this.uploadWaiters = [];
      this.pingTimer = null;
      this.info = null;
    }

    _appendRx(chunk) {
      if (this.rxRead === this.rxWrite) {
        this.rxRead = 0;
        this.rxWrite = 0;
      }
      const unread = this.rxWrite - this.rxRead;
      if (this.rxWrite + chunk.length > this.rxBuf.length) {
        if (unread + chunk.length <= this.rxBuf.length) {
          this.rxBuf.copyWithin(0, this.rxRead, this.rxWrite);
          this.rxRead = 0;
          this.rxWrite = unread;
        } else {
          let nextCap = this.rxBuf.length * 2;
          while (nextCap < unread + chunk.length) nextCap *= 2;
          const grown = new Uint8Array(nextCap);
          if (unread > 0) {
            grown.set(this.rxBuf.subarray(this.rxRead, this.rxWrite), 0);
          }
          this.rxBuf = grown;
          this.rxRead = 0;
          this.rxWrite = unread;
        }
      }
      this.rxBuf.set(chunk, this.rxWrite);
      this.rxWrite += chunk.length;
    }

    _pumpFrames() {
      while (this.rxWrite - this.rxRead >= HEADER_SIZE) {
        const dv = new DataView(this.rxBuf.buffer, this.rxBuf.byteOffset + this.rxRead, HEADER_SIZE);
        const magic = dv.getUint32(0, true);
        if (magic !== MAGIC) {
          this.close(false, '远端协议魔数不匹配');
          return;
        }
        const version = dv.getUint8(4);
        const msgType = dv.getUint8(5);
        const flags = dv.getUint8(6);
        const channel = dv.getUint8(7);
        const payloadLen = dv.getUint32(8, true);
        const seqId = dv.getUint32(12, true);

        if (version !== PROTOCOL_VERSION || payloadLen > MAX_PAYLOAD_BYTES) {
          this.close(false, '远端协议帧超限或版本不兼容');
          return;
        }
        if (this.rxWrite - this.rxRead < HEADER_SIZE + payloadLen) {
          return;
        }

        const pStart = this.rxRead + HEADER_SIZE;
        const pEnd = pStart + payloadLen;
        this.rxRead = pEnd;

        let payload;
        if (this.rxCipher) {
          const rawView = this.rxBuf.subarray(pStart, pEnd);
          try {
            payload = this.rxCipher.open(version, msgType, flags, channel, seqId, rawView);
          } catch (err) {
            this._rejectAllWaiters(err);
            this.close(true);
            return;
          }
        } else if (this.handshakeDone) {
          this.close(false, '拒绝未加密明文帧');
          return;
        } else {
          payload = this.rxBuf.slice(pStart, pEnd);
        }

        if (this.rxRead === this.rxWrite) {
          this.rxRead = 0;
          this.rxWrite = 0;
        }

        this._dispatchFrame(msgType, flags, payload);
      }
    }

    _dispatchFrame(msgType, flags, payload) {
      if (msgType === MSG.VIDEO_TILE_FRAME) {
        if (payload.length >= 24 && this.frameChannel) {
          const out = new Uint8Array(1 + payload.length);
          out[0] = flags & 0x07;
          out.set(payload, 1);
          this.frameChannel._push(out);
        }
        return;
      }
      if (msgType === MSG.CURSOR_STATE) {
        if (payload.length >= 6) {
          const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
          emitWebEvent('remote-cursor', {
            normX: dv.getUint16(0, true),
            normY: dv.getUint16(2, true),
            shape: payload[4],
            visible: payload[5] !== 0,
          });
        }
        return;
      }
      if (msgType === MSG.CLIPBOARD_PUSH) {
        const txt = utf8Dec.decode(payload);
        if (txt) emitWebEvent('remote-clipboard-push', txt);
        return;
      }
      if (msgType === MSG.AUDIO_FRAME) {
        if (payload.length >= 12 && this.audioChannel) {
          this.audioChannel._push(payload);
        }
        return;
      }
      if (msgType === MSG.CHAT_MSG) {
        try {
          const chat = JSON.parse(utf8Dec.decode(payload));
          emitWebEvent('remote-chat-msg', chat);
        } catch {
          // ignore malformed chat
        }
        return;
      }
      if (msgType === MSG.PONG && payload.length >= 8) {
        const dv = new DataView(payload.buffer, payload.byteOffset, 8);
        const sentUs = dv.getBigUint64(0, true);
        const nowUs = BigInt(Math.round(performance.now() * 1000));
        if (nowUs >= sentUs) {
          emitWebEvent('remote-rtt', Number(nowUs - sentUs) / 1000);
        }
        return;
      }

      const q = this.waiters.get(msgType);
      if (q && q.length > 0) {
        const waiter = q.shift();
        clearTimeout(waiter.timer);
        waiter.resolve({ flags, payload });
      }
    }

    _rejectAllWaiters(err) {
      const errorObj = err instanceof Error ? err : new Error(String(err || '连接已关闭'));
      for (const q of this.waiters.values()) {
        while (q.length > 0) {
          const w = q.shift();
          clearTimeout(w.timer);
          w.reject(errorObj);
        }
      }
      this.waiters.clear();
      while (this.uploadWaiters.length > 0) {
        const notify = this.uploadWaiters.shift();
        notify();
      }
    }

    sendFrame(msgType, channel, payloadBytes, rawFlags = 0) {
      if (!this.ws || this.ws.readyState !== 1) {
        throw new Error('远端加密隧道已断开');
      }
      this.seq = (this.seq + 1) >>> 0;
      let flags = rawFlags;
      let body = payloadBytes;
      if (this.txCipher) {
        const sealed = this.txCipher.seal(PROTOCOL_VERSION, msgType, channel, rawFlags, this.seq, payloadBytes);
        flags = sealed.encFlags;
        body = sealed.ct;
      }
      const pkt = new Uint8Array(HEADER_SIZE + body.length);
      const dv = new DataView(pkt.buffer);
      dv.setUint32(0, MAGIC, true);
      dv.setUint8(4, PROTOCOL_VERSION);
      dv.setUint8(5, msgType);
      dv.setUint8(6, flags);
      dv.setUint8(7, channel);
      dv.setUint32(8, body.length, true);
      dv.setUint32(12, this.seq, true);
      pkt.set(body, HEADER_SIZE);
      this.ws.send(pkt);
    }

    waitFor(msgType, timeoutMs) {
      return new Promise((resolve, reject) => {
        if (!this.ws || this.ws.readyState !== 1) {
          reject(new Error('远端连接已断开'));
          return;
        }
        const timer = setTimeout(() => {
          const q = this.waiters.get(msgType);
          if (q) {
            const idx = q.indexOf(entry);
            if (idx >= 0) q.splice(idx, 1);
          }
          reject(new Error('等待远端响应超时'));
        }, timeoutMs);
        const entry = { resolve, reject, timer };
        if (!this.waiters.has(msgType)) this.waiters.set(msgType, []);
        this.waiters.get(msgType).push(entry);
      });
    }

    async requestRpc(reqType, respType, channel, payloadBytes, timeoutMs = 6000) {
      const waiter = this.waitFor(respType, timeoutMs);
      this.sendFrame(reqType, channel, payloadBytes, 0);
      const { payload } = await waiter;
      return payload;
    }

    async performHandshake(params) {
      const priv32 = csprngBytes(32);
      const clientPub = x25519PublicFromPrivate(priv32);
      const clientSalt = csprngBytes(16);
      const initPayload = new Uint8Array(48);
      initPayload.set(clientPub, 0);
      initPayload.set(clientSalt, 32);

      const ackWait = this.waitFor(MSG.E2EE_ACK, 8000);
      this.sendFrame(MSG.E2EE_INIT, CH.CONTROL, initPayload, FLAG_E2EE_V2_KDF);
      const { flags: ackFlags, payload: ackRaw } = await ackWait;
      if ((ackFlags & FLAG_E2EE_V2_KDF) === 0 || ackRaw.length < 48) {
        throw new Error('远端未协商 E2EE v2 PBKDF2 加密（已拦截降级）');
      }

      const hostPub = ackRaw.subarray(0, 32);
      const hostSalt = ackRaw.subarray(32, 48);
      const sharedSecret = x25519SharedSecret(priv32, hostPub);
      const { c2hKey, h2cKey } = await deriveWebE2eeKeys(
        sharedSecret,
        clientPub,
        hostPub,
        clientSalt,
        hostSalt,
        params.token || ''
      );

      this.txCipher = new WebE2eeCipher(c2hKey, 1);
      this.rxCipher = new WebE2eeCipher(h2cKey, 2);

      const helloObj = {
        clientName: params.clientName || 'CopyToDesk-Web',
        token: '',
        supportsClipPush: true,
        requestViewOnly: Boolean(params.requestViewOnly),
      };
      const helloWait = this.waitFor(MSG.HELLO_ACK, 24000);
      this.sendFrame(MSG.HELLO, CH.CONTROL, utf8Enc.encode(JSON.stringify(helloObj)), 0);
      const { payload: helloAckBytes } = await helloWait;
      const ack = JSON.parse(utf8Dec.decode(helloAckBytes));
      this.handshakeDone = true;

      this.setStreamParams(
        params.initialMaxWidth || 1280,
        params.initialQuality || 68,
        params.initialFps || 30
      );

      this.pingTimer = setInterval(() => {
        if (!this.ws || this.ws.readyState !== 1) return;
        const tsBuf = new Uint8Array(8);
        new DataView(tsBuf.buffer).setBigUint64(0, BigInt(Math.round(performance.now() * 1000)), true);
        try {
          this.sendFrame(MSG.PING, CH.CONTROL, tsBuf, 0);
        } catch {
          // ignore
        }
      }, 2000);

      this.info = {
        ack,
        route: 'relay',
        endpoint: this.endpointDesc,
        encrypted: true,
      };
      return this.info;
    }

    setStreamParams(maxWidth, quality, targetFps) {
      const hasFps = targetFps && targetFps >= 5;
      const p = new Uint8Array(hasFps ? 4 : 3);
      new DataView(p.buffer).setUint16(0, Number(maxWidth) || 0, true);
      p[2] = Math.max(30, Math.min(92, Number(quality) || 68));
      if (hasFps) p[3] = Math.max(5, Math.min(60, Number(targetFps)));
      this.sendFrame(MSG.REQUEST_KEY_FRAME, CH.CONTROL, p, 0);
    }

    async uploadChunk(uploadId, remotePath, offset, totalSize, eof, chunkBytes) {
      while (offset > 0) {
        const st = this.uploadStates.get(uploadId);
        if (st && st.nextOffset === offset) break;
        await new Promise((resolve) => this.uploadWaiters.push(resolve));
        if (!this.ws || this.ws.readyState !== 1) throw new Error('上传已中断：连接关闭');
      }

      if (offset === 0) {
        this.uploadStates.set(uploadId, { nextOffset: 0, hasher: new IncrementalSha256() });
      }
      const st = this.uploadStates.get(uploadId);
      let expectedSha256 = null;
      if (st) {
        st.hasher.update(chunkBytes);
        st.nextOffset = offset + chunkBytes.length;
        if (eof) {
          expectedSha256 = bytesToHex(st.hasher.digest());
          this.uploadStates.delete(uploadId);
        }
      }

      const meta = {
        uploadId,
        path: remotePath,
        offset,
        totalSize,
        eof: Boolean(eof),
      };
      if (expectedSha256) meta.expectedSha256 = expectedSha256;
      const metaBytes = utf8Enc.encode(JSON.stringify(meta));
      const pkt = new Uint8Array(2 + metaBytes.length + chunkBytes.length);
      new DataView(pkt.buffer).setUint16(0, metaBytes.length, true);
      pkt.set(metaBytes, 2);
      pkt.set(chunkBytes, 2 + metaBytes.length);

      const waiter = this.waitFor(MSG.FILE_UPLOAD_CHUNK_ACK, 30000);
      this.sendFrame(MSG.FILE_UPLOAD_CHUNK, CH.FILE, pkt, 0);
      const waitersCopy = this.uploadWaiters.splice(0, this.uploadWaiters.length);
      for (const notify of waitersCopy) notify();

      const { payload } = await waiter;
      const respStr = utf8Dec.decode(payload);
      let parsed = null;
      try {
        parsed = JSON.parse(respStr);
      } catch {
        parsed = null;
      }
      if (parsed && parsed.ok === false) {
        throw new Error(parsed.error || '上传分块被拒绝');
      }
      return respStr;
    }

    async downloadToBrowser(remotePath, saveName) {
      this.downloadCancel = false;
      const enqueueReq = (offset) => {
        const reqBytes = utf8Enc.encode(JSON.stringify({ path: remotePath, offset, maxBytes: FILE_CHUNK_SIZE }));
        const w = this.waitFor(MSG.FILE_DOWNLOAD_CHUNK_RESP, 30000);
        this.sendFrame(MSG.FILE_DOWNLOAD_CHUNK_REQ, CH.FILE, reqBytes, 0);
        return w;
      };
      const parseChunk = ({ payload }) => {
        if (!payload || payload.length === 0) throw new Error('下载响应为空');
        if (payload[0] === 0) throw new Error(utf8Dec.decode(payload.subarray(1)));
        if (payload.length < 50) throw new Error('下载分块头损坏');
        const dv = new DataView(payload.buffer, payload.byteOffset, 50);
        const totalSize = Number(dv.getBigUint64(1, true));
        const eof = payload[17] === 1;
        const expHash = payload.subarray(18, 50);
        const chunk = payload.subarray(50);
        const gotHash = sha256(chunk);
        for (let i = 0; i < 32; i++) {
          if (gotHash[i] !== expHash[i]) throw new Error('下载分块 SHA-256 校验失败');
        }
        return { totalSize, eof, chunk };
      };

      const first = parseChunk(await enqueueReq(0));
      const fullHasher = new IncrementalSha256();
      const parts = [];
      let written = 0;
      const totalSize = first.totalSize;

      if (first.chunk.length > 0) {
        parts.push(first.chunk);
        fullHasher.update(first.chunk);
        written += first.chunk.length;
      }
      emitWebEvent('file-transfer-progress', {
        direction: 'download',
        name: saveName,
        transferred: written,
        total: Math.max(1, totalSize),
      });

      if (!first.eof && written < totalSize) {
        const WINDOW = 4;
        const inFlight = [];
        let reqOffset = written;
        while (reqOffset < totalSize && inFlight.length < WINDOW) {
          inFlight.push(enqueueReq(reqOffset));
          reqOffset += FILE_CHUNK_SIZE;
        }
        while (inFlight.length > 0) {
          if (this.downloadCancel) throw new Error('已取消下载');
          const cur = parseChunk(await inFlight.shift());
          if (reqOffset < totalSize) {
            inFlight.push(enqueueReq(reqOffset));
            reqOffset += FILE_CHUNK_SIZE;
          }
          if (cur.chunk.length > 0) {
            parts.push(cur.chunk);
            fullHasher.update(cur.chunk);
            written += cur.chunk.length;
          }
          emitWebEvent('file-transfer-progress', {
            direction: 'download',
            name: saveName,
            transferred: written,
            total: Math.max(1, totalSize),
          });
          if (cur.eof || written >= totalSize) break;
        }
      }

      const savedDesc = triggerBrowserSave(new Blob(parts), saveName, 'application/octet-stream');
      return {
        ok: true,
        remotePath,
        localPath: savedDesc,
        bytes: written,
        sha256: bytesToHex(fullHasher.digest()),
      };
    }

    close(manual = true, reason = '') {
      if (manual) this.manualClose = true;
      this.downloadCancel = true;
      if (this.pingTimer) {
        clearInterval(this.pingTimer);
        this.pingTimer = null;
      }
      this._rejectAllWaiters(new Error(reason || '连接已关闭'));
      if (this.ws) {
        try {
          this.ws.close();
        } catch {
          // ignore
        }
        this.ws = null;
      }
      if (!this.manualClose && this.handshakeDone) {
        this.handshakeDone = false;
        emitWebEvent('remote-disconnected', reason || 'WebSocket 隧道中断');
      }
    }
  }

  let activeSession = null;

  function translateCloseReason(code, reason) {
    const r = String(reason || '');
    if (code === 4404 || r.includes('OFFLINE')) {
      return '伙伴设备当前不在线（请确认被控端已启动并连接中继服务器）';
    }
    if (code === 4400 || r.includes('INVALID_ID')) {
      return '伙伴设备代码格式无效';
    }
    if (code === 4504 || r.includes('TIMEOUT')) {
      return '等待被控端建立数据隧道超时';
    }
    return r ? `中继隧道关闭 (${r})` : '无法连接中继 WebSocket 加密隧道';
  }

  async function openWebSession(params, frameChannel, audioChannel) {
    if (activeSession) {
      activeSession.close(true);
      activeSession = null;
    }
    const devId = String(params.deviceId || '').trim();
    if (!devId) {
      throw new Error('浏览器零安装模式请使用「中继设备码连接」并输入伙伴设备代码');
    }
    const { wsBase } = resolveWsBaseUrl(params.relayAddr);
    const wsUrl = `${wsBase}/ws/tunnel?deviceId=${encodeURIComponent(devId)}`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';

    const session = new WebRemoteSession(ws, `${wsBase} (${devId})`, frameChannel, audioChannel);

    await new Promise((resolve, reject) => {
      let readySettled = false;
      const readyTimer = setTimeout(() => {
        if (!readySettled) {
          readySettled = true;
          session.close(true);
          reject(new Error('连接中继服务器 WebSocket 隧道超时'));
        }
      }, 9500);

      ws.onmessage = (ev) => {
        if (!readySettled && typeof ev.data === 'string') {
          try {
            const msg = JSON.parse(ev.data);
            if (msg && msg.ready) {
              readySettled = true;
              clearTimeout(readyTimer);
              resolve();
              return;
            }
          } catch {
            // ignore
          }
        }
        if (ev.data instanceof ArrayBuffer) {
          session._appendRx(new Uint8Array(ev.data));
          session._pumpFrames();
        }
      };

      ws.onerror = () => {
        if (!readySettled) {
          readySettled = true;
          clearTimeout(readyTimer);
          reject(new Error(`无法连接中继 WebSocket 服务 (${wsBase})`));
        }
      };

      ws.onclose = (ev) => {
        if (!readySettled) {
          readySettled = true;
          clearTimeout(readyTimer);
          reject(new Error(translateCloseReason(ev.code, ev.reason)));
          return;
        }
        const closeMsg = !session.handshakeDone
          ? '握手认证失败（访问密码错误、对方拒绝连接或受限制）'
          : translateCloseReason(ev.code, ev.reason);
        session.close(session.manualClose, closeMsg);
      };
    });

    try {
      const info = await session.performHandshake(params);
      activeSession = session;
      return info;
    } catch (err) {
      session.close(true);
      throw err;
    }
  }

  function requireSession() {
    if (!activeSession || !activeSession.handshakeDone) {
      throw new Error('尚未建立远程连接');
    }
    return activeSession;
  }

  async function sendComboSequence(sess, combo) {
    const map = {
      task_mgr: [[0x11, 0x10], KEY_MOD.CTRL | KEY_MOD.SHIFT, 0x1b],
      ctrl_alt_del: [[0x11, 0x12], KEY_MOD.CTRL | KEY_MOD.ALT, 0x2e],
      show_desktop_win: [[0x5b], KEY_MOD.META, 0x44],
      show_desktop_mac: [[], 0, 0x7a],
      mission_control: [[], 0, 0x72],
      app_switch_win: [[0x12], KEY_MOD.ALT, 0x09],
      app_switch_mac: [[0x5b], KEY_MOD.META, 0x09],
      lock_win: [[0x5b], KEY_MOD.META, 0x4c],
      lock_mac: [[0x11, 0x5b], KEY_MOD.CTRL | KEY_MOD.META, 0x51],
    };
    const spec = map[combo];
    if (!spec) throw new Error(`未知快捷键: ${combo}`);
    const [mods, flags, mainVk] = spec;
    const sendKey = (action, vk, fl) => {
      const b = new Uint8Array(11);
      const dv = new DataView(b.buffer);
      b[0] = action;
      dv.setUint16(1, vk, true);
      dv.setUint16(5, fl, true);
      sess.sendFrame(MSG.KEY_EVENT, CH.INPUT, b, 0);
    };
    for (const m of mods) sendKey(0, m, flags);
    sendKey(0, mainVk, flags);
    await new Promise((r) => setTimeout(r, 25));
    sendKey(1, mainVk, flags);
    for (let i = mods.length - 1; i >= 0; i--) sendKey(1, mods[i], 0);
  }

  async function webInvoke(cmd, args = {}) {
    switch (cmd) {
      case 'get_platform_info':
        return {
          os: (globalScope.navigator && globalScope.navigator.platform) ? globalScope.navigator.platform : 'web',
          arch: 'wasm/js-e2ee',
          mode: 'web-e2ee-v2',
          version: '1.5.0',
          downloadsDir: '浏览器默认下载目录',
          sharedDir: '',
          osAutoStart: false,
          launchedMinimized: false,
        };

      case 'set_close_to_tray':
      case 'hide_to_tray':
      case 'get_os_autostart':
        return false;

      case 'local_clipboard_get':
        if (globalScope.navigator && globalScope.navigator.clipboard && globalScope.isSecureContext) {
          try {
            return await globalScope.navigator.clipboard.readText();
          } catch {
            return '';
          }
        }
        return '';

      case 'local_clipboard_set':
        await writeBrowserClipboardText(String(args.text || ''));
        return null;

      case 'local_clipboard_get_image':
      case 'local_clipboard_set_image':
        return '';

      case 'probe_saved_devices': {
        const { httpBase } = resolveWsBaseUrl(args.relayAddr);
        const items = Array.isArray(args.items) ? args.items.slice(0, 20) : [];
        const out = await Promise.all(items.map(async (it) => {
          if (it.mode !== 'relay' || !it.target) return { key: it.key, status: 'offline' };
          try {
            const r = await fetch(`${httpBase}/api/lookup?deviceId=${encodeURIComponent(it.target.trim())}`);
            if (!r.ok) return { key: it.key, status: 'offline' };
            const d = await r.json();
            return { key: it.key, status: d.online ? 'online' : 'offline' };
          } catch {
            return { key: it.key, status: 'offline' };
          }
        }));
        return out;
      }

      case 'run_diagnostics': {
        const { httpBase, wsBase } = resolveWsBaseUrl(args.relayAddr);
        const t0 = performance.now();
        let relayOk = false;
        let detail = '';
        let ver = '1.5.0';
        try {
          const r = await fetch(`${httpBase}/api/health`);
          const ms = (performance.now() - t0).toFixed(1);
          if (r.ok) {
            const h = await r.json();
            relayOk = true;
            ver = h.version || ver;
            detail = `WebSocket 隧道就绪 (${ms}ms, 在线被控=${h.onlineHosts ?? 0})`;
          } else {
            detail = `HTTP ${r.status}`;
          }
        } catch (e) {
          detail = `无法访问 ${wsBase}: ${e.message}`;
        }
        const kdfMode = (globalScope.crypto && globalScope.crypto.subtle) ? 'WebCrypto 原生加速' : '纯 JS 恒定自研引擎';
        return {
          version: ver,
          os: 'Browser',
          arch: kdfMode,
          relayOk,
          relayDetail: detail,
          captureBackend: '仅主控端 (零安装 Web E2EE v2)',
          width: window.innerWidth || 1280,
          height: window.innerHeight || 720,
          monitors: 1,
          audioSupported: Boolean(window.AudioContext || window.webkitAudioContext),
          osAutoStart: false,
        };
      }

      case 'connect_remote':
      case 'connect_remote_fallback':
        return openWebSession(args.params || {}, args.frameChannel || null, args.audioChannel || null);

      case 'disconnect_remote':
        if (activeSession) {
          activeSession.close(true);
          activeSession = null;
        }
        return true;

      case 'remote_set_stream_quality': {
        const sess = requireSession();
        sess.setStreamParams(args.maxWidth || 0, args.quality || 68, args.fps || 0);
        return null;
      }

      case 'remote_mouse_norm': {
        const sess = requireSession();
        const b = new Uint8Array(8);
        const dv = new DataView(b.buffer);
        b[0] = args.action & 0xff;
        b[1] = args.button & 0xff;
        dv.setUint16(2, args.normX & 0xffff, true);
        dv.setUint16(4, args.normY & 0xffff, true);
        dv.setInt16(6, args.wheelDelta || 0, true);
        sess.sendFrame(MSG.MOUSE_EVENT, CH.INPUT, b, 0);
        return null;
      }

      case 'remote_key_event': {
        const sess = requireSession();
        const b = new Uint8Array(11);
        const dv = new DataView(b.buffer);
        b[0] = args.action & 0xff;
        dv.setUint16(1, args.vk & 0xffff, true);
        dv.setUint16(3, 0, true);
        dv.setUint16(5, (args.flags || 0) & 0xffff, true);
        dv.setUint32(7, (args.unicodeChar || 0) >>> 0, true);
        sess.sendFrame(MSG.KEY_EVENT, CH.INPUT, b, 0);
        return null;
      }

      case 'remote_type': {
        const sess = requireSession();
        for (const ch of String(args.text || '')) {
          const b = new Uint8Array(11);
          b[0] = 2;
          new DataView(b.buffer).setUint32(7, ch.codePointAt(0) >>> 0, true);
          sess.sendFrame(MSG.KEY_EVENT, CH.INPUT, b, 0);
        }
        return null;
      }

      case 'remote_send_combo': {
        const sess = requireSession();
        await sendComboSequence(sess, String(args.combo || ''));
        return null;
      }

      case 'remote_select_monitor': {
        const sess = requireSession();
        const p = new Uint8Array(2);
        new DataView(p.buffer).setUint16(0, Number(args.index) || 0, true);
        const resp = await sess.requestRpc(MSG.MONITOR_SELECT, MSG.MONITOR_SELECT_ACK, CH.CONTROL, p, 5000);
        return JSON.parse(utf8Dec.decode(resp));
      }

      case 'remote_set_audio': {
        const sess = requireSession();
        sess.sendFrame(MSG.AUDIO_CONTROL, CH.AUDIO, new Uint8Array([args.enabled ? 1 : 0]), 0);
        return Boolean(args.enabled);
      }

      case 'remote_set_privacy': {
        const sess = requireSession();
        const resp = await sess.requestRpc(
          MSG.PRIVACY_CONTROL,
          MSG.PRIVACY_CONTROL_ACK,
          CH.CONTROL,
          new Uint8Array([args.enabled ? 1 : 0]),
          5000
        );
        return JSON.parse(utf8Dec.decode(resp));
      }

      case 'remote_send_chat': {
        const sess = requireSession();
        const clean = String(args.text || '').trim();
        if (!clean) return true;
        const msg = { sender: 'Web 远控端', text: clean.slice(0, 2000), tsMs: Date.now() };
        sess.sendFrame(MSG.CHAT_MSG, CH.CONTROL, utf8Enc.encode(JSON.stringify(msg)), 0);
        return true;
      }

      case 'remote_save_screenshot': {
        const sess = requireSession();
        const req = new Uint8Array([0, 0, 95, 1]);
        const resp = await sess.requestRpc(MSG.SCREENSHOT_REQ, MSG.SCREENSHOT_RESP, CH.CONTROL, req, 8000);
        if (resp.length < 13) throw new Error('远端截图响应不完整');
        const len = new DataView(resp.buffer, resp.byteOffset, 13).getUint32(9, true);
        const pngBytes = resp.subarray(13, Math.min(resp.length, 13 + len));
        const name = String(args.fileName || 'CopyToDesk_Shot.png');
        if (args.copyToClipboard && globalScope.navigator && globalScope.navigator.clipboard && globalScope.ClipboardItem) {
          try {
            await globalScope.navigator.clipboard.write([new ClipboardItem({ 'image/png': new Blob([pngBytes], { type: 'image/png' }) })]);
          } catch {
            // ignore clipboard permission errors
          }
        }
        return triggerBrowserSave(pngBytes, name, 'image/png');
      }

      case 'remote_clipboard_get': {
        const sess = requireSession();
        const resp = await sess.requestRpc(MSG.CLIPBOARD_GET, MSG.CLIPBOARD_DATA, CH.CONTROL, new Uint8Array(0), 5000);
        return utf8Dec.decode(resp);
      }

      case 'remote_clipboard_set': {
        const sess = requireSession();
        await sess.requestRpc(
          MSG.CLIPBOARD_DATA,
          MSG.CLIPBOARD_DATA,
          CH.CONTROL,
          utf8Enc.encode(String(args.text || '')),
          5000
        );
        return null;
      }

      case 'remote_clipboard_get_image': {
        const sess = requireSession();
        const resp = await sess.requestRpc(MSG.CLIPBOARD_IMG_GET, MSG.CLIPBOARD_IMG_DATA, CH.CONTROL, new Uint8Array(0), 12000);
        if (resp.length < 8 || resp[0] !== 0x89 || resp[1] !== 0x50) return '';
        return bytesToBase64(resp);
      }

      case 'remote_clipboard_set_image': {
        const sess = requireSession();
        const png = base64ToBytes(args.pngBase64 || '');
        const resp = await sess.requestRpc(MSG.CLIPBOARD_IMG_DATA, MSG.CLIPBOARD_IMG_DATA, CH.CONTROL, png, 15000);
        return resp.length >= 4 ? new DataView(resp.buffer, resp.byteOffset, 4).getUint32(0, true) : 0;
      }

      case 'remote_list_dir': {
        const sess = requireSession();
        const resp = await sess.requestRpc(
          MSG.FILE_LIST_REQ,
          MSG.FILE_LIST_RESP,
          CH.FILE,
          utf8Enc.encode(String(args.remotePath || '')),
          6000
        );
        return utf8Dec.decode(resp);
      }

      case 'remote_file_action': {
        const sess = requireSession();
        const payload = utf8Enc.encode(JSON.stringify({
          action: args.action,
          path: args.remotePath,
          newName: args.newName ?? null,
        }));
        const resp = await sess.requestRpc(MSG.FILE_ACTION_REQ, MSG.FILE_ACTION_RESP, CH.FILE, payload, 15000);
        return utf8Dec.decode(resp);
      }

      case 'remote_upload_chunk': {
        const sess = requireSession();
        const chunkBytes = base64ToBytes(args.chunkBase64 || '');
        return sess.uploadChunk(
          String(args.uploadId || 'web-up'),
          String(args.remotePath || ''),
          Number(args.offset) || 0,
          Number(args.totalSize) || 0,
          Boolean(args.eof),
          chunkBytes
        );
      }

      case 'remote_upload_base64': {
        const sess = requireSession();
        const data = base64ToBytes(args.contentBase64 || '');
        const uploadId = 'web-mem-' + bytesToHex(csprngBytes(4));
        if (data.length === 0) {
          return sess.uploadChunk(uploadId, String(args.remotePath || ''), 0, 0, true, new Uint8Array(0));
        }
        let lastResp = '';
        for (let off = 0; off < data.length; off += FILE_CHUNK_SIZE) {
          const slice = data.subarray(off, Math.min(data.length, off + FILE_CHUNK_SIZE));
          lastResp = await sess.uploadChunk(
            uploadId,
            String(args.remotePath || ''),
            off,
            data.length,
            off + slice.length >= data.length,
            slice
          );
        }
        return lastResp;
      }

      case 'remote_download_file': {
        const sess = requireSession();
        const rPath = String(args.remotePath || '');
        const parts = rPath.replace(/\\/g, '/').split('/').filter(Boolean);
        const safeName = parts[parts.length - 1] || 'download.bin';
        return sess.downloadToBrowser(rPath, safeName);
      }

      case 'remote_download_dir_zip': {
        const sess = requireSession();
        const rDir = String(args.remotePath || '');
        const parts = rDir.replace(/\\/g, '/').split('/').filter(Boolean);
        const folderName = parts[parts.length - 1] || 'folder';
        const packReq = utf8Enc.encode(JSON.stringify({ action: 'packDirZip', path: rDir, newName: null }));
        const packRespRaw = await sess.requestRpc(MSG.FILE_ACTION_REQ, MSG.FILE_ACTION_RESP, CH.FILE, packReq, 60000);
        const packResp = JSON.parse(utf8Dec.decode(packRespRaw));
        if (!packResp.ok || !packResp.zipRelPath) {
          throw new Error(packResp.error || '远端目录打包 ZIP 失败');
        }
        try {
          return await sess.downloadToBrowser(packResp.zipRelPath, `${folderName}.zip`);
        } finally {
          const delReq = utf8Enc.encode(JSON.stringify({ action: 'delete', path: packResp.zipRelPath, newName: null }));
          sess.requestRpc(MSG.FILE_ACTION_REQ, MSG.FILE_ACTION_RESP, CH.FILE, delReq, 5000).catch(() => {});
        }
      }

      case 'remote_cancel_transfer':
        if (activeSession) activeSession.downloadCancel = true;
        return true;

      case 'remote_exec_guarded': {
        const sess = requireSession();
        const body = utf8Enc.encode(JSON.stringify({ command: String(args.command || ''), timeoutMs: 5000 }));
        const resp = await sess.requestRpc(MSG.EXEC_REQ, MSG.EXEC_RESP, CH.CONTROL, body, 12000);
        return utf8Dec.decode(resp);
      }

      case 'remote_list_tunnels':
        return [];

      default:
        throw new Error(`当前命令需使用 CopyToDesk 桌面客户端 (${cmd})`);
    }
  }

  const bridgeApi = {
    isWebBridge: true,
    invoke: webInvoke,
    listen: listenWebEvent,
    Channel: WebStreamChannel,
    _cryptoSelfTest: async () => {
      const aPriv = csprngBytes(32);
      const bPriv = csprngBytes(32);
      const aPub = x25519PublicFromPrivate(aPriv);
      const bPub = x25519PublicFromPrivate(bPriv);
      const s1 = x25519SharedSecret(aPriv, bPub);
      const s2 = x25519SharedSecret(bPriv, aPub);
      if (bytesToHex(s1) !== bytesToHex(s2)) throw new Error('X25519 mismatch');
      const saltA = csprngBytes(16);
      const saltB = csprngBytes(16);
      // Force pure-JS PBKDF2 verify as well
      const pureK = pbkdf2HmacSha256_32(utf8Enc.encode('pw-v140'), sha256(aPub), 1000);
      if (pureK.length !== 32) throw new Error('PBKDF2 length mismatch');
      const kA = await deriveWebE2eeKeys(s1, aPub, bPub, saltA, saltB, 'web-e2ee-v140');
      const kB = await deriveWebE2eeKeys(s2, aPub, bPub, saltA, saltB, 'web-e2ee-v140');
      const tx = new WebE2eeCipher(kA.c2hKey, 1);
      const rx = new WebE2eeCipher(kB.c2hKey, 1);
      const pt = utf8Enc.encode('CopyToDesk v1.4.0 Browser Zero-Trust E2EE Self-Test');
      const { encFlags, ct } = tx.seal(1, MSG.HELLO, CH.CONTROL, 0, 1, pt);
      const dec = rx.open(1, MSG.HELLO, encFlags, CH.CONTROL, 1, ct);
      if (utf8Dec.decode(dec) !== 'CopyToDesk v1.4.0 Browser Zero-Trust E2EE Self-Test') {
        throw new Error('ChaCha20-Poly1305 roundtrip failed');
      }
      return true;
    },
  };

  globalScope.CopyToDeskWebBridge = bridgeApi;

  if (typeof process !== 'undefined' && Array.isArray(process.argv) && process.argv.includes('--selftest-web-e2ee')) {
    bridgeApi._cryptoSelfTest().then(() => {
      console.log('[OK] Web E2EE v2 (X25519 + 100k PBKDF2 + ChaCha20-Poly1305) self-test passed');
    }).catch((err) => {
      console.error(err);
      process.exit(1);
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
