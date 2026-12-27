/**
 * DSPPA 注册码算法（浏览器 / Node 共用）
 *
 * 主控：网络化整合版本 V12.1（由 regcode_algorithm.py 移植）
 * 分控：网络化寻呼分控（由 分控.py 移植）
 *
 * 本文件不依赖第三方库，所有计算均在浏览器本地完成。
 */

const MAIN_AES_KEY = hexToBytes('012a1005110112071b13a3080904061c');
const K2 = '15hu893t';
const K3 = '24vu8w3t';

const STANDARD_SBOX = hexToBytes(
  '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0' +
  'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275' +
  '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf' +
  'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2' +
  'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb' +
  'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08' +
  'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e' +
  'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16'
);
const SBOX = Uint8Array.from(STANDARD_SBOX);
SBOX[0xff] = 0x00; // RegisterCheck.dll 的 S-box 末字节保持为 0

const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function xorByte(a, b) {
  return (a ^ b) & 0xff;
}

function xtime(a) {
  return a & 0x80 ? ((a << 1) ^ 0x1b) & 0xff : (a << 1) & 0xff;
}

function expandMainKey(key) {
  const w = [];
  for (let i = 0; i < 16; i += 4) w.push(Array.from(key.slice(i, i + 4)));
  let i = 4;
  while (w.length < 44) {
    let t = w[w.length - 1].slice();
    if (i % 4 === 0) {
      t = [t[1], t[2], t[3], t[0]].map((b) => SBOX[b]);
      t[0] ^= RCON[i / 4 - 1];
    }
    w.push(w[w.length - 4].map((b, j) => xorByte(b, t[j])));
    i += 1;
  }
  return Array.from({ length: 11 }, (_, round) => w.slice(round * 4, round * 4 + 4).flat());
}

const MAIN_ROUND_KEYS = expandMainKey(MAIN_AES_KEY);

function mainBlockEncrypt(block) {
  const st = new Uint8Array(20);
  for (let r = 0; r < 4; r += 1) {
    for (let c = 0; c < 4; c += 1) st[r * 5 + c] = block[4 * r + c];
  }

  const addRoundKey = (round) => {
    for (let c = 0; c < 4; c += 1) {
      for (let r = 0; r < 4; r += 1) st[r * 5 + c] ^= MAIN_ROUND_KEYS[round][4 * c + r];
    }
  };

  addRoundKey(0);
  for (let round = 1; round <= 10; round += 1) {
    for (let r = 0; r < 4; r += 1) {
      for (let c = 0; c < 4; c += 1) st[r * 5 + c] = SBOX[st[r * 5 + c]];
    }
    for (let row = 1; row < 4; row += 1) {
      const tmp = Array.from({ length: 4 }, (_, c) => st[row * 5 + ((c + row) & 3)]);
      for (let c = 0; c < 4; c += 1) st[row * 5 + c] = tmp[c];
    }
    if (round !== 10) {
      for (let col = 0; col < 4; col += 1) {
        const a = Array.from({ length: 4 }, (_, r) => st[r * 5 + col]);
        const b = Array.from({ length: 4 }, (_, r) => (
          xtime(a[r]) ^ xtime(a[(r + 1) & 3]) ^ a[(r + 1) & 3] ^
          a[(r + 2) & 3] ^ a[(r + 3) & 3]
        ));
        for (let r = 0; r < 4; r += 1) st[r * 5 + col] = b[r];
      }
    }
    addRoundKey(round);
  }

  const out = new Uint8Array(16);
  for (let r = 0; r < 4; r += 1) {
    for (let c = 0; c < 4; c += 1) out[4 * c + r] = st[r * 5 + c];
  }
  for (let i = 0; i < 16; i += 1) if (out[i] === 0) out[i] = 0x61;
  return out;
}

/** 将主控机器码还原为 8 字符 DES 钥匙。 */
export function deriveMainKey(machineCode) {
  const w = Array.from(machineCode.replaceAll('-', ' '));
  let key = '';
  for (let i = 0; i < 9; i += 1) {
    if (i >= w.length || w[i] === ' ') continue;
    const next = i + 10 < w.length ? w[i + 10] : '\0';
    let v = i % 2 === 0
      ? w[i].charCodeAt(0) & next.charCodeAt(0)
      : w[i].charCodeAt(0) ^ next.charCodeAt(0);
    if (v < 0x30) v = 0x38;
    else if (v > 0x39 && v < 0x41) v = 0x4d;
    else if (v > 0x5a && v < 0x61) v = 0x6e;
    key += String.fromCharCode(v & 0xff);
  }
  return key;
}

// ------------------------------------------------------------------ DES / 3DES
// 纯 JS DES，仅用于复现原程序固定钥匙的 3DES-EDE（ECB）步骤。

const DES_IP = [
  58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_FP = [
  40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const DES_E = [
  32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P = [
  16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];
const DES_PC1 = [
  57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
  59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
  31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
  29, 21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2 = [
  14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
  26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
  51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_SBOXES = [
  [
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  ],
  [
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  ],
  [
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  ],
  [
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  ],
  [
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  ],
  [
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  ],
  [
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  ],
  [
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
  ],
];

function bytesToBits(bytes) {
  const bits = new Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i += 1) {
    for (let b = 0; b < 8; b += 1) bits[i * 8 + b] = (bytes[i] >> (7 - b)) & 1;
  }
  return bits;
}

function bitsToBytes(bits) {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i += 1) {
    let byte = 0;
    for (let b = 0; b < 8; b += 1) byte = (byte << 1) | bits[i * 8 + b];
    out[i] = byte;
  }
  return out;
}

function permute(bits, table) {
  return table.map((position) => bits[position - 1]);
}

function rotateLeft(bits, amount) {
  return bits.slice(amount).concat(bits.slice(0, amount));
}

function desSubkeys(keyBytes) {
  const keyBits = permute(bytesToBits(keyBytes), DES_PC1);
  let c = keyBits.slice(0, 28);
  let d = keyBits.slice(28);
  return DES_SHIFTS.map((shift) => {
    c = rotateLeft(c, shift);
    d = rotateLeft(d, shift);
    return permute(c.concat(d), DES_PC2);
  });
}

function desFeistel(right, roundKey) {
  const expanded = permute(right, DES_E);
  const mixed = expanded.map((bit, i) => bit ^ roundKey[i]);
  const substituted = [];
  for (let box = 0; box < 8; box += 1) {
    const chunk = mixed.slice(box * 6, box * 6 + 6);
    const row = (chunk[0] << 1) | chunk[5];
    const col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4];
    const value = DES_SBOXES[box][row * 16 + col];
    for (let bit = 3; bit >= 0; bit -= 1) substituted.push((value >> bit) & 1);
  }
  return permute(substituted, DES_P);
}

function desCryptBlock(block, subkeys) {
  const bits = permute(bytesToBits(block), DES_IP);
  let left = bits.slice(0, 32);
  let right = bits.slice(32);
  for (const roundKey of subkeys) {
    const f = desFeistel(right, roundKey);
    const nextRight = left.map((bit, i) => bit ^ f[i]);
    left = right;
    right = nextRight;
  }
  return bitsToBytes(permute(right.concat(left), DES_FP));
}

function desEncryptBlock(block, key) {
  return desCryptBlock(block, desSubkeys(key));
}

function desDecryptBlock(block, key) {
  return desCryptBlock(block, desSubkeys(key).slice().reverse());
}

function asciiBytes(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

function tripleDesEncryptBlock(block, k1, k2, k3) {
  // PyCryptodome DES3 的 ECB 加密：E_K3(D_K2(E_K1(block)))
  return desEncryptBlock(desDecryptBlock(desEncryptBlock(block, k1), k2), k3);
}

function concatBytes(...arrays) {
  const out = new Uint8Array(arrays.reduce((sum, a) => sum + a.length, 0));
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function base64Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const triple = (a << 16) | (b << 8) | c;
    out += alphabet[(triple >> 18) & 63];
    out += alphabet[(triple >> 12) & 63];
    out += i + 1 < bytes.length ? alphabet[(triple >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? alphabet[triple & 63] : '=';
  }
  return out;
}

/** 主控：网络化整合版本 V12.1 注册码。 */
export function makeMainRegcode(machineCode) {
  const normalized = normalizeMachineCode(machineCode);
  if (!/^[0-9A-F]{4}(?:-[0-9A-F]{4}){3}$/.test(normalized)) throw new Error('主控机器码格式不正确');
  const buf = new Uint8Array(32);
  const replaced = normalized.replaceAll('-', ' ');
  for (let i = 0; i < Math.min(32, replaced.length); i += 1) buf[i] = replaced.charCodeAt(i) & 0xff;

  const ciphertext = concatBytes(mainBlockEncrypt(buf.slice(0, 16)), mainBlockEncrypt(buf.slice(16, 32)));
  const key1 = deriveMainKey(normalized);
  if (key1.length !== 8) throw new Error('主控机器码格式不正确');

  const k1 = asciiBytes(key1);
  const k2 = asciiBytes(K2);
  const k3 = asciiBytes(K3);
  const padLength = 8 - (ciphertext.length % 8);
  const padded = new Uint8Array(ciphertext.length + padLength);
  padded.set(ciphertext);
  padded.fill(padLength, ciphertext.length);

  const encrypted = new Uint8Array(padded.length);
  for (let offset = 0; offset < padded.length; offset += 8) {
    const out = tripleDesEncryptBlock(padded.slice(offset, offset + 8), k1, k2, k3);
    encrypted.set(out, offset);
  }

  const encoded = base64Encode(encrypted);
  let interleaved = '';
  let count = 0;
  for (let i = 0; i < encoded.length; i += 1) {
    interleaved += encoded[i];
    if (i % 2 === 0 && count < 8) {
      interleaved += key1[count];
      count += 1;
    }
  }

  let result = '';
  for (let i = 2; i < interleaved.length && result.length < 19; i += 1) {
    const ch = interleaved[i];
    const code = ch.charCodeAt(0);
    if (code >= 0x61 && code <= 0x7a) result += ch === 'o' ? 'D' : ch.toUpperCase();
    else if (code >= 0x31 && code <= 0x39) result += ch;
    else if (code >= 0x41 && code <= 0x5a) result += ch === 'O' ? 'M' : ch;
    if (result.length === 4 || result.length === 9 || result.length === 14) result += '-';
  }
  if (result.length !== 19) throw new Error('当前机器码无法生成主控注册码');
  return result;
}

// ------------------------------------------------------------------ 分控
const SUB_ORDER = [7, 2, 1, 4, 3, 6, 5, 0];

/** 分控：网络化寻呼分控注册码。 */
export function makeSubRegcode(machineCode) {
  const normalized = normalizeMachineCode(machineCode).replaceAll('-', '');
  if (!/^[0-9A-F]{16}$/.test(normalized)) throw new Error('分控机器码应为 16 位十六进制字符');
  const x = Array.from({ length: 8 }, (_, i) => (
    Number.parseInt(normalized[2 * i + 1] + normalized[2 * i], 16)
  ));
  const perm = x.map((byte, i) => byte ^ i);
  const dec = new Array(8).fill(0);
  SUB_ORDER.forEach((index, k) => {
    const byte = perm[k];
    dec[index] = ((byte & 0x0f) << 4) | (byte >> 4);
  });
  return dec.map((byte) => byte.toString(16).toUpperCase().padStart(2, '0')).join('');
}

/** 去除分隔符并输出 XXXX-XXXX-XXXX-XXXX；无效字符会被丢弃。 */
export function normalizeMachineCode(value) {
  const hex = String(value ?? '').toUpperCase().replace(/[^0-9A-F]/g, '').slice(0, 16);
  return hex.replace(/(.{4})(?=.)/g, '$1-');
}

/** 把 OCR 常见的非十六进制误识字符还原为十六进制。 */
export function repairOcrText(value) {
  const map = { O: '0', Q: '0', I: '1', L: '1', J: '1', S: '5', Z: '2', G: '6', T: '7', U: '0' };
  return String(value ?? '')
    .toUpperCase()
    .replace(/[OQILJSZGTU]/g, (ch) => map[ch] ?? ch);
}

export function candidateCodesFromOcr(text) {
  const repaired = repairOcrText(text);
  const candidates = [];
  const add = (raw) => {
    const code = normalizeMachineCode(raw);
    if (/^[0-9A-F]{4}(?:-[0-9A-F]{4}){3}$/.test(code) && !candidates.includes(code)) candidates.push(code);
  };

  // 最优先匹配带连字符的标准 4-4-4-4 写法，避免同一行前面的短噪声截走候选。
  const hyphenated = repaired.match(
    /(?<![0-9A-F])[0-9A-F]{4}(?:[ \t]*[-–—][ \t]*[0-9A-F]{4}){3}(?![0-9A-F])/g,
  ) ?? [];
  hyphenated.forEach(add);

  // 再匹配空格、冒号等其他分隔符的 4-4-4-4 写法。
  const grouped = repaired.match(/[0-9A-F]{4}(?:[ \t\u00a0\u3000—–_.:：-]{1,6}[0-9A-F]{4}){3}/g) ?? [];
  grouped.forEach(add);

  // 其次匹配没有分隔符、且前后没有相邻十六进制字符的 16 位机器码。
  const compact = repaired.match(/(?<![0-9A-F])[0-9A-F]{16}(?![0-9A-F])/g) ?? [];
  compact.forEach(add);

  // 最后逐行清理非十六进制字符，兼容 OCR 在分组内部多读/少读分隔符的情况。
  for (const line of repaired.split(/\r?\n/)) {
    for (const run of line.split(/[^0-9A-F]+/)) {
      if (run.length === 16) add(run);
    }
  }
  return candidates;
}

export function formatRegcode(kind, machineCode) {
  const normalized = normalizeMachineCode(machineCode);
  return kind === 'sub' ? makeSubRegcode(normalized) : makeMainRegcode(normalized);
}
