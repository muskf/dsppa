#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkPASystem (XiaoKe / 网络化整合版本 V12.1) 离线注册码算法还原
------------------------------------------------------------------
入口: LogicModule.dll!IsHardwareRegisterCodeRight  (int, 无参)
      读 RegCode.ini -> [RegCode] RegCode=XXXX-XXXX-XXXX-XXXX
      调 RegisterCheck.dll!RegisterCheck(机器码, 注册码) -> 0 表示通过
      IsHardwareRegisterCodeRight 返回 1 表示已注册, 0 表示未注册

本脚本实现 RegisterCheck() 内部"由机器码算出期望注册码"的完整算法。

用法: python3 regcode_algorithm.py "DA4D-2B5A-AA6C-DB7A"
依赖: pycryptodome (pip install pycryptodome)
"""
import base64
import sys

# ---------------------------------------------------------------- 常量
AES_KEY = bytes.fromhex('012a1005110112071b13a3080904061c')   # AES-128 key (both DLLs)
K2 = b'15hu893t'   # 3DES 第 2 个钥匙 (DES 解密)
K3 = b'24vu8w3t'   # 3DES 第 3 个钥匙 (DES 加密)

# 标准 AES S-box；但 RegisterCheck.dll 的初始化只拷贝了 255 字节
# (rep movsd 0x3f + movsw + movsb), 所以 S[0xFF] 保持为 0x00 而不是 0x16。
STANDARD_SBOX = bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16')
SBOX = bytearray(STANDARD_SBOX)
SBOX[0xFF] = 0x00      # 该 DLL 的实际表内容

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


# ---------------------------------------------------------------- AES 变体
def _expand_key(key: bytes):
    w = [key[i:i + 4] for i in range(0, 16, 4)]
    i = 4
    while len(w) < 44:
        t = bytearray(w[-1])
        if i % 4 == 0:
            t = bytearray(SBOX[b] for b in (t[1:] + t[:1]))
            t[0] ^= RCON[i // 4 - 1]
        w.append(bytes(a ^ b for a, b in zip(w[-4], t)))
        i += 1
    return [b''.join(w[4 * r:4 * r + 4]) for r in range(11)]


RK = _expand_key(AES_KEY)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def block_encrypt(block: bytes) -> bytes:
    """RegisterCheck 的 16 字节块加密 (state 4x5, 输入按行装入, 输出按列写出,
    轮函数同标准 AES-128; S[0xFF]=0)."""
    st = bytearray(20)
    for r in range(4):
        for c in range(4):
            st[r * 5 + c] = block[4 * r + c]

    def addk(k):
        for c in range(4):
            for r in range(4):
                st[r * 5 + c] ^= RK[k][4 * c + r]

    addk(0)
    for rnd in range(1, 11):
        for r in range(4):
            for c in range(4):
                st[r * 5 + c] = SBOX[st[r * 5 + c]]
        for row in range(1, 4):
            tmp = [st[row * 5 + ((c + row) & 3)] for c in range(4)]
            for c in range(4):
                st[row * 5 + c] = tmp[c]
        if rnd != 10:
            for col in range(4):
                a = [st[r * 5 + col] for r in range(4)]
                b = [_xtime(a[r]) ^ (_xtime(a[(r + 1) & 3]) ^ a[(r + 1) & 3])
                     ^ a[(r + 2) & 3] ^ a[(r + 3) & 3] for r in range(4)]
                for r in range(4):
                    st[r * 5 + col] = b[r]
        addk(rnd)
    out = bytearray(16)
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = st[r * 5 + c]
    # 0x10001ED5-0x10001EE5: 写回时若密文字节为 0x00, 该 DLL 会把它改成 0x61 ('a')
    for i in range(len(out)):
        if out[i] == 0:
            out[i] = 0x61
    return bytes(out)


# ---------------------------------------------------------------- 9 字符 -> 8 字符钥匙
def derive_key(mc: str) -> str:
    w = list(mc.replace('-', ' '))
    k = []
    for i in range(9):
        if i >= len(w) or w[i] == ' ':
            continue
        b = w[i + 10] if i + 10 < len(w) else '\0'
        v = (ord(w[i]) & ord(b)) if i % 2 == 0 else (ord(w[i]) ^ ord(b))
        if v < 0x30:
            v = 0x38          # '8'
        elif 0x39 < v < 0x41:
            v = 0x4d          # 'M'
        elif 0x5a < v < 0x61:
            v = 0x6e          # 'n'
        k.append(chr(v & 0xff))
    return ''.join(k)


# ---------------------------------------------------------------- 主流程
def make_regcode(mc: str) -> str:
    from Crypto.Cipher import DES3

    # 1) 19 字符机器码: '-' -> ' ', ANSI, 零填充到 32 字节, 分两块做块加密
    buf = mc.replace('-', ' ').encode('latin-1')[:32].ljust(32, b'\0')
    ct = block_encrypt(buf[:16]) + block_encrypt(buf[16:32])

    # 2) 3DES-EDE (ECB) : E(K1) -> D(K2) -> E(K3), PKCS#5 填充
    k1 = derive_key(mc)          # 例: "M848vB8A" (8 字节)
    tdes = DES3.new((k1 + '15hu893t' + '24vu8w3t').encode('latin-1'), DES3.MODE_ECB)
    pad = 8 - (len(ct) % 8)
    out = tdes.encrypt(ct + bytes([pad]) * pad)     # 40 字节

    # 3) Base64 -> 56 字符
    B = base64.b64encode(out).decode('ascii')

    # 4) 在偶数下标 B[0],B[2],... 之后依次插入钥匙的 8 个字符 -> 64 字符
    S, cnt = '', 0
    for i, ch in enumerate(B):
        S += ch
        if i % 2 == 0 and cnt < 8:
            S += k1[cnt]
            cnt += 1

    # 5) 从 S[2] 起过滤/映射: 小写->大写 (o->D), 大写 O->M, 数字 1-9 保留 ('0' 丢弃)
    #    长度到 4/9/14 时补 '-', 总长到 19 停止
    T = ''
    for idx in range(2, len(S)):
        if len(T) >= 19:
            break
        c = S[idx]
        if 'a' <= c <= 'z':
            T += 'D' if c == 'o' else chr(ord(c) - 0x20)
        elif '1' <= c <= '9':
            T += c
        elif 'A' <= c <= 'Z':
            T += 'M' if c == 'O' else c
        if len(T) in (4, 9, 14):
            T += '-'
    return T


if __name__ == '__main__':
    for m in (sys.argv[1:] or ['DA4D-2B5A-AA6C-DB7A']):
        print(m, '->', make_regcode(m))
