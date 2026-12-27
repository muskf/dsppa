#!/usr/bin/env python3
"""DSPPA 网络化寻呼分控 注册码生成器

逆向结论（EncryptCheck.dll!encryptcheck）：
  程序调用 encryptcheck(机器码, 用户输入)，函数要求
      机器码 == transform(用户输入)
  所以  注册码 = transform^-1(机器码去掉分隔符后的 16 位 hex)。

  transform(16 hex) -> 16 hex:
      dec  = hex 解码 -> 8 字节
      perm = [swap_nibbles(dec[i]) for i in (7,2,1,4,3,6,5,0)]
      x    = [perm[k] ^ k for k in range(8)]
      out  = 每字节按「低半字节、高半字节」输出大写 hex
"""
import sys

ORDER = (7, 2, 1, 4, 3, 6, 5, 0)

def make_key(machine_code: str) -> str:
    s = machine_code.strip().replace('-', '').replace(' ', '').upper()
    if len(s) != 16:
        raise SystemExit('机器码应为 16 位十六进制字符')
    x = [int(s[2*i+1] + s[2*i], 16) for i in range(8)]
    perm = [b ^ k for k, b in enumerate(x)]
    dec = [0] * 8
    for k, i in enumerate(ORDER):
        dec[i] = ((perm[k] & 0x0F) << 4) | (perm[k] >> 4)
    return ''.join('%02X' % b for b in dec)

if __name__ == '__main__':
    mc = sys.argv[1] if len(sys.argv) > 1 else '8122-7567-1043-4063'
    print('machine:', mc)
    print('key    :', make_key(mc))
