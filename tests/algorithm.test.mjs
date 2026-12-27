import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import {
  candidateCodesFromOcr,
  deriveMainKey,
  formatRegcode,
  makeMainRegcode,
  makeSubRegcode,
  normalizeMachineCode,
  repairOcrText,
} from '../algorithm.js';

const vectors = JSON.parse(fs.readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

test('主控示例输出与 Python 参考实现一致', () => {
  assert.equal(makeMainRegcode('DA4D-2B5A-AA6C-DB7A'), 'JD8C-2418-HBVG-NB4U');
});

test('分控示例输出与 Python 参考实现一致', () => {
  assert.equal(makeSubRegcode('8122-7567-1043-4063'), '1355325057201381');
});

test('48 组随机机器码同时通过主控与分控回归向量', () => {
  for (const item of vectors.cases) {
    assert.equal(makeMainRegcode(item.machineCode), item.main, `主控：${item.machineCode}`);
    assert.equal(makeSubRegcode(item.machineCode), item.sub, `分控：${item.machineCode}`);
  }
});

test('未加连字符的机器码也能直接计算', () => {
  assert.equal(makeMainRegcode('da4d2b5aaa6cdb7a'), 'JD8C-2418-HBVG-NB4U');
  assert.equal(makeSubRegcode('8122756710434063'), '1355325057201381');
});

test('主控 8 字符中间钥匙还原正确', () => {
  assert.equal(deriveMainKey('DA4D-2B5A-AA6C-DB7A'), 'M848vB8A');
});

test('机器码输入会去分隔符、转大写并按 4 位分组', () => {
  assert.equal(normalizeMachineCode(' da4d 2b5a aa6c db7a '), 'DA4D-2B5A-AA6C-DB7A');
  assert.equal(normalizeMachineCode('da4d-2b5a'), 'DA4D-2B5A');
  assert.equal(normalizeMachineCode('zz!!'), '');
});

test('OCR 修复只替换非十六进制字符，不破坏合法的 B/D', () => {
  assert.equal(repairOcrText('o1i5-z2g7-b8d9'), '0115-2267-B8D9');
  assert.equal(repairOcrText('DA4D-2B5A'), 'DA4D-2B5A');
});

test('OCR 能从标签和整段识别文字中提取机器码', () => {
  assert.deepEqual(
    candidateCodesFromOcr('机器码：DA4D-2B5A-AA6C-DB7A\n版本 12.1'),
    ['DA4D-2B5A-AA6C-DB7A'],
  );
  assert.deepEqual(candidateCodesFromOcr('O1I5 Z2G7 S5T7 89AB'), ['0115-2267-5577-89AB']);
  assert.deepEqual(candidateCodesFromOcr('序列号 DA4D2B5AAA6CDB7A 结束'), ['DA4D-2B5A-AA6C-DB7A']);
  assert.deepEqual(
    candidateCodesFromOcr('231G\n\n8122-7567-1043-4063\n\n下一行'),
    ['8122-7567-1043-4063'],
  );
  assert.equal(
    candidateCodesFromOcr('2316 8122-7567-1043-4063')[0],
    '8122-7567-1043-4063',
  );
  assert.deepEqual(candidateCodesFromOcr('没有可用的机器码'), []);
});

test('formatRegcode 按类型分发', () => {
  assert.equal(formatRegcode('main', 'DA4D-2B5A-AA6C-DB7A'), 'JD8C-2418-HBVG-NB4U');
  assert.equal(formatRegcode('sub', '8122-7567-1043-4063'), '1355325057201381');
});

test('两种算法都拒绝不足 16 位输入', () => {
  assert.throws(() => makeMainRegcode('1234-5678'), /格式不正确/);
  assert.throws(() => makeSubRegcode('1234-5678'), /16 位/);
});
