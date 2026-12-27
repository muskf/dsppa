#!/usr/bin/env python3
"""用仓库内两份 Python 参考实现生成 JS 算法回归向量。

运行：python3 tests/generate_vectors.py
依赖：pycryptodome（仅主控参考实现需要）
"""
import importlib.util
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    main_ref = load_module('main_reference', 'regcode_algorithm.py')
    sub_ref = load_module('sub_reference', '分控.py')
    rng = random.Random(20261227)
    cases = []
    for _ in range(48):
        raw = ''.join(rng.choice('0123456789ABCDEF') for _ in range(16))
        machine_code = f'{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:]}'
        cases.append({
            'machineCode': machine_code,
            'main': main_ref.make_regcode(machine_code),
            'sub': sub_ref.make_key(machine_code),
        })
    output = {
        'generatedBy': 'tests/generate_vectors.py',
        'seed': 20261227,
        'cases': cases,
    }
    (ROOT / 'tests' / 'vectors.json').write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8',
    )
    print(f'wrote {len(cases)} vectors')


if __name__ == '__main__':
    main()
