#!/usr/bin/env python3
"""Standalone zero-dependency verifier for 049-poly1305-boolean-circuits (RFC 8439, p = 2^130 - 5).
Verifies all 8 circuits on 128 vectors (including RFC 8439 Section 2.5.2 key/block KAT & max-value edges),
exact gate/AND/XOR/XNOR/NOT/GD/AD/dead-gate counts, and last-gate mutation must-fail control.
"""
import os, json, random

P130 = (1 << 130) - 5
CLAMP_MASK = 0x0ffffffc_0ffffffc_0ffffffc_0fffffff
ACTIVE_R_BITS = [i for i in range(128) if (CLAMP_MASK >> i) & 1]
RFC_KEY = bytes.fromhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
RFC_MSG = b'Cryptographic Forum Research Group'

def poly1305_ref(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], 'little') & CLAMP_MASK
    s = int.from_bytes(key32[16:32], 'little')
    acc = 0
    for off in range(0, len(msg), 16):
        n = int.from_bytes(msg[off:off+16] + b'\x01', 'little')
        acc = ((acc + n) * r) % P130
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

assert poly1305_ref(RFC_KEY, RFC_MSG).hex() == 'a8061dc1305136c6c22b8baf0c0127a9'

def eval_slp(path, kind, n_vecs=128, mutate_last=False):
    inps, outs, gates = [], [], []
    with open(path) as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith('#'): continue
            if s.startswith('Inputs:'): inps = s.split()[1:]
            elif s.startswith('Outputs:'): outs = s.split()[1:]
            else:
                op, dst, a, b = s.split()
                gates.append((op, dst, a, b))
    if mutate_last:
        op, dst, a, b = gates[-1]
        gates[-1] = ('XNOR' if op == 'XOR' else 'XOR', dst, a, b)

    rng = random.Random(20261211)
    M = (1 << n_vecs) - 1
    vals = {nm: 0 for nm in inps}
    exps = []
    for vi in range(n_vecs):
        bv = 1 << vi
        rv = (CLAMP_MASK if vi == 0 else (rng.getrandbits(128) & CLAMP_MASK))
        if kind == 'mul':
            av = (P130 - 1 if vi == 0 else ((1 << 130) - 1 if vi == 1 else rng.randrange(P130)))
            exps.append((av * rv) % P130)
            for i in range(130):
                if (av >> i) & 1: vals[f'x{i}'] |= bv
            for idx, bp in enumerate(ACTIVE_R_BITS):
                if (rv >> bp) & 1: vals[f'x{130 + idx}'] |= bv
        elif kind == 'step':
            accv = (P130 - 1 if vi == 0 else rng.randrange(P130))
            mv = ((1 << 128) - 1 if vi == 0 else rng.getrandbits(128))
            exps.append(((accv + mv + (1 << 128)) * rv) % P130)
            for i in range(130):
                if (accv >> i) & 1: vals[f'x{i}'] |= bv
            for i in range(128):
                if (mv >> i) & 1: vals[f'x{130 + i}'] |= bv
            for idx, bp in enumerate(ACTIVE_R_BITS):
                if (rv >> bp) & 1: vals[f'x{258 + idx}'] |= bv
        elif kind == 'mac1':
            if vi == 0:
                rv = int.from_bytes(RFC_KEY[:16], 'little') & CLAMP_MASK
                sv = int.from_bytes(RFC_KEY[16:32], 'little')
                mv = int.from_bytes(RFC_MSG[:16], 'little')
                exps.append(int.from_bytes(poly1305_ref(RFC_KEY, RFC_MSG[:16]), 'little'))
            else:
                mv = ((1 << 128) - 1 if vi == 1 else rng.getrandbits(128))
                sv = ((1 << 128) - 1 if vi == 1 else rng.getrandbits(128))
                exps.append(((((mv + (1 << 128)) * rv) % P130) + sv) & ((1 << 128) - 1))
            for i in range(128):
                if (mv >> i) & 1: vals[f'x{i}'] |= bv
            for idx, bp in enumerate(ACTIVE_R_BITS):
                if (rv >> bp) & 1: vals[f'x{128 + idx}'] |= bv
            for i in range(128):
                if (sv >> i) & 1: vals[f'x{234 + i}'] |= bv

    gd = {nm: 0 for nm in inps}
    ad = {nm: 0 for nm in inps}
    cnt = {'AND': 0, 'XOR': 0, 'XNOR': 0}
    for op, dst, a, b in gates:
        assert op in cnt, f'Disallowed gate {op}'
        cnt[op] += 1
        va, vb = vals[a], vals[b]
        if op == 'AND': vals[dst] = va & vb; ad[dst] = max(ad[a], ad[b]) + 1
        elif op == 'XOR': vals[dst] = va ^ vb; ad[dst] = max(ad[a], ad[b])
        else: vals[dst] = (va ^ vb) ^ M; ad[dst] = max(ad[a], ad[b])
        gd[dst] = max(gd[a], gd[b]) + 1

    ok = True
    n_out = len(outs)
    for vi in range(n_vecs):
        got = 0
        for i in range(n_out):
            if (vals[outs[i]] >> vi) & 1: got |= (1 << i)
        if got != exps[vi]:
            ok = False; break
    live = set(outs)
    for op, dst, a, b in reversed(gates):
        if dst in live: live.add(a); live.add(b)
    dead = sum(1 for _, dst, _, _ in gates if dst not in live)
    return ok, {
        'total_gates': len(gates), 'and': cnt['AND'], 'xor': cnt['XOR'], 'xnor': cnt['XNOR'], 'not': 0,
        'gate_depth': max(gd[o] for o in outs), 'and_depth': max(ad[o] for o in outs), 'dead_gates': dead
    }

def main():
    root = os.path.dirname(os.path.abspath(__file__))
    idx = json.load(open(os.path.join(root, 'circuits', 'index.json')))
    for e in idx:
        p = os.path.join(root, e['file'])
        ok, st = eval_slp(p, e['kind'], n_vecs=128, mutate_last=False)
        assert ok, f"FAIL {e['name']}"
        for k in ('total_gates', 'and', 'xor', 'xnor', 'not', 'gate_depth', 'and_depth', 'dead_gates'):
            assert st[k] == e[k], f"Mismatch {e['name']} {k}: {st[k]} != {e[k]}"
        ok_m, _ = eval_slp(p, e['kind'], n_vecs=16, mutate_last=True)
        assert not ok_m, f"Mutation control failed on {e['name']}"
        print(f"[PASS] {e['name']:34s} G={st['total_gates']:7d} A={st['and']:6d} GD={st['gate_depth']:4d} AD={st['and_depth']:3d} 128v+KAT+mut OK")
    print(f"ALL {len(idx)} POLY1305 CIRCUITS VERIFIED.")

if __name__ == '__main__':
    main()
