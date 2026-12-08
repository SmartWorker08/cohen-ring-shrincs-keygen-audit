#!/usr/bin/env python3
"""
Independent reproduction and keygen + block-verify-density audit of Bram Cohen's
layered-ring-hash-signatures (commit f879f21) against
BlockstreamResearch/SPHINCS-Parameters (commit b84af7a921639217e6f5e3368294bca5facd735a).
"""
import math
import multiprocessing
import os
import sys

# Windows compatibility shim: ring_is.py calls multiprocessing.get_context('fork') at import time
# even though final_nums.py never calls ring_is's pool.
_orig_get_context = multiprocessing.get_context
def _compat_get_context(method=None):
    if method == 'fork' and sys.platform == 'win32':
        return _orig_get_context('spawn')
    return _orig_get_context(method)
multiprocessing.get_context = _compat_get_context

WAVE6 = os.path.dirname(os.path.abspath(__file__))
COHEN_DIR = os.path.join(WAVE6, 'layered-ring-hash-signatures')
SPX_DIR = os.path.join(WAVE6, 'SPHINCS-Parameters')
os.environ['SPHINCS_PARAMETERS'] = SPX_DIR
sys.path.insert(0, COHEN_DIR)
sys.path.insert(0, SPX_DIR)

# 1. Run Cohen's unmodified final_nums.py live
print("=== 1. LIVE REPRODUCTION OF COHEN'S final_nums.py (f879f21 vs SPHINCS-Parameters@b84af7a9) ===")
import runpy
sys.argv = [os.path.join(COHEN_DIR, 'final_nums.py'), SPX_DIR]
runpy.run_path(os.path.join(COHEN_DIR, 'final_nums.py'), run_name='__main__')

# 2. Audit omitted keygen cost (kg), shrincs_search2.py:23 layer-order bug, and C/B block verify density
import shrincs_search as S
import shrincs_search2 as S2
M = S.M

base = M.spx_metrics(**S.BIP)
slh128s = M.spx_metrics(h=63, d=7, w=16, a=12, k=14)
sf_uxmss255_kg = 133631  # SHRINCS.md:367 stateful-only UXMSS-255 keygen compressions
# Blockstream HW benchmarks (4 hardware wallets signing 1,707,229 C in 43.28-94.98 s -> 17,974.6 - 39,446.1 C/s)
HW_RATE_FAST = 1707229 / 43.28
HW_RATE_SLOW = 1707229 / 94.98

print("\n=== 2. OMITTED KEYGEN COST (kg) & shrincs_search2.py:23 LAYER-ORDER BUG ===")
print(f"SLH-DSA-SHA2-128s baseline (SHRINCS.md:219 cap): kg = {slh128s['kg']:,} C | sg = {slh128s['sg']:,} C | sv_worst = {slh128s['sv_worst']:,} C")
print(f"SHRINCS draft stateless (5,777 B):               kg = {base['kg']:,} C (1.00x) | UXMSS-255 total kg = {base['kg']+sf_uxmss255_kg:,} C")

sets = [
    ("SHRINCS draft (5,777 B)", 5777, base['kg'], base['sg'], base['sv'], base['sv_worst'], [9,9,9,9,9], 35, 16, None),
    ("BGS-CC 1x (3,605 B, as-coded top=10)", 3605, S2.tree_cost(10, 30, 16), 1657174, 1335, 1335, [10,9,9,9], 30, 16, S2.tree_cost(9, 30, 16)),
    ("Ring 1x (3,429 B, as-coded top=10)", 3429, S2.tree_cost(10, 30, 16), 1702437, 1406, 1406, [10,9,9,9], 30, 16, S2.tree_cost(9, 30, 16)),
    ("Ring 8x (2,561 B, all layers=11, w=64)", 2561, S2.tree_cost(11, 22, 64), 13435055, 1570, 1570, [11,11,11], 22, 64, S2.tree_cost(11, 22, 64)),
]

for name, sig_b, kg, sg, sv_avg, sv_max, hs, l, w, kg_fixed in sets:
    t_fast = kg / HW_RATE_FAST
    t_slow = kg / HW_RATE_SLOW
    scan20_fast = 20 * t_fast / 60.0
    scan20_slow = 20 * t_slow / 60.0
    print(f"\n{name}:")
    print(f"  heights={hs}, w={w}, l={l}")
    print(f"  sl_root kg   = {kg:,} C ({kg/base['kg']:.2f}x draft, {'VIOLATES' if kg > slh128s['kg'] else 'MEETS'} SHRINCS.md:219 SLH-DSA-128s cap)")
    print(f"  UXMSS-255 kg = {kg+sf_uxmss255_kg:,} C ({(kg+sf_uxmss255_kg)/(base['kg']+sf_uxmss255_kg):.2f}x draft)")
    print(f"  HW wallet kg = {t_fast:.1f}-{t_slow:.1f} s/key | 20-key BIP-44 gap scan = {scan20_fast:.1f}-{scan20_slow:.1f} min")
    if kg_fixed is not None and kg_fixed != kg:
        print(f"  FIX (reverse heights -> [9,9,9,10]): sl_root kg = {kg_fixed:,} C ({kg_fixed/base['kg']:.2f}x draft, -50.0%, 0 B / 0 sv / +1 sg)")
        print(f"    Tradeoff: top-tree caching (SHRINCS.md:174) saves {kg_fixed:,} C ({100*kg_fixed/sg:.1f}% of sign) vs {kg:,} C ({100*kg/sg:.1f}% of sign)")

print("\n=== 3. EXACT BIP-360 P2MR 1-IN 2-OUT PRICING, 0xC2 CAP, AND WORST-CASE BLOCK VERIFY DENSITY (C/B) ===")
# 1-in, 2-out P2MR depth-1 pure-SHRINCS spend:
# Non-witness: version(4)+vin(1)+outpoint(36)+scriptSig(1)+seq(4)+vout(1)+2*(8+1+34)(86)+locktime(4) = 137 B = 548 WU
# Marker+flag: 2 WU
# Leaf script: 1B push(49: 1B flag + 48B SHRINCS pk) + 49B + OP_CHECKSIG(1) = 51 B; +1 B varint = 52 B
# Control block: 1B varint + 1B ctrl + 32B sibling = 34 B
# Sig element: sig_b + 1 B sighash (0xC2 mandatory explicit sighash) + 3 B varint
base_wu = 137 * 4 + 2  # 550 WU
p2tr_vb = 154  # 1-in 2-out P2TR key-path spend
block_wu = 4_000_000
for name, sig_b, kg, sg, sv_avg, sv_max, hs, l, w, _ in sets:
    elem_b = sig_b + 1  # +1 B explicit CHECKSIGMUX sighash
    wit_b = 1 + 3 + elem_b + 52 + 34
    wu = base_wu + wit_b
    vb = (wu + 3) // 4
    tx_per_blk = block_wu // wu
    cap_pct = 100.0 * p2tr_vb / vb
    # Worst-case block verification work (pure single-input density: 1 input = 41*4 + wit_b WU)
    inp_wu = 41 * 4 + wit_b
    max_inps_blk = (block_wu - 400) // inp_wu
    blk_verify_worst = max_inps_blk * sv_max
    blk_verify_avg = max_inps_blk * sv_avg
    cpb_worst = sv_max / sig_b
    cpb_avg = sv_avg / sig_b
    print(f"{name:38s}: elem={elem_b:4d} B (<=6000: {elem_b<=6000}) | {wu:4d} WU = {vb:4d} vB | {tx_per_blk:4d} tx/blk ({cap_pct:5.2f}% P2TR) | cpb_worst={cpb_worst:.3f} (avg {cpb_avg:.3f}) | worst-blk={blk_verify_worst/1e6:.2f}M C ({blk_verify_worst/(2792*((block_wu-400)//(164+1+3+5778+52+34))):.2f}x draft)")
