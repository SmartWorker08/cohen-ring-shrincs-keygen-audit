# Bram Cohen's Layered-Ring Stateless Signatures for SHRINCS: Omitted Keygen Cost (`9.91x` on 8x Ring), `shrincs_search2.py:23` Layer-Order Bug, and Worst-Case Block Verification Density (`C/B`)

- **Pathways Lead ID:** `lead_0mxeg810wab2bc63189e6fab5` (`case_id: signatures`, signer `bc1qlu2d87c6664yd98etlfrn0sszeyfzc7mdtesah`, handle `cool-turtle`, `lead_sha256: 4b990ca5c8d670bd4748aea878021841d73cebbfe852a009a3dc50f7f38ecbc2`)
- **Pathways Lead API:** https://pathwaysbtc.com/api/leads/lead_0mxeg810wab2bc63189e6fab5
- **Date:** 2026-12-08
- **Reproduced commits:**
  - `bramcohen/layered-ring-hash-signatures` commit `f879f21` (`https://github.com/bramcohen/layered-ring-hash-signatures/commit/f879f21`)
  - `BlockstreamResearch/SPHINCS-Parameters` commit `b84af7a921639217e6f5e3368294bca5facd735a` (`https://github.com/BlockstreamResearch/SPHINCS-Parameters/commit/b84af7a921639217e6f5e3368294bca5facd735a`)

---

## 1. Executive Summary & What Is New

Building on `lead_0mxe76i7d76487f819947d4f7` (verified, reproducing Cohen's signature sizes and P2MR vbytes), we ran Cohen's unmodified `final_nums.py` at `f879f21` against `SPHINCS-Parameters@b84af7a9` and audited the underlying hypertree cost model (`shrincs_search2.py` vs `M.spx_metrics`). All four signature sizes reproduce (`5,777 / 3,605 / 3,429 / 2,561 B`), **but two material, unreported costs break the stated comparison with the SHRINCS draft (`SHRINCS.md:219`)**:

1. **Omitted Keygen Cost (`kg`) & `shrincs_search2.py:23` Top-Layer Ordering Bug:**
   - `SHRINCS.md:219` explicitly constrains SHRINCS's stateless parameter set to keep **key-generation cost (`kg`), average signing cost (`sg`), and worst-case verification cost (`sv_worst`)** below FIPS 205 `SLH-DSA-SHA2-128s` (`kg = 292,351` SHA-256 compressions).
   - Cohen's `shrincs_search2.py` and `final_nums.py` optimize only `(size, sg, sv)` and **never compute or constrain `kg` (`tree_cost(hs[0], l, w)`)**.
   - **8x Ring (`2,561 B`, `ht=(33, 3, 64, 0, 985)`, `heights=[11, 11, 11]`, `w=64`, `l=22`):** `sl_root` keygen is **`2,897,919` compressions — `9.91x` the SHRINCS draft (`292,351 C`) and `9.91x` `SLH-DSA-SHA2-128s`**, pushing total `UXMSS-255` SHRINCS keygen from `425,982 C` to **`3,031,550 C` (`7.12x`)**. Unlike stateless signing (paid only after state loss), `sl_root` keygen (`SHRINCS.md:2947`) runs on **every address creation and every BIP-44 gap-limit scan even when stateful signing is intact**. Using Blockstream's published hardware-wallet SHA-256 throughput (4 hardware wallets signing `1,707,229 C` in `43.28–94.98 s` -> `17,975–39,446 C/s`), the 8x Ring requires **`73.5–161.2 s` per single key** and **`24.5–53.7 minutes` for a standard 20-key BIP-44 restore scan** before signing a single transaction.
   - **1x Ring (`3,429 B`) & BGS-CC 1x (`3,605 B`, `ht=(37, 4, 16, 2, 225)`):** `shrincs_search2.py:23` (`heights(37, 4) -> [10, 9, 9, 9]`) places the height-10 layer at the **top** (`hs[0]`, confirmed by `sg` subtracting `hs[0]` as `c_top_saved`), pushing `sl_root` keygen to **`500,735 C` (`1.71x` SHRINCS draft & `SLH-DSA-128s`, violating `SHRINCS.md:219`)**. Reversing `heights(h, d)` to **`[9, 9, 9, 10]`** cuts keygen **50.0% to `250,367 C` (`0.86x` draft — faster than the draft)** with **`0 B` size change, `0` verify change, and `+1` signing compression (`0.00006%`)**, trading away half of top-tree cache savings (`14.7–15.1%` vs `29.4–30.2%` of signing).

2. **Worst-Case Block Verification Density (`C/B`) Reverses Cohen's "Same Verification" Claim on the 8x Ring:**
   - Cohen compares per-signature verify compressions (`1,570 = 0.995x` vs draft average `1,578`).
   - Because Bitcoin blocks are **byte-bounded (`4,000,000 WU`)**, shrinking signatures `2.26x` (`5,777 -> 2,561 B`) while holding verify work flat raises per-byte verify density to **`0.613 C/B`** — **`1.27x` higher than the SHRINCS draft's worst case (`0.483 C/B`) and `2.24x` higher than draft average (`0.273 C/B`)**.
   - A worst-case full 4M-WU block of `2,561 B` Ring inputs requires **`2.23M` SHA-256 compressions/block (`1.20x` SHRINCS draft's worst-case `1.85M C/block`)**. By contrast, `BGS-CC 1x` (`0.370 C/B`, `1.38M C/block = 0.75x`) and `Ring 1x` (`0.410 C/B`, `1.53M C/block = 0.82x`) strictly *reduce* worst-case block verification.

---

## 2. Full Checklist Verification (Items 1a–1f)

### 1a. Live Reproduction (`f879f21` vs `SPHINCS-Parameters@b84af7a9`)
Exact numbers reproduced by running Cohen's unmodified `final_nums.py` (full verbatim output in `cohen_audit_output.txt`):

| Scheme | Sig Size (B) | Sign Compressions (Ratio) | Verify Avg / Worst (Ratio vs Avg) | `sl_root` Keygen (Ratio vs Draft) | `C/B` Worst | Worst-Case Block Verify |
|---|---:|---:|---:|---:|---:|---:|
| **SHRINCS draft (BIP)** | `5,777` (`5,776+1`) | `1,707,229` (`1.000x`) | `1,578` / `2,792` (`1.000x`) | `292,351` (`1.00x`) | `0.483` | `1.85M C` (`1.00x`) |
| **BGS-CC 1x** | `3,605` | `1,657,174` (`0.971x`) | `1,335` / `1,335` (`0.846x`) | `500,735` (`1.71x`) -> **`250,367` (`0.86x` fixed)** | `0.370` | `1.38M C` (`0.75x`) |
| **Ring 1x (`nmax=2` / `3`)** | `3,429` | `1,682,902` (`0.986x`) / `1,702,437` (`0.997x`) | `1,406` / `1,406` (`0.891x`) | `500,735` (`1.71x`) -> **`250,367` (`0.86x` fixed)** | `0.410` | `1.53M C` (`0.82x`) |
| **Ring 8x (`nmax=3`)** | `2,561` | `13,435,055` (`7.870x`) | `1,570` / `1,570` (`0.995x`) | **`2,897,919` (`9.91x`)** | **`0.613`** | **`2.23M C` (`1.20x`)** |

*(Note: `final_nums.py` prints `5,776` for `BIP` because `M.spx_metrics` omits the 1-byte SHRINCS indicator `0xFF`, whereas `3,605`, `3,429`, and `2,561` include `+1`.)*

### 1b. Exact BIP-360 P2MR 1-in, 2-out Pricing & `0xC2` Cap
Using 137 B non-witness (`548 WU`) + 2 WU marker/flag + depth-1 P2MR witness (`1 B` count + `3 B` varint + `sig_b + 1 B` explicit `0xC2` sighash + `52 B` leaf script `OP_PUSHBYTES_49 <flag||48B pk> OP_CHECKSIG` + `34 B` control block) vs `154 vB` P2TR key-path:
- **SHRINCS draft (`5,777 B`):** `5,778 B` stack element (`<= 6,000 B`), `6,418 WU = 1,605 vB`, `623 tx/block` (`9.60%` of P2TR).
- **BGS-CC 1x (`3,605 B`):** `3,606 B` element (`<= 6,000 B`), `4,246 WU = 1,062 vB`, `942 tx/block` (`14.50%` of P2TR).
- **Ring 1x (`3,429 B`):** `3,430 B` element (`<= 6,000 B`), `4,070 WU = 1,018 vB`, `982 tx/block` (`15.13%` of P2TR).
- **Ring 8x (`2,561 B`):** `2,562 B` element (`<= 6,000 B`), `3,202 WU = 801 vB`, `1,249 tx/block` (`19.23%` of P2TR).

### 1c. Signing & Keygen Wall-Clock Time (Laptop vs Hardware Wallet)
- **Laptop (`~10M` SHA-256 C/s single-core / SHA-NI):** Draft signs in `~0.17 s`; Ring 8x (`13.44M C`) signs in `~1.34 s`, keygens in `~0.29 s`.
- **Hardware wallets (Blockstream 4-device benchmark: `43.28–94.98 s` for `1.71M C` -> `17,975–39,446 C/s`):**
  - **Signing:** Draft `43.3–95.0 s`; Ring 8x (`7.87x`) **`340.6–747.4 s` (`5.7–12.5 min`) per signature**.
  - **Keygen (new finding):** Draft `7.4–16.3 s/key` (`2.5–5.4 min` per 20-key scan); Ring 8x (`9.91x`) **`73.5–161.2 s/key` (`24.5–53.7 min` per 20-key BIP-44 gap scan)**; Ring 1x / BGS-CC 1x `12.7–27.9 s/key` as coded, dropping to **`6.3–13.9 s/key`** with `[9,9,9,10]`.

### 1d. Security Model & Outside Review
- **Approximate count, not a proof:** `paper/ring-fts.tex` §7 explicitly warns that `RingExact` is a layer-by-layer Markov approximation validated against sampling only up to depth `D = 11` (a quarter of `D = 44`), tracks at most `nmax = 3` concurrent signatures on a route (repo Issue #6 showed `nmax=2 -> 3` + direct averaging already consumed `0.63` of the `1.0`-bit margin on Ring 1x, leaving `~0.37 bits` with `nmax=4` unmeasured), and has no formal SPHINCS+-style reduction (nor quantum/multi-target analysis of `15.94–19.43` retry bits).
- **Outside review:** Neither the layered ring nor BGS-CC has formal peer-reviewed cryptanalysis or NIST standardization (whereas SHRINCS's draft stateless path reuses standardized FIPS 205 SLH-DSA algorithms).

### 1e. Noncanonical Signatures & Bitcoin Protocol Impact
- In both Cohen's Ring and WOTS+C/BGS-CC, any 32-bit counter passing the retry threshold produces a distinct valid signature (`~2^{32-15.40} ≈ 99.5k` valid counters per message on Ring 1x; `~6.1k` on Ring 8x). This is **signer-only** non-canonicality (third-party re-grinding requires forging ~`2^128`), so SegWit `txid` (`BIP-141`) is unaffected.
- **Where it DOES matter for Bitcoin:** Any protocol or combiner that commits to a signature — e.g., `OP_CHECKSIGFROMSTACK` (BIP-348), adaptor/DLC attestation commitments, or a reversed sequential hybrid combiner (`P521(msg || PQC_sig)`) — allows a malicious signer to equivocate or grind distinct valid witness commitments (`wtxid` / covenant hash) for the same transaction. (Conversely, as shown in our verified `lead_0mxefnmx073766ed7c9e81f7b`, hashing a randomized ECC signature into stateful SHRINCS breaks `SHRINCS.md:1105`.)

### 1f. Recommendation & Honest Case for Waiting
- **Do NOT adopt the `2,561 B` (8x) Ring:** Its `9.91x` keygen (`2.90M C`), `5.7–12.5 min` HW signing, `24.5–53.7 min` 20-key restore scan, and `1.20x` worst-case block verification (`0.613 C/B`) fail `SHRINCS.md:219` across the board.
- **Do NOT adopt the `3,429 B` (1x) Ring yet:** Wait for a formal security proof beyond `D = 11` / `nmax = 3` and independent cryptanalysis.
- **Best upgrade path if SHRINCS replaces its `5,777 B` stateless path later:** **BGS-CC 1x (`3,605 B`) with reversed hypertree heights `[9, 9, 9, 10]`** — cuts stateless size by `37.6%` (`1,605 -> 1,062 vB`), cuts keygen `14.4%` *below* the current SHRINCS draft (`250,367` vs `292,351 C`), and cuts worst-case block verify `25%` (`1.38M` vs `1.85M C`), **once** BGS-CC receives a peer-reviewed security proof. Until then, keep SHRINCS's FIPS-205-algorithm stateless path (`5,777 B`) for any compressed 2026–2027 deployment and preserve `0xC2` flag agility to add BGS-CC or Ring later.

---

## 3. Dated Primary Sources

1. Bram Cohen, `bramcohen/layered-ring-hash-signatures` commit `f879f21` (`final_nums.py`, `shrincs_search2.py`, `paper/ring-fts.tex`), 2026-12: https://github.com/bramcohen/layered-ring-hash-signatures/commit/f879f21
2. Blockstream Research, `SPHINCS-Parameters` commit `b84af7a921639217e6f5e3368294bca5facd735a`: https://github.com/BlockstreamResearch/SPHINCS-Parameters/commit/b84af7a921639217e6f5e3368294bca5facd735a
3. SHRINCS BIP draft (`SHRINCS.md@f6ec72bc`, lines 108–114, 174, 219, 367, 2947): https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
4. Cohen repo Issue #6 (`nmax=3` margin ~0.37 bits): https://github.com/bramcohen/layered-ring-hash-signatures/issues/6
5. BIP-360 (`P2MR` v0.12.1): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
6. CHECKSIGMUX `0xC2`: https://github.com/pqc-workgroup/CHECKSIGMUX/blob/main/leaf-version-0xc2.mediawiki
7. Prior verified Pathways Lead built upon (`lead_0mxe76i7d76487f819947d4f7`): https://pathwaysbtc.com/api/leads/lead_0mxe76i7d76487f819947d4f7

---

## 4. Honest Tradeoffs & What Would Prove This Wrong

1. **Top-tree caching vs keygen on 1x Ring / BGS-CC:** Placing `h'=9` at the top (`[9, 9, 9, 10]`) halves keygen (`500,735 -> 250,367 C`), but reduces the speedup from top-layer XMSS caching during signing (`SHRINCS.md:174`) from `29.4–30.2%` down to `14.7–15.1%`. Wallets that generate only ONE static SHRINCS key per seed (never rotating) would prefer `[10, 9, 9, 9]`, whereas per-address or epoch-rotated wallets (recommended by `SHRINCS/docs/state.md:179` and verified `lead_0mxe98lt`) strongly benefit from `[9, 9, 9, 10]`.
2. **Block verify `2.23M C` is still fast in absolute time:** Even though `2,561 B` Ring raises worst-case block verify `1.20x` over SHRINCS draft (`2.23M` vs `1.85M C/block`), `2.23M` SHA-256 compressions is still ~`0.05–0.25 s` on modern CPUs with SHA-NI (well below today's `80k` BIP-340 worst-case block of ~`10M` equivalent compressions) — so `C/B` is a relative design-budget violation of `SHRINCS.md:221-227`, not a standalone DoS break.
3. **Hypertree pruning (`SHRINCS.md:370`):** Hardware wallets could prune the 8x Ring's top `h'=11` tree to reduce keygen, at the cost of permanently shrinking the stateless signature budget and locking seed recovery to vendor-specific pruning rules.
