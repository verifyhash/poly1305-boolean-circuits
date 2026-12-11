# Poly1305 (RFC 8439, $p = 2^{130} - 5$) Boolean Circuits: 16,221-AND Clamped Modular Multiplier and `AD=27` Shared-Prefix Wallace Architecture

Eight verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (**zero `NOT` gates, zero dead gates**) implementing the **RFC 8439 Poly1305** one-time authenticator over the prime field $\mathbb{F}_{2^{130}-5}$ (paired with ChaCha20 in TLS 1.3, WireGuard, OpenSSH, QUIC, and 2PC/MPC TLS-provenance protocols):

1. **`poly1305_mul_clamped`** (`236` → `130` bits): Exact canonical field multiplication $(a \cdot r_{\text{clamped}}) \bmod (2^{130} - 5)$.
2. **`poly1305_step`** (`364` → `130` bits): Full 16-byte Horner block update $((acc + m + 2^{128}) \cdot r_{\text{clamped}}) \bmod (2^{130} - 5)$, chainable to arbitrary message lengths.
3. **`poly1305_mac_1block`** (`362` → `128` bits): Complete single-block RFC 8439 MAC $(((m + 2^{128}) \cdot r_{\text{clamped}}) \bmod (2^{130} - 5) + s) \bmod 2^{128}$.

## Headline Results & Pareto Frontier

| Circuit | Inputs → Outputs | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **`poly1305_mul_clamped_min_gate`** *(this release)* | 236 → 130 | **56,179** | **16,221** | 39,958 | 0 | **0** | 700 | 196 | Clamped-key deferred-bitheap Karatsuba (**`2.17x`** fewer ANDs and **`2.05x`** fewer total gates than `min_ad` Wallace) |
| **`poly1305_mul_clamped_balanced_bk`** *(this release)* | 236 → 130 | **114,463** | **34,730** | 79,732 | 1 | **0** | **79** | **31** | End-Around-5 Wallace + Shared-126-Bit Brent–Kung reduction |
| **`poly1305_mul_clamped_min_ad`** *(this release)* | 236 → 130 | **115,045** | **35,119** | 79,925 | 1 | **0** | **72** | **27** | Lowest depth in this release (**`AD=27`, `GD=72`**, `7.26x` lower AD & `9.72x` lower GD vs. `min_gate`) |
| **`poly1305_step_min_gate`** *(this release)* | 364 → 130 | **57,394** | **16,480** | 40,914 | 0 | **0** | 1,152 | 392 | Full 16-byte Horner step (`min_gate`) |
| **`poly1305_step_balanced_bk`** *(this release)* | 364 → 130 | **117,631** | **35,555** | 82,075 | 1 | **0** | **94** | **40** | Direct 131-bit carry-folded Wallace + Shared-126-Bit Brent–Kung |
| **`poly1305_step_min_ad`** *(this release)* | 364 → 130 | **117,953** | **36,351** | 81,601 | 1 | **0** | **80** | **33** | Full 16-byte Horner step at **`AD=33`, `GD=80`** |
| **`poly1305_mac_1block_min_gate`** *(this release)* | 362 → 128 | **56,934** | **16,324** | 40,610 | 0 | **0** | 1,077 | 322 | Complete 1-block RFC 8439 Poly1305 MAC (`min_gate`) |
| **`poly1305_mac_1block_min_ad`** *(this release)* | 362 → 128 | **115,458** | **35,565** | 79,892 | 1 | **0** | **79** | **33** | Complete 1-block RFC 8439 Poly1305 MAC at **`AD=33`, `GD=79`** |

Neither the University of Bristol MPC-Circuits archive (`Bristol Fashion`) nor the NIST Circuit Complexity Project (`usnistgov/Circuits`) publishes a Poly1305 Boolean circuit. All eight circuits pass 128-vector bitsliced verification including the official **RFC 8439 Section 2.5.2** key/block test vector and adversarial boundary inputs ($a = p - 1$, $a = 2^{130} - 1$, $r = \text{CLAMP\_MASK}$), with zero `NOT` gates, zero dead gates, and must-fail mutation controls. No claim of proven global lower-bound optimality is made.

## Input / Output Bit-Packing Convention

All integers are packed **LSB-first**. The clamped key $r_{\text{clamped}}$ supplies strictly the **106 active bit positions** of the RFC 8439 clamp mask `0x0ffffffc0ffffffc0ffffffc0fffffff` in ascending bit order (omitting the 22 identically zero bit positions `{28..33, 60..65, 92..97, 124..127}`).

- **`poly1305_mul_clamped`:** `x0..x129` = $a$, `x130..x235` = $r_{\text{active}}$ → `y0..y129` = $(a \cdot r) \bmod p$.
- **`poly1305_step`:** `x0..x129` = $\text{acc}$, `x130..x257` = $m$, `x258..x363` = $r_{\text{active}}$ → `y0..y129` = $((\text{acc} + m + 2^{128}) \cdot r) \bmod p$.
- **`poly1305_mac_1block`:** `x0..x127` = $m$, `x128..x233` = $r_{\text{active}}$, `x234..x361` = $s$ → `y0..y127` = $(((m + 2^{128}) \cdot r) \bmod p + s) \bmod 2^{128}$.

## Algebraic Construction

1. **Clamped-Key Sparsity:** RFC 8439 forces 22 of `r`'s 128 bits to zero, leaving 106 active bits across four limbs aligned with 6-bit zero gaps (`0..27`, `34..59`, `66..91`, `98..123`).
2. **Deferred-Bitheap Karatsuba (`min_gate`):** Splitting at $2^{66}$ aligns cleanly with `r`'s gap at bits `60..65` and folds $2^{132} Z_2 \equiv 20 Z_2$ and $2^{66} Z_{1,\text{hi}} \equiv 5 Z_{1,\text{hi}} \pmod{2^{130}-5}$ directly into a single `< 2p` bit-heap. Intermediate Karatsuba subtractions $P_1 - Z_0 - Z_2$ are eliminated via signed-wire two's-complement bit-heap folding (`~Z0 + ~Z2 + C_off`), yielding `16,221` ANDs (`56,179` gates, `0` XNORs).
3. **End-Around-5 Wallace Tree with Unconditional `< 2p` Invariant (`balanced_bk`, `min_ad`):** Partial products with bit position $k \ge 130$ fold before compression ($2^k \equiv 2^{k-130} + 2^{k-128} \pmod p$), and every carry emitted from bit `129` during 3:2 Wallace compression folds back into columns `0` and `2`. Crucially, the compressor runs until columns `0..128` have height $\le 2$ **and column `129` has height $\le 1$** (reducing any 2-bit pair at bit `129` with a half-adder whose carry wraps to columns `0` and `2`). Consequently, the final 2-row output $(S, C_v)$ satisfies $S \le 2^{130} - 1$ and $C_v \le 2^{129} - 1$, proving unconditionally that $0 \le S + C_v \le 3 \cdot 2^{129} - 2 < 2(2^{130} - 5) = 2p$ for **every** input, so a single conditional subtraction of $p$ is exact.
4. **Shared-126-Bit Parallel Prefix Reduction (`balanced_bk`, `min_ad`):** After one 1-AD CSA layer `(S, Cv) -> (S0, C0)` and `(S, Cv, 5) -> (S5, C5)`, every bit `4..129` is identical across both branches (`(S5[i], C5[i]) == (S0[i], C0[i])`) and `C0[0] = C5[0] = 0` guarantees 1-bit carries $c_{4,u}, c_{4,w} \in \{0, 1\}$ into bit `4`. A **single shared 126-bit prefix tree** (only 7 Sklansky levels!) computes `W[130]` and selects once between `c4_w` and `c4_u`, eliminating the entire second 131-bit prefix adder (`AD=27`, `GD=72`).
5. **Direct 131-Bit Horner Carry Folding (`poly1305_step`):** In depth-optimized Horner steps, the carry bit `S_sum[130]` from `acc + m + 2^128` enters the Wallace tree directly weighted by `5 * r`, eliminating a separate pre-multiplication modular reduction.

## References

- **Y. Nir & A. Langley** (2018), *ChaCha20 and Poly1305 for IETF Protocols*, IETF RFC 8439.
- **D. J. Bernstein** (2005), *The Poly1305-AES Message-Authentication Code*, FSE 2005.
- **A. Karatsuba & Y. Ofman** (1962); **C. S. Wallace** (1964); **J. Sklansky** (1960); **R. P. Brent & H. T. Kung** (1982).

## Reproducibility & Verification

```bash
sha256sum -c SHA256SUMS
python3 verify_poly1305_circuits.py
```

## License

MIT License (see `LICENSE`).
