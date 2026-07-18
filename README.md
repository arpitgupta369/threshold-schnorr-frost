# Threshold Schnorr Signatures (FROST-style) with Dealerless DKG

**A `t`-of-`n` threshold Schnorr signing scheme: any `t` parties jointly produce one ordinary Schnorr signature, no single party ever holds the key, and `t-1` parties can produce nothing.**

## Background / why this project

Threshold signatures let a group split a signing key so that a quorum -- and only a quorum -- can sign, with no trusted dealer and no single point of compromise. They are foundational to **distributed-ledger and smart-contract security**: multi-party wallet custody, validator/consensus signing, and decentralized bridges all lean on them. This project implements **FROST** (Flexible Round-Optimized Schnorr Threshold signatures) over a Schnorr group, together with **Pedersen distributed key generation**, and sits in the distributed-ledger & threshold-cryptography research area. It is inspired by the research areas of Prof. Rei Safavi-Naeini's Information Security Lab at the University of Calgary; the implementation is my own educational work and is not affiliated with or endorsed by her or the lab.

## How it works

**Group.** We work in the prime-order-`q` subgroup of `Z_p^*`, where `p = 2q + 1` is a safe prime, so `q` is prime and the quadratic-residue subgroup has prime order `q`. The generator `g = 4 = 2^2` is a QR, and since `q` is prime any non-identity QR generates the subgroup. Scalars live in `Z_q`; group elements in `Z_p^*`. A standard Schnorr signature is `(R, z)` with `R = g^k`, challenge `c = H(R, Y, m) mod q`, `z = k + c*x`, verified by `g^z == R * Y^c`.

**Pedersen DKG (no dealer).** Each party `i` samples a random degree-`(t-1)` polynomial `f_i`, publishes Feldman commitments `C_ik = g^{a_ik}` to its coefficients, and privately sends the evaluation `f_i(j)` to every party `j`. Each recipient **verifies** the share against the commitments (`g^{f_i(j)} == prod_k C_ik^{j^k}`). Summing everything gives:

```
joint secret     x   = sum_i a_i0            (never assembled by anyone)
joint public key Y   = prod_i C_i0 = g^x
party j's share  s_j = sum_i f_i(j) = F(j),  where F = sum_i f_i, F(0) = x
```

The shares `s_j` are a `(t, n)` Shamir sharing of `x` under polynomial `F`.

**FROST signing (subset `S`, `|S| = t`).**

1. *Round 1 -- commit.* Each signer `i` samples two nonces `d_i, e_i` and publishes `D_i = g^{d_i}`, `E_i = g^{e_i}`.
2. *Binding.* From the full commitment list `B`, every signer derives a per-signer **binding factor** `rho_i = H(i, m, B)`. Binding to `B` and `m` is what defeats the ROS / nonce-reuse forgeries that break naive multi-signatures.
3. *Group nonce.* `R = prod_{i in S} D_i * E_i^{rho_i}`.
4. *Challenge.* `c = H(R, Y, m)`.
5. *Round 2 -- partial sign.* Signer `i` outputs `z_i = d_i + e_i*rho_i + lambda_i * s_i * c`, where `lambda_i` is the **Lagrange coefficient** of `i` over the active set `S` (evaluated at 0).
6. *Aggregate.* `z = sum_{i in S} z_i`, and the signature is `(R, z)`.

The algebra collapses to an ordinary Schnorr signature:

```
z   = sum_i (d_i + e_i*rho_i) + c * sum_i (lambda_i * s_i)
    = k + c*x          because sum_i lambda_i s_i = F(0) = x  (Lagrange)
R   = g^k
=>  g^z = R * Y^c       so standard Schnorr verification accepts.
```

With only `t-1` signers the Lagrange interpolation runs over too few points and reconstructs the wrong value `x' != x`, so `g^z != R*Y^c` and verification fails.

## Features

- **Pedersen DKG** with per-share Feldman verification -- no trusted dealer, joint secret never assembled.
- **FROST-style two-round signing**: nonce commitments, per-signer binding factors, partial signatures, single-signature aggregation.
- Output is a **standard Schnorr signature** `(R, z)` verified by the plain `g^z == R*Y^c` check.
- Optional **partial-signature self-verification** for fault attribution.
- Demonstrates the threshold property: any `t` sign; any `t-1` cannot; tampering and wrong-key are rejected.
- Documented Schnorr-group parameters (512-bit safe prime) and Lagrange/polynomial arithmetic over `Z_q`.
- Standard library only; all secret scalars drawn from `secrets` (CSPRNG).

## Tech stack

- Python 3.9+ (developed on 3.13)
- Standard library only: `hashlib`, `secrets`, `dataclasses`, `argparse`
- No third-party dependencies.

## Installation

```bash
git clone https://github.com/arpitgupta369/threshold-schnorr-frost.git
cd threshold-schnorr-frost
# no dependencies to install -- standard library only
python demo.py --demo
```

## Usage

```bash
python demo.py --demo            # DKG + threshold sign + verification story
python demo.py --demo --n 7 --t 4
python demo.py --test            # run the correctness tests
```

Expected output (`python demo.py --demo`):

```
================================================================
 FROST-style (3, 5) threshold Schnorr signature -- demonstration
================================================================
 group: order-q subgroup of Z_p^*, p = 512-bit safe prime, g = 4

[1] Pedersen DKG (no dealer)
    5 parties each shared a random degree-2 polynomial
    all Feldman share checks passed
    joint public key Y = 2dc8b03cb492..57693c42f13c
    (joint secret x is NEVER assembled by any party)

[2] Threshold signing with t = 3 participants [1, 2, 3]
    aggregated signature:
      R = 302085c5a54d..2988873ffdb8
      z = 6bdec0c6dd07..5c6576cc84e8
    standard Schnorr verify against Y : VALID

[3] A different quorum of t = 3 participants signs the same message
    signers [3, 4, 5] -> verify: VALID

[4] Only t-1 = 2 participants try to sign
    signers [1, 2] -> verify: INVALID (as expected -- below threshold)

[5] Tampering with a valid signature
    z -> z+1           -> verify: INVALID (forgery rejected)
    altered message    -> verify: INVALID (forgery rejected)
```

(`R`, `z`, and `Y` differ every run because the nonces and DKG polynomials are random.)

## Project structure

```
threshold-schnorr-frost/
|-- frost.py         # group params, Pedersen DKG, FROST signing/aggregation,
|                    #   Lagrange/polynomial arithmetic, Schnorr verifier
|-- demo.py          # CLI driver (--demo / --test) + correctness tests
|-- test_frost.py    # test entry point (python test_frost.py or pytest)
|-- README.md
|-- LICENSE
`-- .gitignore
```

## Security disclaimer

This is an **educational / research implementation** written to illustrate threshold Schnorr signatures and DKG. The 512-bit Schnorr group is **far too small for real security** (chosen so the math is fast and readable), the code is **not constant-time, not side-channel hardened, and has not been audited**, and it omits production concerns such as robust complaint/disqualification rounds in DKG, secure nonce state management, and network authentication. It must **not** be used to protect real secrets or in production. Use vetted libraries and specifications instead -- e.g. the IETF FROST RFC 9591 with implementations over audited curve libraries, **libsodium**, or **PyCryptodome**.

---

Built by **Arpit Gupta** -- [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
