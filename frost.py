"""
frost.py -- FROST-style (t, n) threshold Schnorr signatures with a
distributed (dealerless) Pedersen key generation.

Research area: distributed-ledger & threshold cryptography.  A group of n
parties jointly hold a Schnorr signing key such that ANY t of them can produce
a single, standard Schnorr signature (R, z) that verifies against one joint
public key Y -- and any t-1 of them cannot.  No single party (and no trusted
dealer) ever knows the secret key.

Group choice
------------
We work in a Schnorr group: the prime-order-q subgroup of Z_p^* for a safe
prime p = 2q + 1 (so the subgroup of quadratic residues has prime order q).
The generator g = 4 = 2^2 is a quadratic residue, and since q is prime every
non-identity QR generates the whole order-q subgroup.

    p : 512-bit safe prime  (see P below)
    q = (p - 1) / 2         (prime, the group order for scalars)
    g = 4                   (generator of the order-q subgroup)

These 512-bit parameters are PEDAGOGICAL -- large enough to exercise the real
arithmetic, far too small for real security (see the security disclaimer in
the README).

Standard Schnorr signature used throughout:
    nonce k, R = g^k mod p, c = H(R, Y, m) mod q, z = k + c*x mod q.
    verify:  g^z == R * Y^c (mod p).

NOT constant-time, NOT side-channel hardened, NOT audited.  Educational only.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Dict, List, Tuple

# --------------------------------------------------------------------------- #
# Group parameters (512-bit safe prime, generated with a Miller-Rabin search).
# --------------------------------------------------------------------------- #
P = 0x96ea72e9512ed8b24f271baa50939b33f310db888305e6ed59542ae1769b1bf13f3ba77258db25c9ad493ca3c30a8024312b9d4cd5a5a2354f996a8fd3effec3
Q = (P - 1) // 2
G = 4

_P_BYTES = (P.bit_length() + 7) // 8
_Q_BYTES = (Q.bit_length() + 7) // 8


# --------------------------------------------------------------------------- #
# Field / group helpers
# --------------------------------------------------------------------------- #
def rand_scalar() -> int:
    """Uniform non-zero scalar in Z_q, drawn from the CSPRNG (secrets)."""
    return 1 + secrets.randbelow(Q - 1)


def g_pow(exp: int) -> int:
    return pow(G, exp % Q, P)


def inv_mod(a: int, m: int) -> int:
    return pow(a % m, -1, m)


def _int_to_bytes(x: int, length: int) -> bytes:
    return (x % (1 << (8 * length))).to_bytes(length, "big")


def hash_to_scalar(tag: bytes, *parts: bytes) -> int:
    """
    Domain-separated hash into Z_q using SHA-256 in counter mode so the digest
    covers the full width of q with negligible modular bias.
    """
    need = _Q_BYTES + 16  # extra bytes to make the reduction ~uniform
    out = b""
    counter = 0
    seed = b"FROST-Schnorr/" + tag + b"\x00" + b"".join(parts)
    while len(out) < need:
        out += hashlib.sha256(counter.to_bytes(4, "big") + seed).digest()
        counter += 1
    return int.from_bytes(out[:need], "big") % Q


def _enc_elem(x: int) -> bytes:
    return _int_to_bytes(x, _P_BYTES)


def _enc_scalar(x: int) -> bytes:
    return _int_to_bytes(x, _Q_BYTES)


def _enc_id(i: int) -> bytes:
    return _int_to_bytes(i, 4)


# --------------------------------------------------------------------------- #
# Polynomial helpers (over Z_q)
# --------------------------------------------------------------------------- #
def poly_eval(coeffs: List[int], x: int) -> int:
    """Evaluate a polynomial (coeffs low-order first) at x, mod q (Horner)."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % Q
    return acc


def lagrange_coeff(i: int, group: List[int]) -> int:
    """
    Lagrange coefficient lambda_i for interpolating a polynomial's value at 0
    from its evaluations at the x-coordinates in ``group`` (the participant
    ids).  lambda_i = prod_{j != i} (-x_j) / (x_i - x_j)  (mod q).
    """
    num, den = 1, 1
    for j in group:
        if j == i:
            continue
        num = (num * (-j % Q)) % Q
        den = (den * ((i - j) % Q)) % Q
    return (num * inv_mod(den, Q)) % Q


# --------------------------------------------------------------------------- #
# Standard (single-key) Schnorr, used for the verifier and for reference.
# --------------------------------------------------------------------------- #
def schnorr_challenge(R: int, Y: int, msg: bytes) -> int:
    return hash_to_scalar(b"chal", _enc_elem(R), _enc_elem(Y), msg)


def schnorr_verify(Y: int, msg: bytes, sig: Tuple[int, int]) -> bool:
    """Verify a Schnorr signature (R, z) against public key Y: g^z == R*Y^c."""
    R, z = sig
    if not (0 < R < P) or not (0 <= z < Q):
        return False
    c = schnorr_challenge(R, Y, msg)
    return g_pow(z) == (R * pow(Y, c, P)) % P


# --------------------------------------------------------------------------- #
# Pedersen distributed key generation (no dealer)
# --------------------------------------------------------------------------- #
@dataclass
class Party:
    """A DKG participant: holds its long-term secret share and public data."""
    pid: int
    secret_share: int          # s_i = F(i), the party's share of the joint key
    public_share: int          # Y_i = g^{s_i}
    n: int
    t: int


@dataclass
class KeyGenResult:
    parties: List[Party]
    group_pubkey: int          # Y = g^x, x = joint secret (never assembled)
    t: int
    n: int


def pedersen_dkg(n: int, t: int) -> KeyGenResult:
    """
    Run Pedersen DKG for an (t, n) sharing.

    Each party i samples a degree-(t-1) polynomial f_i with f_i(0) = a_i0,
    publishes Feldman commitments C_i[k] = g^{a_ik}, and privately sends share
    f_i(j) to every party j.  Each recipient VERIFIES the share against the
    commitments.  The joint secret is x = sum_i a_i0 (never reconstructed); the
    joint public key is Y = prod_i C_i[0]; party j's long-term share is
    s_j = sum_i f_i(j).
    """
    assert 1 <= t <= n, "need 1 <= t <= n"
    ids = list(range(1, n + 1))

    # 1. Each party samples its polynomial and Feldman commitments.
    polys: Dict[int, List[int]] = {}
    commits: Dict[int, List[int]] = {}
    for i in ids:
        coeffs = [rand_scalar() for _ in range(t)]  # a_i0 .. a_i(t-1)
        polys[i] = coeffs
        commits[i] = [g_pow(a) for a in coeffs]

    # 2. Dealt shares f_i(j), each verified by recipient j against commits[i].
    shares: Dict[Tuple[int, int], int] = {}
    for i in ids:
        for j in ids:
            s_ij = poly_eval(polys[i], j)
            shares[(i, j)] = s_ij
            # Feldman check: g^{s_ij} == prod_k C_i[k]^{j^k}
            lhs = g_pow(s_ij)
            rhs = 1
            jp = 1
            for k in range(t):
                rhs = (rhs * pow(commits[i][k], jp, P)) % P
                jp = (jp * j) % Q
            if lhs != rhs:
                raise ValueError(f"Feldman verification failed for share {i}->{j}")

    # 3. Combine.
    group_pub = 1
    for i in ids:
        group_pub = (group_pub * commits[i][0]) % P  # prod_i g^{a_i0} = g^x

    parties: List[Party] = []
    for j in ids:
        s_j = sum(shares[(i, j)] for i in ids) % Q     # F(j)
        parties.append(Party(pid=j, secret_share=s_j,
                             public_share=g_pow(s_j), n=n, t=t))

    return KeyGenResult(parties=parties, group_pubkey=group_pub, t=t, n=n)


# --------------------------------------------------------------------------- #
# FROST threshold signing
# --------------------------------------------------------------------------- #
@dataclass
class NoncePair:
    """A signer's per-signature secret nonces and their public commitments."""
    pid: int
    d: int   # secret hiding nonce
    e: int   # secret binding nonce
    D: int   # g^d
    E: int   # g^e


def commit_nonces(pid: int) -> NoncePair:
    """FROST round 1: a signer samples fresh nonces and publishes commitments."""
    d, e = rand_scalar(), rand_scalar()
    return NoncePair(pid=pid, d=d, e=e, D=g_pow(d), E=g_pow(e))


def _encode_commitments(commitments: List[NoncePair]) -> bytes:
    """Canonical encoding B of the sorted commitment list (for binding)."""
    out = b""
    for c in sorted(commitments, key=lambda x: x.pid):
        out += _enc_id(c.pid) + _enc_elem(c.D) + _enc_elem(c.E)
    return out


def _binding_factor(pid: int, msg: bytes, B: bytes) -> int:
    return hash_to_scalar(b"rho", _enc_id(pid), msg, B)


def group_commitment(commitments: List[NoncePair], msg: bytes) -> Tuple[int, Dict[int, int]]:
    """
    Compute the group nonce commitment R = prod_i D_i * E_i^{rho_i} and the
    per-signer binding factors rho_i.  Binding rho_i to (i, msg, B) is what
    prevents the ROS / nonce-reuse forgeries that plague naive multi-signatures.
    """
    B = _encode_commitments(commitments)
    rhos: Dict[int, int] = {}
    R = 1
    for c in commitments:
        rho = _binding_factor(c.pid, msg, B)
        rhos[c.pid] = rho
        R = (R * c.D % P) * pow(c.E, rho, P) % P
    return R, rhos


def partial_sign(party: Party, nonce: NoncePair, commitments: List[NoncePair],
                 signer_ids: List[int], msg: bytes,
                 group_pubkey: int) -> int:
    """
    FROST round 2: signer produces its partial signature
        z_i = d_i + e_i*rho_i + lambda_i * s_i * c   (mod q)
    where lambda_i is the Lagrange coefficient over the active signer set and
    c = H(R, Y, m).
    """
    R, rhos = group_commitment(commitments, msg)
    c = schnorr_challenge(R, group_pubkey, msg)
    lam = lagrange_coeff(party.pid, signer_ids)
    rho = rhos[party.pid]
    z_i = (nonce.d + nonce.e * rho + lam * party.secret_share * c) % Q
    return z_i


def verify_partial(pid: int, z_i: int, nonce: NoncePair, rho: int,
                   public_share: int, lam: int, c: int) -> bool:
    """Check g^{z_i} == D_i * E_i^{rho_i} * Y_i^{lambda_i * c}."""
    lhs = g_pow(z_i)
    rhs = (nonce.D * pow(nonce.E, rho, P) % P) * pow(public_share, (lam * c) % Q, P) % P
    return lhs == rhs


def aggregate(partials: Dict[int, int], commitments: List[NoncePair],
              msg: bytes, group_pubkey: int) -> Tuple[int, int]:
    """Aggregate partial signatures into a single Schnorr signature (R, z)."""
    R, _ = group_commitment(commitments, msg)
    z = sum(partials.values()) % Q
    return R, z


def threshold_sign(kg: KeyGenResult, signer_ids: List[int],
                   msg: bytes, check_partials: bool = True) -> Tuple[int, int]:
    """
    Full FROST signing with the given subset of signers.  Returns the
    aggregated Schnorr signature (R, z).  Note: this deliberately does NOT
    check |signer_ids| >= t, so it can also demonstrate that a t-1 subset
    produces an INVALID signature.
    """
    by_id = {p.pid: p for p in kg.parties}
    signers = [by_id[i] for i in signer_ids]

    # Round 1: nonce commitments.
    nonces = {p.pid: commit_nonces(p.pid) for p in signers}
    commitments = list(nonces.values())

    # Shared round-2 material.
    R, rhos = group_commitment(commitments, msg)
    c = schnorr_challenge(R, kg.group_pubkey, msg)

    # Round 2: partial signatures (each optionally self-verified).
    partials: Dict[int, int] = {}
    for p in signers:
        z_i = partial_sign(p, nonces[p.pid], commitments, signer_ids,
                           msg, kg.group_pubkey)
        if check_partials:
            lam = lagrange_coeff(p.pid, signer_ids)
            assert verify_partial(p.pid, z_i, nonces[p.pid], rhos[p.pid],
                                  p.public_share, lam, c), \
                f"partial signature from signer {p.pid} failed self-check"
        partials[p.pid] = z_i

    return aggregate(partials, commitments, msg, kg.group_pubkey)
