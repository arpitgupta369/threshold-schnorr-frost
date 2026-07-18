"""
demo.py -- command-line driver for the FROST threshold-Schnorr scheme.

    python demo.py --demo    # DKG + (t,n) threshold sign + verification story
    python demo.py --test    # correctness tests
    python demo.py --demo --n 7 --t 4
"""

from __future__ import annotations

import argparse

import frost
from frost import (
    pedersen_dkg, threshold_sign, schnorr_verify, schnorr_challenge,
    lagrange_coeff, P, Q, G,
)


def _hexshort(x: int, keep: int = 12) -> str:
    h = format(x, "x")
    return h[:keep] + ".." + h[-keep:] if len(h) > 2 * keep else h


def demo(n: int = 5, t: int = 3):
    print("=" * 64)
    print(f" FROST-style ({t}, {n}) threshold Schnorr signature -- demonstration")
    print("=" * 64)
    print(f" group: order-q subgroup of Z_p^*, p = {P.bit_length()}-bit safe prime, g = {G}")

    msg = b"Transfer 10 units to account 0xC0FFEE -- block 812345"

    print("\n[1] Pedersen DKG (no dealer)")
    kg = pedersen_dkg(n, t)
    print(f"    {n} parties each shared a random degree-{t-1} polynomial")
    print(f"    all Feldman share checks passed")
    print(f"    joint public key Y = {_hexshort(kg.group_pubkey)}")
    print(f"    (joint secret x is NEVER assembled by any party)")

    print(f"\n[2] Threshold signing with t = {t} participants {list(range(1, t+1))}")
    sig = threshold_sign(kg, list(range(1, t + 1)), msg)
    R, z = sig
    print(f"    aggregated signature:")
    print(f"      R = {_hexshort(R)}")
    print(f"      z = {_hexshort(z)}")
    ok = schnorr_verify(kg.group_pubkey, msg, sig)
    print(f"    standard Schnorr verify against Y : {'VALID' if ok else 'INVALID'}")

    print(f"\n[3] A different quorum of t = {t} participants signs the same message")
    other = list(range(n - t + 1, n + 1))
    sig2 = threshold_sign(kg, other, msg)
    ok2 = schnorr_verify(kg.group_pubkey, msg, sig2)
    print(f"    signers {other} -> verify: {'VALID' if ok2 else 'INVALID'}")

    print(f"\n[4] Only t-1 = {t-1} participants try to sign")
    sig3 = threshold_sign(kg, list(range(1, t)), msg, check_partials=False)
    ok3 = schnorr_verify(kg.group_pubkey, msg, sig3)
    print(f"    signers {list(range(1, t))} -> verify: "
          f"{'VALID' if ok3 else 'INVALID (as expected -- below threshold)'}")

    print("\n[5] Tampering with a valid signature")
    forged = (sig[0], (sig[1] + 1) % Q)
    okf = schnorr_verify(kg.group_pubkey, msg, forged)
    print(f"    z -> z+1           -> verify: "
          f"{'VALID' if okf else 'INVALID (forgery rejected)'}")
    okm = schnorr_verify(kg.group_pubkey, msg + b"!", sig)
    print(f"    altered message    -> verify: "
          f"{'VALID' if okm else 'INVALID (forgery rejected)'}")

    print("\n" + "-" * 64)
    print(" Summary: any t signers -> one valid Schnorr signature under Y;")
    print(" fewer than t, or any tampering, -> verification fails.")


# --------------------------------------------------------------------------- #
# Correctness tests
# --------------------------------------------------------------------------- #
def test_dkg_shares_interpolate_secret():
    """The t-of-n shares Lagrange-interpolate to the same secret x with g^x=Y."""
    kg = pedersen_dkg(5, 3)
    # Reconstruct x from any t shares and check g^x == Y.
    for subset in ([1, 2, 3], [2, 4, 5], [1, 3, 5]):
        x = 0
        for i in subset:
            share = next(p.secret_share for p in kg.parties if p.pid == i)
            x = (x + lagrange_coeff(i, subset) * share) % Q
        assert pow(G, x, P) == kg.group_pubkey, "reconstructed x does not match Y"
    print("PASS  DKG shares interpolate to the joint secret (g^x == Y)")


def test_threshold_signature_valid():
    """t signers always produce a signature that verifies under Y."""
    kg = pedersen_dkg(5, 3)
    msg = b"hello frost"
    for signers in ([1, 2, 3], [1, 4, 5], [2, 3, 4], [3, 4, 5]):
        sig = threshold_sign(kg, signers, msg)
        assert schnorr_verify(kg.group_pubkey, msg, sig), \
            f"valid quorum {signers} failed to verify"
    print("PASS  every t-signer quorum yields a verifying signature")


def test_below_threshold_fails():
    """t-1 signers cannot forge a signature that verifies under Y."""
    kg = pedersen_dkg(5, 3)
    msg = b"below threshold"
    for signers in ([1, 2], [4, 5], [2, 3]):
        sig = threshold_sign(kg, signers, msg, check_partials=False)
        assert not schnorr_verify(kg.group_pubkey, msg, sig), \
            f"t-1 subset {signers} unexpectedly verified"
    print("PASS  t-1 signers cannot produce a valid signature")


def test_tampering_rejected():
    """Any change to (R, z) or the message breaks verification."""
    kg = pedersen_dkg(6, 4)
    msg = b"integrity matters"
    sig = threshold_sign(kg, [1, 2, 3, 4], msg)
    assert schnorr_verify(kg.group_pubkey, msg, sig)
    R, z = sig
    assert not schnorr_verify(kg.group_pubkey, msg, (R, (z + 1) % Q))
    assert not schnorr_verify(kg.group_pubkey, msg, ((R + 1) % P, z))
    assert not schnorr_verify(kg.group_pubkey, msg + b"x", sig)
    print("PASS  tampered signature / message is rejected")


def test_wrong_key_rejected():
    """A signature from one DKG does not verify under an unrelated public key."""
    kg1 = pedersen_dkg(5, 3)
    kg2 = pedersen_dkg(5, 3)
    msg = b"cross-key"
    sig = threshold_sign(kg1, [1, 2, 3], msg)
    assert schnorr_verify(kg1.group_pubkey, msg, sig)
    assert not schnorr_verify(kg2.group_pubkey, msg, sig)
    print("PASS  signature does not verify under a different joint key")


def run_tests():
    print("Running FROST threshold-Schnorr correctness tests...\n")
    test_dkg_shares_interpolate_secret()
    test_threshold_signature_valid()
    test_below_threshold_fails()
    test_tampering_rejected()
    test_wrong_key_rejected()
    print("\nAll FROST tests passed.")


def main():
    ap = argparse.ArgumentParser(description="FROST threshold Schnorr demo")
    ap.add_argument("--demo", action="store_true", help="run the demonstration")
    ap.add_argument("--test", action="store_true", help="run correctness tests")
    ap.add_argument("--n", type=int, default=5, help="total parties n")
    ap.add_argument("--t", type=int, default=3, help="threshold t")
    args = ap.parse_args()

    if args.test:
        run_tests()
    else:
        demo(args.n, args.t)


if __name__ == "__main__":
    main()
