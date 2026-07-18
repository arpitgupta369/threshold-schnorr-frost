"""
test_frost.py -- correctness tests for the FROST threshold-Schnorr scheme.

Run directly:      python test_frost.py
Or via the demo:   python demo.py --test
Or with pytest:    pytest test_frost.py
"""

from demo import (
    test_dkg_shares_interpolate_secret,
    test_threshold_signature_valid,
    test_below_threshold_fails,
    test_tampering_rejected,
    test_wrong_key_rejected,
    run_tests,
)

if __name__ == "__main__":
    run_tests()
