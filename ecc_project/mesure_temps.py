"""Mesure : additions successives (naïf) contre Double-and-Add sur secp256k1."""
import time

from src.curve import Point
from src.secp256k1 import CURVE, G


def naive(k, P):
    R = Point.infinity()
    for _ in range(k):
        R = CURVE.add(R, P)
    return R


if __name__ == "__main__":
    print(f"{'k':>8} | {'naïf (s)':>10} | {'Double-and-Add (s)':>18}")
    for k in (10**3, 10**4, 10**5):
        t0 = time.perf_counter(); r1 = naive(k, G); t1 = time.perf_counter() - t0
        t0 = time.perf_counter(); r2 = CURVE.scalar_mult(k, G); t2 = time.perf_counter() - t0
        assert r1 == r2
        print(f"{k:>8} | {t1:>10.4f} | {t2:>18.6f}")
