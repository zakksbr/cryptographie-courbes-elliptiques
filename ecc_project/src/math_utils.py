"""
Arithmétique modulaire : algorithme d'Euclide étendu et inverse modulaire.

JALON 1 — à compléter.
"""
from typing import Tuple


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Algorithme d'Euclide étendu.

    Retourne (g, u, v) tels que a*u + b*v = g = pgcd(a, b).

    Exemple : extended_gcd(240, 46) -> (2, -9, 47) car 240*(-9) + 46*47 = 2.
    """
    r0, u0, v0 = a, 1, 0
    r1, u1, v1 = b, 0, 1
    while r1 != 0:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        u0, u1 = u1, u0 - q * u1
        v0, v1 = v1, v0 - q * v1
    return r0, u0, v0


def mod_inverse(a: int, m: int) -> int:
    """
    Inverse de a modulo m : l'unique u de [1, m-1] tel que a*u ≡ 1 (mod m).

    Doit lever ValueError si a n'est pas inversible modulo m.
    Exemple : mod_inverse(12, 97) -> 89.
    """
    g, u, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {m}")
    return u % m
