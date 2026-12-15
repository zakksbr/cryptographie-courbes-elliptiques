"""
Signature et vérification ECDSA sur secp256k1.

JALON 3 — à compléter.
Attention : d, k, z, r, s, u1, u2 se calculent modulo n, pas modulo p !
"""
import hashlib
import secrets
from typing import Optional, Tuple

from src.curve import Point
from src.math_utils import mod_inverse
from src.secp256k1 import CURVE, G, N

Signature = Tuple[int, int]


def hash_message(message: bytes, n: int = N) -> int:
    """FOURNI : condensat SHA-256 interprété en entier big-endian puis réduit mod n."""
    digest = hashlib.sha256(message).digest()
    return int.from_bytes(digest, byteorder="big") % n


def sign(private_key: int, message: bytes, k_nonce: Optional[int] = None) -> Signature:
    """
    Signe un message et retourne (r, s).

    k_nonce permet d'imposer le nonce : réservé à la démonstration d'attaque.
    Sinon, k est tiré avec le module secrets. Recommencer si r = 0 ou s = 0.
    """
    z = hash_message(message)
    while True:
        if k_nonce is not None:
            if not 1 <= k_nonce <= N - 1:
                raise ValueError("nonce hors de [1, n-1]")
            k = k_nonce
        else:
            k = secrets.randbelow(N - 1) + 1

        r = CURVE.scalar_mult(k, G).x % N
        if r != 0:
            s = (mod_inverse(k, N) * (z + r * private_key)) % N
            if s != 0:
                return (r, s)

        if k_nonce is not None:
            raise ValueError("nonce imposé inutilisable (r ou s nul)")

def verify(public_key: Point, message: bytes, signature: Signature) -> bool:
    """Vrai si et seulement si signature est valide. Ne doit jamais lever d'exception."""
    # try / except : quoi qu'on reçoive (mauvais type, signature bizarre...),
    # la fonction répond False au lieu de planter.
    try:
        # 1. Séparer la signature en ses deux nombres
        r, s = signature

        # 2. Une vraie signature a toujours r et s dans [1, n-1]
        if not (1 <= r < N and 1 <= s < N):
            return False

        # 3. La clé publique doit être un vrai point de la courbe (et pas O)
        if public_key.is_infinity or not CURVE.is_on_curve(public_key):
            return False

        # 4. Empreinte du message : z = H(m) mod n
        z = hash_message(message)

        # 5. w = s⁻¹ mod n   (modulo N et PAS modulo P : s est un scalaire)
        w = mod_inverse(s, N)

        # 6. u1 = z·w mod n   et   u2 = r·w mod n
        u1 = (z * w) % N
        u2 = (r * w) % N

        # 7. X = u1·G + u2·Q   (scalar_mult de Mahdi, puis add)
        X = CURVE.add(CURVE.scalar_mult(u1, G), CURVE.scalar_mult(u2, public_key))

        # 8. Si X = O, il n'a pas de x : signature refusée
        if X.is_infinity:
            return False

        # 9. Valide si et seulement si  x(X) mod n == r
        return X.x % N == r

    except Exception:
        return False
