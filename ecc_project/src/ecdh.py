"""
Échange de clés ECDH et chiffrement symétrique pédagogique.

JALON 3 — à compléter (encrypt / decrypt sont fournis).
"""
import hashlib
import secrets
from typing import Tuple

from src.curve import Point
from src.secp256k1 import CURVE, G, N


def generate_keypair() -> Tuple[int, Point]:
    """Retourne (d, Q) avec d tiré avec le module secrets dans [1, n-1] et Q = d·G."""
    d = secrets.randbelow(N - 1) + 1          # d dans [1, n-1] (modulo n)
    Q = CURVE.scalar_mult(d, G)               # Q = d·G (coordonnées modulo p)
    return d, Q


def validate_public_key(Q: Point) -> None:
    """Lève ValueError si Q n'est pas une clé publique acceptable. Pourquoi est-ce indispensable ?"""
    # 1. Q ne doit pas être le point à l'infini O
    if Q.is_infinity:
        raise ValueError("clé publique invalide : point à l'infini")
    # 2. les coordonnées doivent être dans [0, p-1]
    if not (0 <= Q.x < CURVE.p and 0 <= Q.y < CURVE.p):
        raise ValueError("clé publique invalide : coordonnées hors de [0, p-1]")
    # 3. Q doit être sur la courbe
    if not CURVE.is_on_curve(Q):
        raise ValueError("clé publique invalide : point hors de la courbe")
    # 4. Q doit être dans le sous-groupe d'ordre n : n·Q = O
    if not CURVE.scalar_mult(N, Q).is_infinity:
        raise ValueError("clé publique invalide : n·Q != O")


def compute_shared_secret(private_key: int, peer_public_key: Point) -> bytes:
    """S = d · Q_pair, puis clé symétrique K = SHA-256(S.x codé sur 32 octets big-endian)."""
    validate_public_key(peer_public_key)                    # on refuse une clé douteuse
    S = CURVE.scalar_mult(private_key, peer_public_key)     # S = d·Q_pair
    if S.is_infinity:
        raise ValueError("secret partagé invalide : S = O")
    return hashlib.sha256(S.x.to_bytes(32, byteorder="big")).digest()
# ---------------------------------------------------------------------------
# FOURNI : chiffrement symétrique pédagogique (XOR avec un flux SHA-256).
# Vous devez savoir expliquer ce code en soutenance, pas le réécrire.
# ---------------------------------------------------------------------------

def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Flux pseudo-aléatoire SHA-256(key || nonce || compteur) — mode compteur."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Format : nonce (16 octets) || chiffré. Non authentifié : usage pédagogique uniquement."""
    nonce = secrets.token_bytes(16)
    ks = _keystream(key, nonce, len(plaintext))
    return nonce + bytes(a ^ b for a, b in zip(plaintext, ks))


def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Opération inverse de encrypt."""
    nonce, body = ciphertext[:16], ciphertext[16:]
    ks = _keystream(key, nonce, len(body))
    return bytes(a ^ b for a, b in zip(body, ks))
