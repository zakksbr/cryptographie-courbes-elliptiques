"""
Démonstration : recouvrement de la clé privée ECDSA quand un nonce est réutilisé.

JALON 4. La dérivation, à savoir refaire au tableau (tout est modulo n) :

    La victime signe deux messages différents avec le même nonce k.
    1. r = x(k·G) mod n ne dépend que de k : les deux signatures ont le même r.
    2. s1 = k⁻¹(z1 + r·d)  et  s2 = k⁻¹(z2 + r·d).
       On soustrait, le terme r·d disparaît : s1 - s2 = k⁻¹(z1 - z2)
       donc  k = (z1 - z2) · (s1 - s2)⁻¹
    3. On reprend s1 : k·s1 = z1 + r·d
       donc  d = (k·s1 - z1) · r⁻¹

C'est la faille qui a révélé la clé de signature de la Sony PS3 en 2010.

Usage : python demo_attack.py
"""
from src.ecdh import generate_keypair
from src.ecdsa import hash_message, sign, verify
from src.math_utils import mod_inverse
from src.secp256k1 import CURVE, G, N


def recover_private_key(m1: bytes, sig1, m2: bytes, sig2) -> int:
    """
    Retrouve d à partir de deux signatures (r, s1), (r, s2) partageant le même r.

    Lève ValueError si l'attaque est impossible : r différents (les nonces ne
    sont pas les mêmes) ou s identiques (les deux messages sont les mêmes).
    """
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("r différents : les deux signatures n'ont pas le même nonce")
    if (s1 - s2) % N == 0:
        raise ValueError("s identiques : il faut deux messages différents")

    z1 = hash_message(m1)
    z2 = hash_message(m2)

    # k = (z1 - z2) · (s1 - s2)⁻¹  mod n
    k = (z1 - z2) * mod_inverse(s1 - s2, N) % N
    # d = (k·s1 - z1) · r⁻¹  mod n
    return (k * s1 - z1) * mod_inverse(r1, N) % N


def main() -> None:
    print("=== Attaque du nonce répété sur ECDSA (secp256k1) ===")

    # ----- Côté victime : elle seule connaît d et k -----
    d, Q = generate_keypair()
    k = generate_keypair()[0]       # un nombre au hasard dans [1, n-1]
    m1 = b"Virement de 100 euros a Bob"
    m2 = b"Virement de 250 euros a Alice"
    sig1 = sign(d, m1, k_nonce=k)
    sig2 = sign(d, m2, k_nonce=k)   # ERREUR de la victime : le même k une 2e fois

    print("\n1. La victime signe deux messages avec le même nonce.")
    for message, (r, s) in ((m1, sig1), (m2, sig2)):
        print(f"   {message.decode()}")
        print(f"      r = {r:064x}")
        print(f"      s = {s:064x}")
    print("   Les deux r sont identiques : la réutilisation du nonce se voit.")

    # ----- Côté attaquant : il n'a que Q, les messages et les signatures -----
    d_trouve = recover_private_key(m1, sig1, m2, sig2)
    print("\n2. L'attaquant calcule k, puis la clé privée d.")
    print(f"      d = {d_trouve:064x}")
    if CURVE.scalar_mult(d_trouve, G) != Q:
        raise SystemExit("ÉCHEC : la clé trouvée ne correspond pas à la clé publique")
    print("   Contrôle : d·G redonne bien la clé publique de la victime.")

    m3 = b"Virement de 1000000 euros a l'attaquant"
    fausse = sign(d_trouve, m3)
    if not verify(Q, m3, fausse):
        raise SystemExit("ÉCHEC : la signature forgée est refusée")
    print("\n3. L'attaquant signe un troisième message à la place de la victime.")
    print(f"   {m3.decode()}")
    print("   verify avec la clé publique de la victime : ACCEPTÉE")

    # ----- Avec un nouveau nonce à chaque signature, l'attaque ne marche plus -----
    print("\n4. Les mêmes messages, signés normalement (un nouveau k à chaque fois).")
    try:
        recover_private_key(m1, sign(d, m1), m2, sign(d, m2))
    except ValueError as erreur:
        print(f"   Attaque impossible : {erreur}.")
    else:
        raise SystemExit("ÉCHEC : l'attaque n'aurait pas dû aboutir")

    print("\nConclusion : un nonce ECDSA ne doit servir qu'une seule fois.")


if __name__ == "__main__":
    main()
