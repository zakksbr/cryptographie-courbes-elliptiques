"""
Tests de diagnostic des jalons 1 à 3 : si un test échoue, il affiche
la formule du cours et le code de la fonction à relire.

Lancement (depuis ecc_project) : python -m pytest test_interC.py -x
"""
import difflib
import hashlib
import inspect
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from src.curve import EllipticCurve, Point
from src.math_utils import extended_gcd, mod_inverse

O = Point.infinity()

# Valeurs fixes pour ECDH et ECDSA
D = 123456789              # clé privée
K = 987654321              # nonce
MESSAGE = b"Bonjour Bob"
CLE = b"k" * 32            # clé de chiffrement
NONCE = b"n" * 16          # nonce de chiffrement


# ---------------------------------------------------------------------------
# OUTILS
# ---------------------------------------------------------------------------

class BoucleInfinie(BaseException):
    """Levée quand une fonction tourne trop longtemps."""


def lance(fonction, entrees, secondes=5):
    """Lance la fonction, mais l'arrête si elle dépasse le temps limite."""
    limite = time.time() + secondes

    def surveille(frame, evenement, arg):   # Python l'appelle à chaque ligne exécutée
        if time.time() > limite:
            raise BoucleInfinie
        return surveille

    ancien = sys.gettrace()
    sys.settrace(surveille)
    try:
        return fonction(*entrees)
    finally:
        sys.settrace(ancien)


def verifie(fonction, entrees, attendu, formule, cherche, code=None):
    """Lance la fonction. Si le résultat est faux, affiche où chercher.
    Si attendu vaut ValueError, la fonction doit lever une ValueError."""
    try:
        obtenu = lance(fonction, entrees)
    except BoucleInfinie:
        obtenu = "BOUCLE INFINIE : regarde la boucle while et ce qui change dedans"
    except Exception as erreur:
        if attendu is ValueError and isinstance(erreur, ValueError):
            return
        obtenu = f"PLANTE : {type(erreur).__name__} : {erreur}"
    if obtenu == attendu:
        return
    cible = code or fonction
    lignes, debut = inspect.getsourcelines(cible)
    debut = max(debut, 1)
    fichier = Path(inspect.getsourcefile(cible)).name
    message = f"FICHIER : src/{fichier}:{debut}  ({cible.__name__})\n"
    message += f"OBTENU  : {obtenu}\nATTENDU : {attendu}\nFORMULE : {formule}\n"
    modifiees, resume = cherche_modifs()
    message += resume
    # Si la ligne modifiée est dans une AUTRE fonction, on montre aussi son code.
    numeros = range(debut, debut + len(lignes))
    autres = [nom for nom, fonction in nos_fonctions().items()
              if est_modifiee(nom, fonction) and not meme_code(fonction, cible)]
    if autres and not any(f == fichier and n in numeros for f, n in modifiees):
        message += montre_code(autres[0], modifiees) + "\n"
    message += f"CODE TESTÉ ({cible.__name__}) :\n"
    for i, ligne in enumerate(lignes):
        commentaire = ligne.strip().startswith("#")
        a_regarder = any(mot in ligne for mot in cherche) and not commentaire
        fleche = ">>> " if a_regarder else "    "
        if (fichier, debut + i) in modifiees:
            fleche = "!!! "
        message += f"{fleche}{debut + i} | {ligne}"
    pytest.fail(message, pytrace=False)


def courbe():
    """Courbe jouet du sujet : y² = x³ + 2x + 3 (mod 97)."""
    return EllipticCurve(97, 2, 3)


def est_singuliere(p, a, b):
    """True si EllipticCurve refuse la courbe, False si elle l'accepte."""
    try:
        EllipticCurve(p, a, b)
        return False
    except ValueError:
        return True


def hash_attendu(message):
    """z = SHA-256(message) en big-endian, modulo n."""
    from src.secp256k1 import N
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % N


def signature_attendue(d, k, message):
    """(r, s) avec les formules du cours. pow(k, -1, N) = inverse de k."""
    from src.secp256k1 import CURVE, G, N
    r = CURVE.scalar_mult(k, G).x % N
    s = pow(k, -1, N) * (hash_attendu(message) + r * d) % N
    return r, s


def flux_attendu(longueur):
    """SHA-256(clé + nonce + 0), puis SHA-256(clé + nonce + 1), etc."""
    flux = b""
    for compteur in range(longueur // 32 + 1):
        flux += hashlib.sha256(CLE + NONCE + compteur.to_bytes(8, "big")).digest()
    return flux[:longueur]


def message_erreur(Q):
    """Message d'erreur de validate_public_key, ou None si la clé est acceptée."""
    from src.ecdh import validate_public_key
    try:
        validate_public_key(Q)
        return None
    except ValueError as erreur:
        return str(erreur)


# ---------------------------------------------------------------------------
# JALON 1 : math_utils.py
# ---------------------------------------------------------------------------

def test_01_extended_gcd():
    formule = "q = r0 // r1 ; nouveau = ancien - q * actuel (pour r, u et v)"
    cherche = ["r0", "u0", "v0"]
    verifie(extended_gcd, (240, 46), (2, -9, 47), formule, cherche)
    verifie(extended_gcd, (46, 240), (2, 47, -9), formule, cherche)
    verifie(extended_gcd, (0, 5), (5, 0, 1), formule, cherche)


def test_02_mod_inverse():
    formule = "a*u = 1 (mod m), u entre 1 et m-1 ; ValueError si pgcd != 1"
    cherche = ["extended_gcd", "if g", "return"]
    verifie(mod_inverse, (3, 11), 4, formule, cherche)
    verifie(mod_inverse, (12, 97), 89, formule, cherche)
    verifie(mod_inverse, (-85, 97), 89, formule, cherche)
    verifie(mod_inverse, (0, 97), ValueError, formule, cherche)
    verifie(mod_inverse, (6, 9), ValueError, formule, cherche)


# ---------------------------------------------------------------------------
# JALON 1 : curve.py
# ---------------------------------------------------------------------------

def test_03_egalite():
    formule = "égaux si même x ET même y ; O est égal seulement à O"
    cherche = ["return", "if self"]
    verifie(Point(3, 6).__eq__, (Point(3, 6),), True, formule, cherche)
    verifie(Point(3, 6).__eq__, (Point(3, 91),), False, formule, cherche)
    verifie(Point(3, 6).__eq__, (Point(4, 6),), False, formule, cherche)
    verifie(O.__eq__, (Point.infinity(),), True, formule, cherche)
    verifie(O.__eq__, (Point(3, 6),), False, formule, cherche)


def test_04_affichage():
    formule = "Point(3, 6) s'affiche 'Point(3, 6)' et O s'affiche 'Point(O)'"
    cherche = ["if", "return"]
    verifie(Point(3, 6).__repr__, (), "Point(3, 6)", formule, cherche)
    verifie(O.__repr__, (), "Point(O)", formule, cherche)


def test_05_courbe_singuliere():
    formule = "(4*a**3 + 27*b**2) % p, erreur si == 0"
    cherche = ["valeurCourbe", "discriminant"]
    verifie(est_singuliere, (97, 2, 3), False, formule, cherche, EllipticCurve.__init__)
    verifie(est_singuliere, (97, -3, 2), True, formule, cherche, EllipticCurve.__init__)


def test_06_parametres_courbe():
    formule = "self.p = p ; self.a = a % p ; self.b = b % p"
    cherche = ["self.p =", "self.a =", "self.b ="]

    def parametres():
        c = EllipticCurve(97, 99, 100)
        return c.p, c.a, c.b

    verifie(parametres, (), (97, 2, 3), formule, cherche, EllipticCurve.__init__)


def test_07_is_on_curve():
    formule = "y**2 % p == (x**3 + a*x + b) % p ; O est sur la courbe"
    cherche = ["gauche", "droite", "pt.is_infinity", "True"]
    verifie(courbe().is_on_curve, (Point(3, 6),), True, formule, cherche)
    verifie(courbe().is_on_curve, (Point(3, 7),), False, formule, cherche)
    verifie(courbe().is_on_curve, (O,), True, formule, cherche)


def test_08_neg():
    formule = "-P = (x, -y % p) ; -O = O"
    cherche = ["if P", "return"]
    verifie(courbe().neg, (Point(3, 6),), Point(3, 91), formule, cherche)
    verifie(courbe().neg, (O,), O, formule, cherche)


def test_09_add_neutre():
    formule = "ÉTAPE 1 : O + Q = Q et P + O = P"
    cherche = ["is_infinity", "return Q", "return P"]
    verifie(courbe().add, (O, Point(3, 6)), Point(3, 6), formule, cherche)
    verifie(courbe().add, (Point(3, 6), O), Point(3, 6), formule, cherche)


def test_10_add_opposes():
    formule = "ÉTAPE 2 : si x1 == x2 et (y1 + y2) % p == 0, résultat O"
    cherche = ["P.x == Q.x and", "infinity()"]
    verifie(courbe().add, (Point(3, 6), Point(3, 91)), O, formule, cherche)
    verifie(courbe().add, (Point(96, 0), Point(96, 0)), O, formule, cherche)


def test_11_add_deux_points_differents():
    formule = "pente = (y2-y1) * inverse(x2-x1) ; x3 = pente**2 - x1 - x2 ; y3 = pente*(x1-x3) - y1"
    cherche = ["lam =", "x3 =", "y3 =", "return Point(x3"]
    verifie(courbe().add, (Point(3, 6), Point(80, 10)), Point(80, 87), formule, cherche)


def test_12_add_doublement():
    formule = "pente = (3*x1**2 + a) * inverse(2*y1)"
    cherche = ["lam =", "if P.x == Q.x and P.y"]
    verifie(courbe().add, (Point(3, 6), Point(3, 6)), Point(80, 10), formule, cherche)


# ---------------------------------------------------------------------------
# JALON 2 : scalar_mult et secp256k1
# ---------------------------------------------------------------------------

def test_13_scalar_mult():
    formule = "si bit = 1 : result + addend ; puis addend + addend ; puis k >>= 1 ; si k < 0 : (-k) * (-P)"
    cherche = ["if k", "while k", "result =", "addend =", "k >>=", "(-k", "return result"]
    verifie(courbe().scalar_mult, (0, Point(3, 6)), O, formule, cherche)
    verifie(courbe().scalar_mult, (3, Point(3, 6)), Point(80, 87), formule, cherche)
    verifie(courbe().scalar_mult, (4, Point(3, 6)), Point(3, 91), formule, cherche)
    verifie(courbe().scalar_mult, (-2, Point(3, 6)), Point(80, 87), formule, cherche)


def test_14_secp256k1():
    import src.secp256k1 as secp
    formule = "p = 2**256 - 2**32 - 977 ; a = 0 ; b = 7 ; G sur la courbe ; n*G = O"
    cherche = ["P =", "A =", "B =", "GX =", "GY =", "N =", "CURVE =", "G ="]

    def parametres():
        return secp.CURVE.p, secp.CURVE.a, secp.CURVE.b

    verifie(parametres, (), (2**256 - 2**32 - 977, 0, 7), formule, cherche, secp)
    verifie(secp.CURVE.is_on_curve, (secp.G,), True, formule, cherche, secp)
    verifie(secp.CURVE.scalar_mult, (secp.N, secp.G), O, formule, cherche, secp)


# ---------------------------------------------------------------------------
# JALON 3 : ecdh.py
# ---------------------------------------------------------------------------

def test_15_generate_keypair():
    from src.ecdh import generate_keypair
    from src.secp256k1 import CURVE, G, N
    formule = "d au hasard dans [1, n-1] = randbelow(N - 1) + 1 ; Q = d*G"
    cherche = ["d =", "Q =", "return"]
    # On remplace le hasard par la plus petite valeur, puis par la plus grande.
    with patch("secrets.randbelow", lambda n: 0):
        verifie(generate_keypair, (), (1, G), formule, cherche)
    with patch("secrets.randbelow", lambda n: n - 1):
        verifie(generate_keypair, (), (N - 1, CURVE.neg(G)), formule, cherche)


def test_16_validate_public_key():
    from src.ecdh import validate_public_key
    from src.secp256k1 import CURVE, G, N, P
    formule = "refuser si : Q = O ; x ou y hors de [0, p-1] ; Q hors de la courbe ; n*Q != O"
    cherche = ["if "]
    debut = "clé publique invalide : "
    hors_p = debut + "coordonnées hors de [0, p-1]"
    hors_courbe = debut + "point hors de la courbe"
    for Q, attendu in [
        (G, None),
        (O, debut + "point à l'infini"),
        (Point(G.x + P, G.y), hors_p),
        (Point(G.x, G.y + P), hors_p),
        (Point(G.x - P, G.y), hors_p),
        (Point(G.x, G.y - P), hors_p),
        (Point(1, 1), hors_courbe),
        (Point(N + 5, 1), hors_courbe),   # x < p : c'est p la limite, pas n
    ]:
        verifie(message_erreur, (Q,), attendu, formule, cherche, validate_public_key)
    # On fait croire que n*Q = G (et pas O) : la clé doit être refusée.
    with patch.object(CURVE, "scalar_mult", lambda k, A: G):
        verifie(message_erreur, (G,), debut + "n·Q != O", formule, cherche, validate_public_key)


def test_17_compute_shared_secret():
    from src.ecdh import compute_shared_secret
    from src.secp256k1 import CURVE, G
    formule = "valider la clé ; S = d * Q_pair ; K = SHA-256(S.x sur 32 octets, big)"
    cherche = ["validate", "S =", "return"]
    S = CURVE.scalar_mult(2 * D, G)
    attendu = hashlib.sha256(S.x.to_bytes(32, "big")).digest()
    verifie(compute_shared_secret, (D, CURVE.scalar_mult(2, G)), attendu, formule, cherche)
    verifie(compute_shared_secret, (D, Point(1, 1)), ValueError, formule, cherche)


def test_18_keystream():
    from src.ecdh import _keystream
    formule = "SHA-256(key + nonce + compteur sur 8 octets) ; compteur = 0, 1, 2... ; couper à length"
    cherche = ["counter", "while", "return"]
    verifie(_keystream, (CLE, NONCE, 40), flux_attendu(40), formule, cherche)


def test_19_encrypt():
    from src.ecdh import encrypt
    formule = "nonce (16 octets) + (message XOR flux)"
    cherche = ["nonce =", "ks =", "return"]
    chiffre = bytes(a ^ b for a, b in zip(MESSAGE, flux_attendu(len(MESSAGE))))
    with patch("secrets.token_bytes", lambda n: b"n" * n):
        verifie(encrypt, (CLE, MESSAGE), NONCE + chiffre, formule, cherche)


def test_20_decrypt():
    from src.ecdh import decrypt
    formule = "nonce = 16 premiers octets ; message = reste XOR flux"
    cherche = ["nonce, body", "ks =", "return"]
    chiffre = bytes(a ^ b for a, b in zip(MESSAGE, flux_attendu(len(MESSAGE))))
    verifie(decrypt, (CLE, NONCE + chiffre), MESSAGE, formule, cherche)


# ---------------------------------------------------------------------------
# JALON 3 : ecdsa.py
# ---------------------------------------------------------------------------

def test_21_hash_message():
    from src.ecdsa import hash_message
    formule = "z = SHA-256(message), en entier big-endian, modulo n"
    cherche = ["digest =", "return"]
    for message in (MESSAGE, b"", b"autre"):
        verifie(hash_message, (message,), hash_attendu(message), formule, cherche)
    verifie(hash_message, (MESSAGE, 97), int.from_bytes(hashlib.sha256(MESSAGE).digest(), "big") % 97,
            formule, cherche)


def test_22_sign():
    from src.ecdsa import sign
    from src.secp256k1 import N
    formule = "r = (k*G).x % N ; s = inverse(k, N) * (z + r*d) % N ; k dans [1, n-1]"
    cherche = ["z =", "k =", "if ", "r =", "s =", "return"]
    verifie(sign, (D, MESSAGE, K), signature_attendue(D, K, MESSAGE), formule, cherche)
    verifie(sign, (D, MESSAGE, 0), ValueError, formule, cherche)
    verifie(sign, (D, MESSAGE, N), ValueError, formule, cherche)
    # Sans nonce imposé : on remplace le hasard par 0, donc k = 1.
    with patch("secrets.randbelow", lambda n: 0):
        verifie(sign, (D, MESSAGE), signature_attendue(D, 1, MESSAGE), formule, cherche)


def test_23_sign_modulo_n():
    from src.ecdsa import sign
    from src.secp256k1 import CURVE, N
    formule = "r = x % N (modulo n, PAS modulo p)"
    cherche = ["r ="]
    # On fait croire que k*G a pour abscisse n + 5 : r doit valoir 5.
    s = pow(K, -1, N) * (hash_attendu(MESSAGE) + 5 * D) % N
    with patch.object(CURVE, "scalar_mult", lambda k, A: Point(N + 5, 1)):
        verifie(sign, (D, MESSAGE, K), (5, s), formule, cherche)


def test_24_verify_accepte():
    from src.ecdsa import verify
    from src.secp256k1 import CURVE, G, N
    formule = "w = inverse(s, N) ; u1 = z*w % N ; u2 = r*w % N ; X = u1*G + u2*Q ; valide si X.x % N == r"
    cherche = ["if ", "z =", "w =", "u1 =", "u2 =", "X =", "return X"]
    Q = CURVE.scalar_mult(D, G)
    r, s = signature_attendue(D, K, MESSAGE)
    verifie(verify, (Q, MESSAGE, (r, s)), True, formule, cherche)
    verifie(verify, (Q, MESSAGE, (r, N - s)), True, formule, cherche)  # malléabilité


def test_25_verify_refuse():
    from src.ecdsa import verify
    from src.secp256k1 import CURVE, G, N
    formule = "refuser si : r ou s hors de [1, n-1] ; Q = O ou hors courbe ; X.x % N != r ; jamais d'exception"
    cherche = ["if ", "return", "except"]
    Q = CURVE.scalar_mult(D, G)
    r, s = signature_attendue(D, K, MESSAGE)
    for cle, message, signature in [
        (Q, b"autre message", (r, s)),
        (Q, MESSAGE, (r + 1, s)),
        (Q, MESSAGE, (r, s + 1)),
        (Q, MESSAGE, (r, s + N)),
        (Q, MESSAGE, (r, s - N)),
        (Q, MESSAGE, (0, s)),
        (Q, MESSAGE, (r, 0)),
        (G, MESSAGE, (r, s)),
        (O, MESSAGE, signature_attendue(0, K, MESSAGE)),   # clé O : d = 0
        (None, MESSAGE, (r, s)),
        (Q, MESSAGE, "nimportequoi"),
    ]:
        verifie(verify, (cle, message, signature), False, formule, cherche)


def test_26_verify_cas_rares():
    from src.ecdsa import verify
    from src.secp256k1 import CURVE, G, N
    formule = "X.x % N == r (modulo n, PAS modulo p) ; refuser r = 0, une clé hors courbe et X = O"
    cherche = ["if ", "return"]
    # On choisit nous-mêmes le point X calculé par verify.
    for X, cle, signature, attendu in [
        (Point(N + 5, 1), G, (5, 1), True),
        (Point(0, 1), G, (0, 1), False),
        (Point(5, 1), Point(1, 1), (5, 1), False),
        (O, G, (5, 1), False),
    ]:
        with patch.object(CURVE, "scalar_mult", lambda k, A: G), \
             patch.object(CURVE, "add", lambda A, B: X):
            verifie(verify, (cle, MESSAGE, signature), attendu, formule, cherche)


# ---------------------------------------------------------------------------
# CONTRÔLE FINAL : le code est-il toujours celui que nous avons écrit ?
# ---------------------------------------------------------------------------

def nos_fonctions():
    """Toutes nos fonctions des jalons 1 à 3, avec leur nom."""
    fonctions = {
        "extended_gcd": extended_gcd,
        "mod_inverse": mod_inverse,
        "Point.__init__": Point.__init__,
        "Point.infinity": Point.infinity,
        "Point.__eq__": Point.__eq__,
        "Point.__hash__": Point.__hash__,
        "Point.__repr__": Point.__repr__,
        "EllipticCurve.__init__": EllipticCurve.__init__,
        "is_on_curve": EllipticCurve.is_on_curve,
        "neg": EllipticCurve.neg,
        "add": EllipticCurve.add,
        "scalar_mult": EllipticCurve.scalar_mult,
    }
    try:
        from src import ecdh, ecdsa
    except Exception:          # un bug dans curve.py peut empêcher de les charger
        return fonctions
    fonctions.update({
        "generate_keypair": ecdh.generate_keypair,
        "validate_public_key": ecdh.validate_public_key,
        "compute_shared_secret": ecdh.compute_shared_secret,
        "_keystream": ecdh._keystream,
        "encrypt": ecdh.encrypt,
        "decrypt": ecdh.decrypt,
        "hash_message": ecdsa.hash_message,
        "sign": ecdsa.sign,
        "verify": ecdsa.verify,
    })
    return fonctions


def lignes_utiles(code):
    """Les lignes de code, sans les commentaires ni les lignes vides.
    Retourne deux listes : les numéros des lignes et leur contenu sans espaces."""
    numeros, contenus = [], []
    for i, ligne in enumerate(code.splitlines()):
        ligne = ligne.split("#")[0].rstrip()
        decalage = len(ligne) - len(ligne.lstrip())
        contenu = "".join(ligne.split())
        if contenu:
            numeros.append(i)
            contenus.append(f"{decalage}:{contenu}")
    return numeros, contenus


# Notre code d'origine. Pour le recalculer après un vrai changement :
# python -m test_interC
ORIGINAL = {
    "extended_gcd": r'''def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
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
    return r0, u0, v0''',
    "mod_inverse": r'''def mod_inverse(a: int, m: int) -> int:
    """
    Inverse de a modulo m : l'unique u de [1, m-1] tel que a*u ≡ 1 (mod m).

    Doit lever ValueError si a n'est pas inversible modulo m.
    Exemple : mod_inverse(12, 97) -> 89.
    """
    g, u, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {m}")
    return u % m''',
    "Point.__init__": r'''    def __init__(self, x: Optional[int], y: Optional[int], is_infinity: bool = False):
        self.x = None if is_infinity else x
        self.y = None if is_infinity else y
        self.is_infinity = is_infinity''',
    "Point.infinity": r'''    @classmethod
    def infinity(cls) -> "Point":
        """Construit le point à l'infini O."""
        return cls(None, None, is_infinity=True)''',
    "Point.__eq__": r'''    def __eq__(self, other: object) -> bool:
        # TODO (Jalon 1) : deux points à l'infini sont égaux ;
        # un point à l'infini n'est égal à aucun point affine.
        if not isinstance(other, Point):
            return NotImplemented
        if self.is_infinity or other.is_infinity:
            return self.is_infinity and other.is_infinity
        return self.x == other.x and self.y == other.y''',
    "Point.__hash__": r'''    def __hash__(self) -> int:
        return hash((self.x, self.y, self.is_infinity))''',
    "Point.__repr__": r'''    def __repr__(self) -> str:
        # TODO (Jalon 1) : affichage lisible, par ex. "Point(3, 6)" ou "Point(O)"
        if self.is_infinity:
            return "Point(O)"
        return f"Point({self.x}, {self.y})"''',
    "EllipticCurve.__init__": r'''    def __init__(self, p: int, a: int, b: int): # Si 4a³ + 27b² ≡ 0 (mod p), la courbe est singulière.
        # TODO (Jalon 1) : lever ValueError si la courbe est singulière
       
        valeurCourbe = 4 * a**3 + 27 * b**2 
        discriminant = valeurCourbe % p 

        if  discriminant == 0 : 
            raise ValueError(" courbe singulière : 4a³ + 27b² ≡ 0 (mod p)  ")
       
        self.p = p
        self.a = a % p
        self.b = b % p''',
    "is_on_curve": r'''    def is_on_curve(self, pt: Point) -> bool: # y² ≡ x³ + a·x + b (mod p) pour etre egale 
        """Vrai si pt appartient à la courbe (O y appartient toujours)."""

        if pt.is_infinity  : 
            return True

        gauche = (pt.y**2)% self.p
        droite = (pt.x**3 + self.a * pt.x + self.b) %self.p
        
        return gauche == droite''',
    "neg": r'''    def neg(self, P: Point) -> Point: # on change que l'inverse de y 
        """Opposé de P."""
        if P.is_infinity:
            return Point.infinity()

        return Point(P.x, (-P.y) % self.p)''',
    "add": r'''    def add(self, P: Point, Q: Point) -> Point:
        """Loi de groupe P + Q : suivre l'algorithme en 4 étapes du sujet."""
        p = self.p

        # ÉTAPE 1 : le neutre O (comme 0 + 5 = 5)
        # O + Q = Q  et  P + O = P
        if P.is_infinity:
            return Q
        if Q.is_infinity:
            return P

        # ÉTAPE 2 : points opposés -> droite verticale -> résultat O
        # Si x1 = x2 et y1 + y2 ≡ 0 (mod p), alors P + Q = O
        # (couvre aussi le doublement d'un point avec y = 0)
        if P.x == Q.x and (P.y + Q.y) % p == 0:
            return Point.infinity()

        # ÉTAPE 3 : la pente λ (« lam », car lambda est un mot réservé de Python)
        # On ne divise pas dans F_p : on multiplie par l'inverse modulaire.
        if P.x == Q.x and P.y == Q.y:
            # P = Q : doublement, on prend la TANGENTE
            # λ = (3·x1² + a) · (2·y1)⁻¹  mod p
            lam = (3 * P.x**2 + self.a) * mod_inverse(2 * P.y, p) % p
        else:
            # P ≠ Q : addition, on prend la SÉCANTE (droite entre P et Q)
            # λ = (y2 − y1) · (x2 − x1)⁻¹  mod p
            lam = (Q.y - P.y) * mod_inverse(Q.x - P.x, p) % p

        # ÉTAPE 4 : coordonnées du résultat R = (x3, y3)
        # x3 = λ² − x1 − x2      mod p
        # y3 = λ·(x1 − x3) − y1  mod p
        x3 = (lam**2 - P.x - Q.x) % p
        y3 = (lam * (P.x - x3) - P.y) % p
        return Point(x3, y3)''',
    "scalar_mult": r'''    def scalar_mult(self, k: int, P: Point) -> Point:
        """Multiplication scalaire k·P par l'algorithme Double-and-Add."""
        if k < 0:
            return self.scalar_mult(-k, self.neg(P))
        result = Point.infinity()      # résultat = O (neutre), comme 0 pour une somme
        addend = P                     # vaudra P, 2P, 4P, 8P, ...
        while k > 0:
            if k & 1:                  # le bit de poids faible de k vaut 1
                result = self.add(result, addend)
            addend = self.add(addend, addend)   # on double
            k >>= 1                    # on passe au bit suivant
        return result''',
    "generate_keypair": r'''def generate_keypair() -> Tuple[int, Point]:
    """Retourne (d, Q) avec d tiré avec le module secrets dans [1, n-1] et Q = d·G."""
    d = secrets.randbelow(N - 1) + 1          # d dans [1, n-1] (modulo n)
    Q = CURVE.scalar_mult(d, G)               # Q = d·G (coordonnées modulo p)
    return d, Q''',
    "validate_public_key": r'''def validate_public_key(Q: Point) -> None:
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
        raise ValueError("clé publique invalide : n·Q != O")''',
    "compute_shared_secret": r'''def compute_shared_secret(private_key: int, peer_public_key: Point) -> bytes:
    """S = d · Q_pair, puis clé symétrique K = SHA-256(S.x codé sur 32 octets big-endian)."""
    validate_public_key(peer_public_key)                    # on refuse une clé douteuse
    S = CURVE.scalar_mult(private_key, peer_public_key)     # S = d·Q_pair
    if S.is_infinity:
        raise ValueError("secret partagé invalide : S = O")
    return hashlib.sha256(S.x.to_bytes(32, byteorder="big")).digest()''',
    "_keystream": r'''def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Flux pseudo-aléatoire SHA-256(key || nonce || compteur) — mode compteur."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])''',
    "encrypt": r'''def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Format : nonce (16 octets) || chiffré. Non authentifié : usage pédagogique uniquement."""
    nonce = secrets.token_bytes(16)
    ks = _keystream(key, nonce, len(plaintext))
    return nonce + bytes(a ^ b for a, b in zip(plaintext, ks))''',
    "decrypt": r'''def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Opération inverse de encrypt."""
    nonce, body = ciphertext[:16], ciphertext[16:]
    ks = _keystream(key, nonce, len(body))
    return bytes(a ^ b for a, b in zip(body, ks))''',
    "hash_message": r'''def hash_message(message: bytes, n: int = N) -> int:
    """FOURNI : condensat SHA-256 interprété en entier big-endian puis réduit mod n."""
    digest = hashlib.sha256(message).digest()
    return int.from_bytes(digest, byteorder="big") % n''',
    "sign": r'''def sign(private_key: int, message: bytes, k_nonce: Optional[int] = None) -> Signature:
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
            raise ValueError("nonce imposé inutilisable (r ou s nul)")''',
    "verify": r'''def verify(public_key: Point, message: bytes, signature: Signature) -> bool:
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
        return False''',
}


def meme_code(f, g):
    """True si f et g sont la même fonction (méthode liée ou non)."""
    return getattr(f, "__func__", f) is getattr(g, "__func__", g)


def est_modifiee(nom, fonction):
    """True si la fonction n'est plus comme dans ORIGINAL."""
    return lignes_utiles(ORIGINAL[nom])[1] != lignes_utiles(inspect.getsource(fonction))[1]


def montre_code(nom, modifiees):
    """Le code d'une fonction modifiée, avec !!! devant les lignes changées."""
    fonction = nos_fonctions()[nom]
    lignes, debut = inspect.getsourcelines(fonction)
    fichier = Path(inspect.getsourcefile(fonction)).name
    texte = f"CODE MODIFIÉ ({nom}) :\n"
    for i, ligne in enumerate(lignes):
        fleche = "!!! " if (fichier, debut + i) in modifiees else "    "
        texte += f"{fleche}{debut + i} | {ligne}"
    return texte


def cherche_modifs():
    """Compare nos fonctions avec ORIGINAL.
    Retourne les lignes modifiées {(fichier, numéro)} et un résumé à afficher."""
    modifiees = set()
    resume = ""
    for nom, fonction in nos_fonctions().items():
        avant = ORIGINAL[nom].splitlines()
        apres, debut = inspect.getsourcelines(fonction)
        fichier = Path(inspect.getsourcefile(fonction)).name
        num_avant, code_avant = lignes_utiles(ORIGINAL[nom])
        num_apres, code_apres = lignes_utiles("".join(apres))
        # difflib compare les deux listes : a1:a2 = avant, b1:b2 = maintenant
        comparaison = difflib.SequenceMatcher(None, code_avant, code_apres, autojunk=False)
        for action, a1, a2, b1, b2 in comparaison.get_opcodes():
            if action == "equal":
                continue
            anciennes = [avant[i].strip() for i in num_avant[a1:a2]]
            for n, i in enumerate(num_apres[b1:b2]):
                modifiees.add((fichier, debut + i))
                mot = "REMPLACÉE" if n < len(anciennes) else "AJOUTÉE"
                resume += f"LIGNE {mot} : src/{fichier}:{debut + i}  ({nom})\n"
                resume += f"    MAINTENANT : {apres[i].strip()}\n"
                if n < len(anciennes):
                    resume += f"    RÉPONSE    : {anciennes[n]}\n"
                else:
                    resume += "    RÉPONSE    : enlever cette ligne\n"
            for ancienne in anciennes[b2 - b1:]:
                position = debut + num_apres[max(b2 - 1, 0)]
                resume += f"LIGNE SUPPRIMÉE : src/{fichier}, après la ligne {position}  ({nom})\n"
                resume += f"    RÉPONSE    : remettre {ancienne}\n"
    return modifiees, resume


def test_27_code_modifie():
    modifiees, resume = cherche_modifs()
    if len(nos_fonctions()) < len(ORIGINAL):
        resume += "ATTENTION : src/ecdh.py ou src/ecdsa.py ne se charge pas\n"
    if resume:
        pytest.fail(resume, pytrace=False)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    for nom, fonction in nos_fonctions().items():
        print(f'    "{nom}": r\'\'\'{inspect.getsource(fonction).rstrip()}\'\'\',')
