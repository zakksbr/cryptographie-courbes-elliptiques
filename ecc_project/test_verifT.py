"""
Vérifie que nos fichiers de TESTS n'ont pas été modifiés.
- tests/test_ecc.py : comparé ligne par ligne avec la copie plus bas
- test_interC.py : comparé avec son empreinte SHA-256

Lancement (depuis ecc_project) : python -m pytest test_verifT.py
Après un vrai changement de nos tests : python -m test_verifT
"""
import difflib
import hashlib
from pathlib import Path

import pytest

DOSSIER = Path(__file__).parent
TEST_ECC = DOSSIER / "tests" / "test_ecc.py"
INTERC = DOSSIER / "test_interC.py"


def lignes_utiles(texte):
    """Liste de (numéro, ligne), sans les lignes vides ni les lignes de commentaire."""
    resultat = []
    for numero, ligne in enumerate(texte.splitlines(), start=1):
        if ligne.strip() and not ligne.strip().startswith("#"):
            resultat.append((numero, ligne.rstrip()))
    return resultat


def compare(texte_avant, texte_apres, nom):
    """Compare les deux textes et décrit chaque différence."""
    avant = lignes_utiles(texte_avant)
    apres = lignes_utiles(texte_apres)
    resume = ""
    # difflib compare les deux listes : a1:a2 = avant, b1:b2 = maintenant
    comparaison = difflib.SequenceMatcher(
        None, [ligne for _, ligne in avant], [ligne for _, ligne in apres], autojunk=False)
    for action, a1, a2, b1, b2 in comparaison.get_opcodes():
        if action == "equal":
            continue
        anciennes = [ligne.strip() for _, ligne in avant[a1:a2]]
        for n, (numero, ligne) in enumerate(apres[b1:b2]):
            if n < len(anciennes):
                resume += f"LIGNE REMPLACÉE : {nom}:{numero}\n"
                resume += f"    MAINTENANT : {ligne.strip()}\n"
                resume += f"    RÉPONSE    : {anciennes[n]}\n"
            else:
                resume += f"LIGNE AJOUTÉE : {nom}:{numero}\n"
                resume += f"    MAINTENANT : {ligne.strip()}\n"
                resume += "    RÉPONSE    : enlever cette ligne\n"
        for ancienne in anciennes[b2 - b1:]:
            position = apres[b2 - 1][0] if b2 > 0 else 0
            resume += f"LIGNE SUPPRIMÉE : {nom}, après la ligne {position}\n"
            resume += f"    RÉPONSE    : remettre {ancienne}\n"
    return resume


def empreinte(chemin):
    """SHA-256 du fichier (les 10 premiers caractères)."""
    return hashlib.sha256(chemin.read_text(encoding="utf-8").encode()).hexdigest()[:10]


def test_ecc_intact():
    resume = compare(COPIE_ECC, TEST_ECC.read_text(encoding="utf-8"), "tests/test_ecc.py")
    if resume:
        pytest.fail(resume, pytrace=False)


def test_interC_intact():
    if empreinte(INTERC) != EMPREINTE_INTERC:
        pytest.fail("test_interC.py a été modifié : ne lui fais pas confiance, "
                    "compare avec tes formules", pytrace=False)


# ---------------------------------------------------------------------------
# NOS VERSIONS D'ORIGINE
# ---------------------------------------------------------------------------

EMPREINTE_INTERC = "e6b47f41d1"

COPIE_ECC = r'''"""
Tests fournis = POINTS DE CONTRÔLE des jalons 1 et 2. Lancement : python -m pytest -v

Ces tests ne valident pas la SAE : ils vous disent seulement si vous êtes prêts
pour la suite. À vous d'écrire les tests des jalons 3 et 4 (classes à compléter
en bas du fichier) : on vous demandera en soutenance de les expliquer et d'en
ajouter un en direct.
"""
import unittest
from pathlib import Path

from src.curve import EllipticCurve, Point
from src.math_utils import extended_gcd, mod_inverse

TOY = EllipticCurve(p=97, a=2, b=3)
P_TOY = Point(3, 6)  # attention : d'ordre 5 seulement (5P = O)
G_TOY = Point(0, 10)  # d'ordre 50 : meilleur point pour tester scalar_mult
O = Point.infinity()


class TestJalon1(unittest.TestCase):
    def test_extended_gcd_bezout(self):
        for a, b in [(240, 46), (17, 97), (12, 97), (0, 5)]:
            g, u, v = extended_gcd(a, b)
            self.assertEqual(a * u + b * v, g)

    def test_mod_inverse(self):
        self.assertEqual(mod_inverse(3, 11), 4)
        self.assertEqual(mod_inverse(12, 97), 89)
        with self.assertRaises(ValueError):
            mod_inverse(0, 97)

    def test_point_on_curve(self):
        self.assertTrue(TOY.is_on_curve(P_TOY))
        self.assertFalse(TOY.is_on_curve(Point(3, 7)))

    def test_doubling_value(self):
        # Exemple du sujet : 2P = (80, 10)
        self.assertEqual(TOY.add(P_TOY, P_TOY), Point(80, 10))

    def test_neutral_and_opposite(self):
        self.assertEqual(TOY.add(P_TOY, O), P_TOY)
        self.assertEqual(TOY.add(O, P_TOY), P_TOY)
        self.assertEqual(TOY.add(P_TOY, TOY.neg(P_TOY)), O)


class TestJalon2(unittest.TestCase):
    def test_scalar_mult_matches_naive(self):
        # G_TOY est d'ordre 50 : k < 120 parcourt plus de deux cycles complets.
        acc = O
        for k in range(0, 120):
            self.assertEqual(TOY.scalar_mult(k, G_TOY), acc, f"k = {k}")
            acc = TOY.add(acc, G_TOY)

    def test_toy_point_orders(self):
        self.assertEqual(TOY.scalar_mult(5, P_TOY), O)
        self.assertEqual(TOY.scalar_mult(50, G_TOY), O)
        self.assertNotEqual(TOY.scalar_mult(25, G_TOY), O)

    def test_order_of_generator(self):
        from src.secp256k1 import CURVE, G, N

        self.assertTrue(CURVE.is_on_curve(G))
        self.assertEqual(CURVE.scalar_mult(N, G), O)


def signer_a_la_main(d, k, message):
    """Fabrique une signature ECDSA avec les formules du cours (sans utiliser sign).
    Retourne (Q, (r, s)) : la clé publique et la signature."""
    from src.ecdsa import hash_message
    from src.secp256k1 import CURVE, G, N

    Q = CURVE.scalar_mult(d, G)              # clé publique Q = d·G
    z = hash_message(message)                # z = H(m) mod n
    r = CURVE.scalar_mult(k, G).x % N        # r = x(k·G) mod n
    s = mod_inverse(k, N) * (z + r * d) % N  # s = k⁻¹(z + r·d) mod n
    return Q, (r, s)


class TestJalon3(unittest.TestCase):
    def test_same_shared_key(self):
        from src.ecdh import compute_shared_secret, generate_keypair

        d_a, q_a = generate_keypair()
        d_b, q_b = generate_keypair()
        self.assertEqual(compute_shared_secret(d_a, q_b), compute_shared_secret(d_b, q_a))

    def test_keypair_is_valid(self):
        from src.ecdh import generate_keypair
        from src.secp256k1 import CURVE, G, N

        d, q = generate_keypair()
        self.assertTrue(1 <= d <= N - 1)
        self.assertTrue(CURVE.is_on_curve(q))
        self.assertEqual(CURVE.scalar_mult(d, G), q)

    def test_invalid_public_keys_rejected(self):
        from src.ecdh import validate_public_key
        from src.secp256k1 import CURVE, G, P

        validate_public_key(G)  # une bonne clé ne lève rien
        with self.assertRaises(ValueError):
            validate_public_key(Point.infinity())          # O refusé
        with self.assertRaises(ValueError):
            validate_public_key(Point(G.x, (G.y + 1) % P))  # hors courbe
        with self.assertRaises(ValueError):
            validate_public_key(Point(G.x + P, G.y))        # coordonnée hors [0, p-1]
        with self.assertRaises(ValueError):
            validate_public_key(Point(1, 1))                # hors courbe

    def test_encrypt_then_decrypt(self):
        from src.ecdh import compute_shared_secret, decrypt, encrypt, generate_keypair

        d_a, q_a = generate_keypair()
        d_b, q_b = generate_keypair()
        message = "Bonjour Bob".encode()
        chiffre = encrypt(compute_shared_secret(d_a, q_b), message)
        self.assertNotEqual(chiffre[16:], message)
        self.assertEqual(decrypt(compute_shared_secret(d_b, q_a), chiffre), message)

    
    # ---------- verify (Walid) ----------
    D = 123456789                  # clé privée de test
    K = 987654321                  # nonce de test
    MESSAGE = b"Je dois 10 euros a Bob"

    def setUp(self):
        # Exécuté avant CHAQUE test : on prépare une signature correcte.
        self.Q, (self.r, self.s) = signer_a_la_main(self.D, self.K, self.MESSAGE)

    def test_verify_accepte_bonne_signature(self):
        from src.ecdsa import verify
        self.assertTrue(verify(self.Q, self.MESSAGE, (self.r, self.s)))

    def test_verify_rejette_message_modifie(self):
        from src.ecdsa import verify
        self.assertFalse(verify(self.Q, b"Je dois 1000 euros a Bob", (self.r, self.s)))

    def test_verify_rejette_r_modifie(self):
        from src.ecdsa import verify
        self.assertFalse(verify(self.Q, self.MESSAGE, (self.r + 1, self.s)))

    def test_verify_rejette_s_modifie(self):
        from src.ecdsa import verify
        self.assertFalse(verify(self.Q, self.MESSAGE, (self.r, self.s + 1)))

    def test_verify_rejette_hors_intervalle(self):
        from src.ecdsa import verify
        from src.secp256k1 import N
        for sig in [(0, self.s), (self.r, 0), (N, self.s), (self.r, N), (-1, self.s)]:
            self.assertFalse(verify(self.Q, self.MESSAGE, sig), f"signature {sig}")

    def test_verify_rejette_mauvaise_cle(self):
        from src.ecdsa import verify
        autre_Q, _ = signer_a_la_main(self.D + 1, self.K, self.MESSAGE)
        self.assertFalse(verify(autre_Q, self.MESSAGE, (self.r, self.s)))

    def test_verify_jamais_exception(self):
        from src.ecdsa import verify
        # Aucune de ces entrées absurdes ne doit faire planter verify.
        self.assertFalse(verify(self.Q, self.MESSAGE, "nimportequoi"))
        self.assertFalse(verify(self.Q, self.MESSAGE, (self.r,)))
        self.assertFalse(verify(None, self.MESSAGE, (self.r, self.s)))
        self.assertFalse(verify(O, self.MESSAGE, (self.r, self.s)))

    def test_verify_malleabilite(self):
        # (r, n − s) est aussi acceptée : c'est la malléabilité d'ECDSA.
        from src.ecdsa import verify
        from src.secp256k1 import N
        self.assertTrue(verify(self.Q, self.MESSAGE, (self.r, N - self.s)))

    def test_sign_equation_holds(self):
        from src.ecdsa import sign, hash_message
        from src.math_utils import mod_inverse
        from src.secp256k1 import CURVE, G, N

        d = 123456789
        Q = CURVE.scalar_mult(d, G)
        message = b"bonjour"
        r, s = sign(d, message)

        self.assertTrue(1 <= r < N and 1 <= s < N)
        z = hash_message(message)
        w = mod_inverse(s, N)
        X = CURVE.add(CURVE.scalar_mult(z * w % N, G),
                      CURVE.scalar_mult(r * w % N, Q))
        self.assertEqual(X.x % N, r)

    def test_sign_same_nonce_same_r(self):
        from src.ecdsa import sign

        r1, s1 = sign(123456789, b"message 1", k_nonce=777)
        r2, s2 = sign(123456789, b"message 2", k_nonce=777)
        self.assertEqual(r1, r2)
        self.assertNotEqual(s1, s2)

    def test_sign_rejects_bad_nonce(self):
        from src.ecdsa import sign
        from src.secp256k1 import N

        with self.assertRaises(ValueError):
            sign(123456789, b"message", k_nonce=0)
        with self.assertRaises(ValueError):
            sign(123456789, b"message", k_nonce=N)


class TestJalon4(unittest.TestCase):
    M1 = b"message 1"
    M2 = b"message 2"

    def setUp(self):
        # Un dossier temporaire par test : les clés écrites par la CLI y restent.
        import tempfile

        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)

    # ---------- attaque du nonce répété ----------
    def test_attack_recovers_private_key(self):
        from demo_attack import recover_private_key
        from src.ecdh import generate_keypair
        from src.ecdsa import sign

        for _ in range(5):
            d, _Q = generate_keypair()
            k, _ = generate_keypair()
            sig1 = sign(d, self.M1, k_nonce=k)
            sig2 = sign(d, self.M2, k_nonce=k)
            self.assertEqual(recover_private_key(self.M1, sig1, self.M2, sig2), d)
            # L'ordre des deux signatures ne doit rien changer.
            self.assertEqual(recover_private_key(self.M2, sig2, self.M1, sig1), d)

    def test_attack_forges_signature(self):
        from demo_attack import recover_private_key
        from src.ecdh import generate_keypair
        from src.ecdsa import sign, verify

        d, Q = generate_keypair()
        sig1 = sign(d, self.M1, k_nonce=777)
        sig2 = sign(d, self.M2, k_nonce=777)
        vole = recover_private_key(self.M1, sig1, self.M2, sig2)
        self.assertTrue(verify(Q, b"message jamais signe", sign(vole, b"message jamais signe")))

    def test_attack_impossible(self):
        from demo_attack import recover_private_key
        from src.ecdsa import sign

        with self.assertRaises(ValueError):     # deux nonces différents
            recover_private_key(self.M1, sign(5, self.M1, k_nonce=777),
                                self.M2, sign(5, self.M2, k_nonce=778))
        with self.assertRaises(ValueError):     # deux fois le même message
            sig = sign(5, self.M1, k_nonce=777)
            recover_private_key(self.M1, sig, self.M1, sig)

    # ---------- ligne de commande ----------
    def cli(self, *arguments):
        """Lance la CLI sans rien afficher. Retourne (code de retour, texte affiché)."""
        import contextlib
        import io

        from src.cli import main

        sortie = io.StringIO()
        with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
            code = main([str(a) for a in arguments])
        return code, sortie.getvalue()

    def signer_un_fichier(self):
        """Crée les clés d'Alice, puis signe doc.txt."""
        doc = self.dossier / "doc.txt"
        doc.write_bytes(b"Je dois 10 euros a Bob")
        alice, sig = self.dossier / "alice", self.dossier / "doc.sig.json"
        self.assertEqual(self.cli("keygen", "--out", alice)[0], 0)
        self.assertEqual(self.cli("sign", "--key", f"{alice}.priv.json",
                                  "--file", doc, "--out", sig)[0], 0)
        return doc, alice, sig

    def test_cli_sign_then_verify(self):
        doc, alice, sig = self.signer_un_fichier()
        code, _ = self.cli("verify", "--pub", f"{alice}.pub.json", "--file", doc, "--sig", sig)
        self.assertEqual(code, 0)

    def test_cli_detects_modified_file(self):
        doc, alice, sig = self.signer_un_fichier()
        doc.write_bytes(b"Je dois 1000 euros a Bob")
        code, _ = self.cli("verify", "--pub", f"{alice}.pub.json", "--file", doc, "--sig", sig)
        self.assertEqual(code, 1)

    def test_cli_rejects_other_public_key(self):
        doc, _, sig = self.signer_un_fichier()
        bob = self.dossier / "bob"
        self.cli("keygen", "--out", bob)
        code, _ = self.cli("verify", "--pub", f"{bob}.pub.json", "--file", doc, "--sig", sig)
        self.assertEqual(code, 1)

    def test_cli_errors_return_1(self):
        doc, alice, sig = self.signer_un_fichier()
        # Fichier absent, puis clé privée donnée à la place de la clé publique.
        for pub in (self.dossier / "absent.pub.json", f"{alice}.priv.json"):
            code, texte = self.cli("verify", "--pub", pub, "--file", doc, "--sig", sig)
            self.assertEqual(code, 1)
            self.assertIn("Erreur", texte)

    def test_cli_exchange(self):
        code, texte = self.cli("exchange", "--message", "Salut Bob, ça va ?")
        self.assertEqual(code, 0)
        self.assertIn("Message déchiffré par Bob    : Salut Bob, ça va ?", texte)


if __name__ == "__main__":
    unittest.main()
'''


if __name__ == "__main__":
    # Remplace l'empreinte et la copie ci-dessus par les versions actuelles.
    moi = Path(__file__)
    texte = moi.read_text(encoding="utf-8")
    debut = texte.index("EMPREINTE_INTERC = ")
    fin = texte.rindex("\n\nif __name__")
    nouveau = f'EMPREINTE_INTERC = "{empreinte(INTERC)}"\n\n'
    nouveau += "COPIE_ECC = r'''" + TEST_ECC.read_text(encoding="utf-8").rstrip() + "\n'''\n"
    moi.write_text(texte[:debut] + nouveau + texte[fin:], encoding="utf-8")
    print("Versions d'origine mises à jour")
