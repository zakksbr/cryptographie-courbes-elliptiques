"""
SAE ECC - Démo express (2 minutes), Jalons 1 à 4.

    python demo_soutenance.py          # présentation : Entrée pour passer à la partie suivante
    python demo_soutenance.py --auto   # sans pause

À lancer depuis le dossier ecc_project/.
"""
import os
import subprocess
import sys
import time

from demo_attack import recover_private_key
from src.curve import EllipticCurve, Point
from src.ecdh import compute_shared_secret, generate_keypair
from src.ecdsa import sign, verify
from src.math_utils import mod_inverse
from src.secp256k1 import CURVE, G, N

try:
    sys.stdout.reconfigure(encoding="utf-8")    # type: ignore[attr-defined]
except AttributeError:
    pass
os.system("")
COULEURS = sys.stdout.isatty() and "NO_COLOR" not in os.environ
L = 66
AUTO = "--auto" in sys.argv
bilan: list = []


def c(code: str, t: str) -> str:
    return f"\033[{code}m{t}\033[0m" if COULEURS else t


def pause() -> None:
    if not AUTO:
        input(c("2", "\n                                   [Entrée pour continuer] "))


def diapo(titre: str, *lignes: str) -> None:
    print("\n" + c("1;36", "╔" + "═" * (L - 2) + "╗"))
    print(c("1;36", "║ ") + c("1", titre.ljust(L - 4)) + c("1;36", " ║"))
    for texte in lignes:
        print(c("1;36", "║ ") + texte.ljust(L - 4) + c("1;36", " ║"))
    print(c("1;36", "╚" + "═" * (L - 2) + "╝"))


def ok(texte: str, condition: bool = True) -> None:
    bilan.append(condition)
    print("   " + (c("1;32", "✔ ") if condition else c("1;31", "✘ ")) + texte)


def pt(P: Point) -> str:
    return "O" if P.is_infinity else f"({P.x}, {P.y})"


# ------------------------------------------------------------------ ouverture
print()
diapo("SAE R3.09 - Cryptographie sur courbes elliptiques",
      "",
      "Ce qu'on a réalisé :",
      "  Jalon 1  l'arithmétique et la loi de groupe sur la courbe",
      "  Jalon 2  la multiplication k·P (Double-and-Add)",
      "  Jalon 3  l'échange de clés ECDH et la signature ECDSA",
      "  Jalon 4  la ligne de commande et l'attaque du nonce répété",
      "",
      "Démo : les tests, puis un exemple concret de chaque jalon.")
pause()

# ---------------------------------------------------------------------- tests
diapo("0. Les tests : pytest tests")
dossier = os.path.dirname(os.path.abspath(__file__))
proc = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "--no-header", "-p", "no:cacheprovider"],
                      cwd=dossier, capture_output=True, text=True, encoding="utf-8",
                      env=dict(os.environ, PYTHONUTF8="1"))
resume = [x for x in proc.stdout.strip().splitlines() if x.strip()][-1]
print("   " + resume)
ok("les tests des Jalons 1 à 4 passent", proc.returncode == 0)
pause()

# -------------------------------------------------------------------- Jalon 1
diapo("Jalon 1 : loi de groupe",
      "Courbe y² = x³ + 2x + 3 modulo 97, point P = (3, 6)")
TOY = EllipticCurve(97, 2, 3)
P = Point(3, 6)
ok(f"on ne divise pas : 12⁻¹ = {mod_inverse(12, 97)} modulo 97  (12 × 89 = 11×97 + 1)", mod_inverse(12, 97) == 89)
ok("P est bien sur la courbe : 6² = 36 = 3³ + 2·3 + 3", TOY.is_on_curve(P))
ok(f"P + P = 2P = {pt(TOY.add(P, P))}", TOY.add(P, P) == Point(80, 10))
ok(f"P + (−P) = P + (3, 91) = {pt(TOY.add(P, TOY.neg(P)))}  (le point à l'infini)",
   TOY.add(P, TOY.neg(P)).is_infinity)
pause()

# -------------------------------------------------------------------- Jalon 2
diapo("Jalon 2 : multiplication scalaire (Double-and-Add)",
      "13 = 1101 en binaire = 8 + 4 + 1   donc   13·G = 8G + 4G + G")
G_TOY = Point(0, 10)
res = TOY.scalar_mult(13, G_TOY)
ok(f"13·G = {pt(res)}  en 4 doublages et 3 additions au lieu de 12", res == Point(87, 70))
debut = time.perf_counter()
CURVE.scalar_mult(10_000, G)
t_da = time.perf_counter() - debut
debut = time.perf_counter()
acc = Point.infinity()
for _ in range(10_000):
    acc = CURVE.add(acc, G)
t_naif = time.perf_counter() - debut
ok(f"sur secp256k1, k = 10 000 : {t_da * 1000:.1f} ms au lieu de {t_naif * 1000:.0f} ms "
   f"(×{t_naif / t_da:.0f} plus rapide)", t_da < t_naif and acc == CURVE.scalar_mult(10_000, G))
pause()

# ------------------------------------------------------------------ Jalon 3 a
diapo("Jalon 3 : ECDH (Alice et Bob, même clé secrète)",
      "Courbe jouet, G = (0, 10).  Alice choisit 3, Bob choisit 4.")
qa, qb = TOY.scalar_mult(3, G_TOY), TOY.scalar_mult(4, G_TOY)
print(f"   Alice envoie Q_A = 3·G = {pt(qa)}     Bob envoie Q_B = 4·G = {pt(qb)}")
sa, sb = TOY.scalar_mult(3, qb), TOY.scalar_mult(4, qa)
ok(f"Alice calcule 3·Q_B = {pt(sa)}  /  Bob calcule 4·Q_A = {pt(sb)} : même secret, sans envoyer 3 ni 4",
   sa == sb == Point(74, 20))
da, QA = generate_keypair()
db, QB = generate_keypair()
ok("pareil avec de vraies clés de 256 bits (secp256k1) : clés identiques",
   compute_shared_secret(da, QB) == compute_shared_secret(db, QA))
try:
    compute_shared_secret(da, Point(1, 1))
    refuse = False
except ValueError:
    refuse = True
ok("un faux point (1, 1) hors de la courbe est refusé", refuse)
pause()

# ------------------------------------------------------------------ Jalon 3 b
diapo("Jalon 3 : ECDSA (signer un virement)",
      "Alice signe (clé privée), Bob vérifie (clé publique)")
msg = b"Virement de 100 euros a Bob"
r, s = sign(da, msg)
print(f"   message : « {msg.decode()} »")
ok("signature d'Alice acceptée", verify(QA, msg, (r, s)))
ok("on change 100 en 900 euros : signature refusée", not verify(QA, b"Virement de 900 euros a Bob", (r, s)))
ok("vérification avec la clé publique de quelqu'un d'autre : refusée", not verify(QB, msg, (r, s)))
pause()

# -------------------------------------------------------------------- Jalon 4
diapo("Jalon 4 : attaque du nonce répété",
      "Alice signe deux messages avec le même k.",
      "k = (z1 - z2)·(s1 - s2)⁻¹  puis  d = (k·s1 - z1)·r⁻¹  mod n")
m1, m2 = b"Virement de 100 euros a Bob", b"Virement de 250 euros a Alice"
nonce, _ = generate_keypair()
sig1, sig2 = sign(da, m1, k_nonce=nonce), sign(da, m2, k_nonce=nonce)
ok("les deux signatures ont le même r : la faute se voit", sig1[0] == sig2[0])
d_vole = recover_private_key(m1, sig1, m2, sig2)
ok("on retrouve la clé privée d'Alice avec les deux signatures", d_vole == da)
faux = b"Virement de 1000000 euros a l'attaquant"
ok("on signe un faux message à sa place : signature acceptée", verify(QA, faux, sign(d_vole, faux)))
pause()

# ------------------------------------------------------------------- clôture
total, bons = len(bilan), sum(bilan)
diapo("Conclusion",
      f"{bons} vérifications réussies sur {total}.",
      "",
      "  Jalon 1 : loi de groupe        Jalon 2 : Double-and-Add",
      "  Jalon 3 : ECDH et ECDSA        Jalon 4 : nonce répété",
      "",
      "Merci. Nous sommes prêts pour vos questions.")
sys.exit(0 if bons == total else 1)
