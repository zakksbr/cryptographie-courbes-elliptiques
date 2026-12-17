# SAE — Cryptographie sur courbes elliptiques (BUT 2)

> **À lire en premier.** Seule la **soutenance** valide la SAE. Le code de ce dépôt
> n'est pas noté en tant que tel : c'est votre **préparation** pour la soutenance.
> Le jour J, chaque membre du trinôme devra, **seul et sans notes**, expliquer
> n'importe quelle ligne de ce dépôt, la modifier en direct et corriger un bug
> introduit par le jury. Un code parfait que vous ne savez pas expliquer ne vaut rien.

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Python 3.10 ou plus. Aucune bibliothèque cryptographique externe n'est autorisée
(seuls `hashlib`, `secrets`, `argparse`, `json` de la bibliothèque standard).

## Contenu

| Fichier | Statut | Jalon |
|---|---|---|
| `src/math_utils.py` | à compléter | 1 |
| `src/curve.py` | à compléter | 1 et 2 |
| `src/secp256k1.py` | fourni | 2 |
| `src/ecdh.py` | à compléter (`encrypt`/`decrypt` fournis) | 3 |
| `src/ecdsa.py` | à compléter (`hash_message` fourni) | 3 |
| `src/keyio.py` | fourni (format JSON imposé) | 4 |
| `verifier_conformite.py` | fourni : à lancer avant la date limite | — |
| `.gitignore` | fourni (ne versionnez pas `.venv`, `__pycache__`) | — |
| `src/cli.py` | à écrire | 4 |
| `demo_attack.py` | à écrire | 4 |
| `tests/test_ecc.py` | jalons 1-2 fournis, jalons 3-4 à écrire | 1 à 4 |

## Commandes utiles

```bash
python -m pytest -v                      # points de contrôle
python verifier_conformite.py            # noms de fichiers/fonctions conformes au squelette ?
python demo_attack.py                    # attaque du nonce répété
python -m src.cli keygen --out alice
python -m src.cli sign --key alice.priv.json --file doc.pdf --out doc.sig.json
python -m src.cli verify --pub alice.pub.json --file doc.pdf --sig doc.sig.json
python -m src.cli exchange --message "Bonjour Bob"
```

## À compléter par le trinôme
Chaque membre a écrit une partie du code et ses tests, et chacun doit pouvoir expliquer
tout le dépôt.

| Membre | Ce qu'il a réalisé | Fichiers | Tests |
|---|---|---|---|
| **Zakaria SABRI** | Création du dépôt GitLab, squelette et pipeline de tests (CI). Jalon 1 : Euclide étendu `extended_gcd`, inverse modulaire `mod_inverse`, `Point.__eq__` et `Point.__repr__`. Jalon 3 : signature `sign` (ECDSA). | `src/math_utils.py`, `src/curve.py` (`Point`), `src/ecdsa.py` (`sign`), `.gitlab-ci.yml` | 3 tests de `sign` |
| **Walid ATRO** | Jalon 1 : refus des courbes singulières (`__init__`), `is_on_curve`, `neg` (opposé), `add` (loi de groupe). Jalon 3 : vérification `verify` (ECDSA). | `src/curve.py` (`EllipticCurve`), `src/ecdsa.py` (`verify`) | 8 tests de `verify` |
| **Mahdiullah ZAHED** | Jalon 2 : `scalar_mult` (Double-and-Add), mesure des temps (`mesure_temps.py`). Jalon 3 : ECDH, `generate_keypair`, `validate_public_key`, `compute_shared_secret`. Démonstration pour la soutenance (`demo_soutenance.py`). | `src/curve.py` (`scalar_mult`), `src/ecdh.py`, `mesure_temps.py`, `demo_soutenance.py` | 4 tests ECDH |

Organisation : une branche par personne et par jalon, fusionnée dans `main` ;
l'historique Git montre la contribution de chacun.

## État d'avancement

| Jalon | Contenu | État |
|---|---|---|
| 1 | Euclide étendu, inverse modulaire, loi de groupe sur la courbe jouet p = 97 | fait |
| 2 | Double-and-Add, courbe secp256k1, mesure des temps | fait |
| 3 | ECDH, ECDSA (`sign`, `verify`) et leurs tests | fait |
| 4 | Interface en ligne de commande, attaque du nonce répété | non réalisé |

## Résultats obtenus / captures

### 1. Les tests : `python -m pytest tests -v`

**23 tests passent** (jalon 1 : 5, jalon 2 : 3, jalon 3 : 15).

![Tests pytest](../captures/tests.png)

### 2. La conformité au squelette : `python verifier_conformite.py`

Le script indique « Conforme au squelette » : les noms de fichiers et de fonctions sont ceux attendus.

![Vérification de conformité](../captures/conformite.png)

### 3. La démonstration : `python demo_soutenance.py --auto`

La démonstration montre un exemple concret de chaque jalon :

- Courbe jouet y² = x³ + 2x + 3 modulo 97 : 12⁻¹ = 89 ; pour P = (3, 6), 2P = (80, 10)
  et 5P = O ; avec G = (0, 10), 13·G = (87, 70).
- ECDH sur la courbe jouet : Alice choisit 3, Bob choisit 4 ; ils obtiennent le même secret
  (74, 20) = 12·G, sans l'échanger.
- ECDH sur secp256k1 : même clé de 32 octets des deux côtés, clé publique hors courbe refusée.
- ECDSA : une signature honnête est acceptée ; un message modifié (100 → 900 euros) est refusé.
- Double-and-Add est environ ×500 plus rapide que les additions successives pour k = 10 000.

![Démonstration](../captures/demo.png)

### Autres résultats

- ECDSA : `r`, `s` ou une clé publique modifiés sont refusés ; `verify` ne lève jamais
  d'exception.
- Malléabilité observée : (r, n − s) est aussi acceptée (`test_verify_malleabilite`).
- Mesure des temps (`mesure_temps.py`) : Double-and-Add est environ ×64 (k = 10³) à ×4 000
  (k = 10⁵) plus rapide que les additions successives.

## Extensions réalisées (facultatif)

Aucune extension E1 à E5 n'a été réalisée.