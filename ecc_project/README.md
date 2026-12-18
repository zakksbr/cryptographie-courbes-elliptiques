# Détail du projet

Le [README principal](../README.md) présente le projet et explique comment il marche. Ici, on trouve qui a fait quoi et les captures prises pour la soutenance.

## Qui a fait quoi

Ce tableau correspond aux jalons 1 à 3, ceux de la soutenance. On travaillait chacun sur sa branche, fusionnée ensuite dans `main`.

| Membre | Ce qu'il a réalisé | Fichiers | Tests |
|---|---|---|---|
| **Zakaria SABRI** | Création du dépôt GitLab, squelette et pipeline de tests (CI). Jalon 1 : Euclide étendu `extended_gcd`, inverse modulaire `mod_inverse`, `Point.__eq__` et `Point.__repr__`. Jalon 3 : signature `sign` (ECDSA). | `src/math_utils.py`, `src/curve.py` (`Point`), `src/ecdsa.py` (`sign`), `.gitlab-ci.yml` | 3 tests de `sign` |
| **Walid ATRO** | Jalon 1 : refus des courbes singulières (`__init__`), `is_on_curve`, `neg` (opposé), `add` (loi de groupe). Jalon 3 : vérification `verify` (ECDSA). | `src/curve.py` (`EllipticCurve`), `src/ecdsa.py` (`verify`) | 8 tests de `verify` |
| **Mahdiullah ZAHED** | Jalon 2 : `scalar_mult` (Double-and-Add), mesure des temps (`mesure_temps.py`). Jalon 3 : ECDH, `generate_keypair`, `validate_public_key`, `compute_shared_secret`. Démonstration pour la soutenance (`demo_soutenance.py`). | `src/curve.py` (`scalar_mult`), `src/ecdh.py`, `mesure_temps.py`, `demo_soutenance.py` | 4 tests ECDH |

Le jalon 4 (`src/cli.py`, `demo_attack.py` et leurs 8 tests) a été ajouté après la soutenance.

## Vérifier que tout marche

```bash
python -m pytest                    # tous les tests
python -m pytest tests -v           # seulement ceux de tests/test_ecc.py
python verifier_conformite.py       # les noms correspondent-ils au squelette du sujet ?
```

`tests/test_ecc.py` contient 31 tests : 5 pour le jalon 1, 3 pour le jalon 2, 15 pour le jalon 3 et 8 pour le jalon 4. Les deux autres fichiers de tests nous servaient à trouver un bug plus vite. `test_interC.py` compare le code à notre version d'origine : si on change une fonction exprès, il échoue, et c'est normal. Si on change `tests/test_ecc.py`, il faut relancer `python -m test_verifT` pour mettre à jour la copie de référence.

## Les captures de la soutenance

Elles datent d'avant le jalon 4, d'où les 23 tests au lieu de 31.

Les tests :

![Les 23 tests des jalons 1 à 3 passent](../captures/tests.png)

La conformité au squelette fourni :

![Le script de conformité ne signale aucune erreur](../captures/conformite.png)

La démo, sur la petite courbe modulo 97 puis sur secp256k1 :

![La démo de soutenance dans le terminal](../captures/demo.png)

Pour réviser les maths du projet, le sujet fournissait aussi une [fiche de rappels](fiche_rappels_maths.md).
