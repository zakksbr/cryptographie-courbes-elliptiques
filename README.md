# Cryptographie sur courbes elliptiques (ECC) en Python

Bibliothèque de cryptographie sur courbes elliptiques écrite à partir de zéro, avec la seule bibliothèque standard de Python : arithmétique modulaire, loi de groupe, échange de clés ECDH, signature ECDSA, et attaque qui retrouve la clé privée quand un nonce est réutilisé.

## Auteurs
- **Zakaria SABRI**
- **Walid ATRO**
- **Mahdiullah ZAHED**

*Projet réalisé dans le cadre du module R309 Cryptographie et Sécurité, BUT Informatique 2e année, IUT de Bordeaux (2026-2027).*


## Arborescence
```text
ecc_project/
├── src/
│   ├── math_utils.py      # Euclide étendu, inverse modulaire
│   ├── curve.py           # Point, EllipticCurve : loi de groupe, Double-and-Add
│   ├── secp256k1.py       # courbe standard SEC 2 (Bitcoin)
│   ├── ecdh.py            # échange de clés Diffie-Hellman sur courbe
│   ├── ecdsa.py           # signature et vérification ECDSA
│   ├── keyio.py           # sérialisation JSON des clés et signatures
│   └── cli.py             # outil en ligne de commande (argparse)
├── tests/
│   └── test_ecc.py        # tests unitaires (pytest)
└── demo_attack.py         # récupération de la clé privée par nonce répété
```

## Notions mises en œuvre

### Arithmétique modulaire
- Congruences et anneau ℤ/nℤ
- Théorème de Bachet-Bézout : a est inversible modulo n si et seulement si pgcd(a, n) = 1
- **Algorithme d'Euclide étendu** pour calculer l'inverse modulaire en O(log n)
- Corps fini 𝔽ₚ : pourquoi le module p doit être premier

### Courbes elliptiques
- Forme courte de Weierstrass : y² ≡ x³ + ax + b (mod p)
- Condition de non-singularité : 4a³ + 27b² ≢ 0 (mod p)
- **Loi de groupe** : point à l'infini 𝒪 (élément neutre), opposé, addition par la sécante, doublement par la tangente
- Ordre d'un point, sous-groupe engendré par un générateur G d'ordre premier n
- Théorème de Hasse, cofacteur
- Courbe standard **secp256k1** (p = 2²⁵⁶ − 2³² − 977)

### Algorithmique
- **Multiplication scalaire Double-and-Add** en O(log k), contre O(k) pour la méthode naïve
- Problème du logarithme discret sur courbe (**ECDLP**) : facile dans un sens, impossible à inverser en pratique
- Comparaison de performances mesurée entre la méthode naïve et Double-and-Add

### Cryptographie asymétrique
- Génération de clés : clé privée d, clé publique Q = d·G
- Aléa cryptographique avec le module `secrets`
- **ECDH** : secret partagé S = d_A·Q_B = d_B·Q_A, puis dérivation de clé avec SHA-256
- **Validation des clés publiques** contre l'attaque par courbe invalide
- Chiffrement symétrique par flux en mode compteur (XOR avec un flux SHA-256)

### Signature numérique
- **ECDSA** : hachage SHA-256, nonce k, r = x₁ mod n, s = k⁻¹(z + r·d) mod n
- Vérification et **preuve mathématique** qu'une signature honnête est toujours acceptée
- Séparation entre 𝔽ₚ (coordonnées des points) et ℤₙ (clés, nonces, signatures)
- **Malléabilité** d'ECDSA et forme canonique « low-s »

### Cryptanalyse
- **Attaque par nonce réutilisé** : retrouver k puis la clé privée d à partir de deux signatures
- Falsification d'une signature valide sur un message choisi
- Cas réel : la faille de la Sony PS3 (2010)
- Contre-mesure : nonce déterministe (RFC 6979)

### Génie logiciel
- Conception orientée objet (classes `Point` et `EllipticCurve`)
- Tests unitaires avec **pytest**
- Outil en ligne de commande avec **argparse** (`keygen`, `sign`, `verify`, `exchange`)
- Sérialisation JSON, codes de retour du programme
- Travail en équipe avec Git (historique des contributions)


## Mesure des temps : Double-and-Add contre additions successives

Mesuré avec `ecc_project/mesure_temps.py`, sur secp256k1 avec le point G.

| k | additions successives | Double-and-Add | rapport |
|---|---|---|---|
| 10³ | 0,0274 s | 0,00043 s | environ ×64 |
| 10⁴ | 0,2797 s | 0,00052 s | environ ×540 |
| 10⁵ | 2,793 s | 0,00069 s | environ ×4 000 |

Le naïf fait k additions : son temps est multiplié par 10 quand k est multiplié par 10 (complexité O(k)). Double-and-Add fait environ log₂(k) doublages et au plus log₂(k) additions (complexité O(log k)) : son temps bouge à peine.

Pour k ≈ 2²⁵⁶, le naïf demanderait environ 2²⁵⁶ additions, ce qui est impossible. Double-and-Add n'en fait qu'environ 256 doublages et au plus 256 additions.
