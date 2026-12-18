# Cryptographie sur courbes elliptiques en Python

## Auteurs

- **Zakaria SABRI** : inverse modulaire, signature ECDSA, dépôt et tests automatiques
- **Walid ATRO** : addition de points, vérification ECDSA
- **Mahdiullah ZAHED** : Double-and-Add, ECDH, démo de soutenance

## Le projet

Quand on ouvre un site en HTTPS ou qu'on envoie des bitcoins, il y a souvent une courbe elliptique derrière. Dans ce projet, on a reprogrammé nous-mêmes ce qui se passe à l'intérieur : le calcul modulo p, l'addition de points sur une courbe, l'échange de clés ECDH et la signature ECDSA. Tout est en Python, sans aucune bibliothèque de crypto.

Le dépôt contient aussi une attaque. Si quelqu'un signe deux messages différents avec le même nombre aléatoire, `demo_attack.py` retrouve sa clé privée et signe à sa place.

C'est notre SAÉ (Situation d'Apprentissage et d'Évaluation) du module R3.09 Cryptographie et Sécurité, en 2e année de BUT Informatique à l'IUT de Bordeaux. Le [sujet](https://ramet.gitlab.io/r3.09-crypto/sujet_sae_ecc.html) est en ligne.

## Où en est le projet

Le sujet est découpé en quatre jalons. À la soutenance du 18 décembre 2026, on a présenté les trois premiers. Le quatrième n'était pas fait ce jour-là, il a été ajouté après.

| Jalon | Contenu | |
|---|---|---|
| 1 | Euclide étendu, inverse modulaire, addition de points | présenté à la soutenance |
| 2 | Double-and-Add, courbe secp256k1, mesure des temps | présenté à la soutenance |
| 3 | Échange de clés ECDH, signature ECDSA | présenté à la soutenance |
| 4 | Outil en ligne de commande, attaque du nonce répété | ajouté après la soutenance |

## Essayer

Il faut Python 3.10 ou plus. `pytest` sert uniquement à lancer les tests.

```bash
cd ecc_project
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python -m pytest
python demo_attack.py
python demo_soutenance.py
```

`demo_soutenance.py` est la démo montrée au jury, avec une partie en plus pour le jalon 4. Elle attend la touche Entrée entre chaque partie, sauf si on ajoute `--auto`.

On peut aussi signer un fichier depuis le terminal :

```bash
python -m src.cli keygen --out alice
python -m src.cli sign --key alice.priv.json --file doc.pdf --out doc.sig.json
python -m src.cli verify --pub alice.pub.json --file doc.pdf --sig doc.sig.json
```

Si on modifie ne serait-ce qu'une lettre de `doc.pdf`, `verify` répond que la signature est invalide et renvoie 1 au lieu de 0. Une quatrième commande, `python -m src.cli exchange --message "Bonjour Bob"`, montre Alice et Bob qui se mettent d'accord sur une clé puis s'envoient un message chiffré.

## Comment ça marche

### Calculer modulo p

Les coordonnées des points sont des entiers modulo un nombre premier p. On ne peut pas y diviser normalement, alors on multiplie par l'inverse. Modulo 97, l'inverse de 12 est 89, car 12 × 89 = 1068 = 11 × 97 + 1. On le trouve avec l'algorithme d'Euclide étendu (`math_utils.py`).

Il faut que p soit premier pour que tous les nombres sauf 0 aient un inverse. Sinon, l'addition de points peut tomber sur une division impossible.

### Additionner des points

Une courbe elliptique, c'est l'ensemble des points qui vérifient y² = x³ + ax + b, plus un point « à l'infini » noté O, qui joue le rôle du zéro. Pour additionner P et Q, on trace la droite qui passe par les deux, on regarde où elle recoupe la courbe et on prend le symétrique. Pour calculer P + P, on remplace cette droite par la tangente.

On a mis au point le code sur une petite courbe modulo 97, où tout se vérifie à la main, avant de passer à secp256k1, la courbe de Bitcoin. Le constructeur refuse les courbes singulières (4a³ + 27b² = 0 modulo p), sur lesquelles cette addition ne fonctionne plus.

### Multiplier un point par un très grand nombre

La clé publique est le point Q = d·G, où d est la clé privée et G un point connu de tous. Ajouter G à lui-même d fois est impossible quand d fait 256 bits. Double-and-Add lit d en binaire : on double le point à chaque bit, et on l'ajoute au résultat quand le bit vaut 1. Par exemple, 13·G = 8G + 4G + G.

La différence se voit vite. Voici ce qu'on a mesuré sur secp256k1 avec `mesure_temps.py` :

| k | additions une par une | Double-and-Add | gain |
|---|---|---|---|
| 1 000 | 0,0274 s | 0,00043 s | environ 64 fois |
| 10 000 | 0,2797 s | 0,00052 s | environ 540 fois |
| 100 000 | 2,793 s | 0,00069 s | environ 4 000 fois |

Dans l'autre sens, retrouver d à partir de Q et G est hors de portée avec les méthodes connues. C'est le problème du logarithme discret, et toute la sécurité repose dessus.

### Partager une clé avec ECDH

Alice envoie a·G, Bob envoie b·G. Alice calcule a·(b·G), Bob calcule b·(a·G), et ils arrivent au même point sans avoir échangé leurs secrets. La clé de chiffrement est le SHA-256 de la coordonnée x de ce point.

Avant d'utiliser la clé publique reçue, on vérifie que c'est bien un point de la courbe. Sans ce contrôle, un attaquant pourrait envoyer un faux point, choisi pour faire fuiter des morceaux de la clé privée.

### Signer avec ECDSA

On tire un nombre aléatoire k (le nonce), et la signature d'un message de haché z est le couple :

- r = x(k·G) mod n
- s = k⁻¹(z + r·d) mod n

Pour vérifier, on calcule un point à partir de r, s, z et de la clé publique. Si la signature est bonne, on retombe exactement sur k·G, donc sur r, sans jamais avoir connu k ni d.

Le piège, dans ce code, est de se tromper de modulo. Les coordonnées des points se calculent modulo p, alors que les clés, le nonce et la signature se calculent modulo n, le nombre de fois qu'il faut ajouter G pour revenir à O.

Un de nos tests montre aussi une particularité d'ECDSA : si (r, s) est valide, (r, n − s) l'est également. On appelle ça la malléabilité.

### Casser ECDSA quand le nonce se répète

Avec le même k, deux signatures ont le même r, et ça se voit au premier coup d'œil. En soustrayant s₁ et s₂, le terme r·d disparaît. Il reste une équation dont la seule inconnue est k, et une fois k trouvé on en déduit la clé privée d :

- k = (z₁ − z₂)(s₁ − s₂)⁻¹ mod n
- d = (k·s₁ − z₁)·r⁻¹ mod n

Un exemple qui se refait à la main, avec n = 19. Les signatures (7, 11) pour z₁ = 4 et (7, 10) pour z₂ = 13 donnent k = −9, soit 10 modulo 19, puis d = 106 × 7⁻¹ = 7.

`demo_attack.py` fait la même chose sur secp256k1, puis signe un faux virement que `verify` accepte. Sony a fait cette erreur sur la PS3, et sa clé de signature a été retrouvée en 2010. La RFC 6979 évite le problème en calculant k à partir du message et de la clé, au lieu de le tirer au hasard. On ne l'a pas implémentée ici.

## Ce qu'il y a dans le dépôt

```text
ecc_project/
├── src/
│   ├── math_utils.py       Euclide étendu et inverse modulaire
│   ├── curve.py            les points, la courbe, l'addition et Double-and-Add
│   ├── secp256k1.py        les paramètres de la courbe de Bitcoin (fourni)
│   ├── ecdh.py             échange de clés et chiffrement
│   ├── ecdsa.py            signer et vérifier
│   ├── keyio.py            clés et signatures en JSON (fourni)
│   └── cli.py              l'outil en ligne de commande
├── tests/test_ecc.py       les 31 tests des quatre jalons
├── test_interC.py          tests de diagnostic, qui indiquent la formule à relire
├── test_verifT.py          vérifie que les tests n'ont pas été modifiés
├── demo_attack.py          l'attaque du nonce répété
├── demo_soutenance.py      la démo de la soutenance
└── mesure_temps.py         le chronomètre du tableau plus haut
```

GitHub relance tous les tests à chaque push. Les captures de la soutenance et le détail du travail de chacun sont dans [`ecc_project/README.md`](ecc_project/README.md).

## Limites

C'est un projet d'étude, à ne pas utiliser pour protéger de vraies données. Double-and-Add met plus ou moins de temps selon les bits de la clé, ce qui suffit à un attaquant bien placé pour en deviner une partie. Le chiffrement fourni avec le sujet n'est pas authentifié non plus : un message modifié en route est déchiffré sans aucune alerte.
