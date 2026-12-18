"""
Interface en ligne de commande.

JALON 4. À lancer depuis le dossier ecc_project :
    python -m src.cli keygen   --out alice
        -> écrit alice.priv.json et alice.pub.json (format : voir src/keyio.py)
    python -m src.cli sign     --key alice.priv.json --file doc.pdf --out doc.sig.json
    python -m src.cli verify   --pub alice.pub.json  --file doc.pdf --sig doc.sig.json
        -> code de retour 0 si valide, 1 si invalide
    python -m src.cli exchange --message "Bonjour Bob"
        -> simule Alice/Bob : ECDH, dérivation de clé, chiffrement puis déchiffrement

Toute erreur (fichier absent, clé mal formée...) donne aussi le code de retour 1.
"""
import argparse
import sys
from pathlib import Path

from src import keyio
from src.ecdh import compute_shared_secret, decrypt, encrypt, generate_keypair
from src.ecdsa import sign, verify


def cmd_keygen(args) -> int:
    d, Q = generate_keypair()
    prive, public = f"{args.out}.priv.json", f"{args.out}.pub.json"
    keyio.save_private_key(prive, d)
    Path(prive).chmod(0o600)        # seul le propriétaire peut lire la clé privée
    keyio.save_public_key(public, Q)
    print(f"Clé privée   : {prive} (à garder secrète)")
    print(f"Clé publique : {public}")
    return 0


def cmd_sign(args) -> int:
    d = keyio.load_private_key(args.key)
    keyio.save_signature(args.out, sign(d, Path(args.file).read_bytes()))
    print(f"Signature de {args.file} : {args.out}")
    return 0


def cmd_verify(args) -> int:
    Q = keyio.load_public_key(args.pub)
    signature = keyio.load_signature(args.sig)
    if verify(Q, Path(args.file).read_bytes(), signature):
        print("Signature VALIDE")
        return 0
    print("Signature INVALIDE")
    return 1


def cmd_exchange(args) -> int:
    # 1. Chacun fabrique sa paire de clés et envoie seulement sa clé publique.
    d_alice, Q_alice = generate_keypair()
    d_bob, Q_bob = generate_keypair()
    print(f"Alice envoie sa clé publique : x = {Q_alice.x:064x}")
    print(f"Bob envoie sa clé publique   : x = {Q_bob.x:064x}")

    # 2. Chacun calcule le secret avec SA clé privée et la clé publique de l'AUTRE.
    cle_alice = compute_shared_secret(d_alice, Q_bob)
    cle_bob = compute_shared_secret(d_bob, Q_alice)
    print(f"Clé calculée par Alice       : {cle_alice.hex()}")
    print(f"Clé calculée par Bob         : {cle_bob.hex()}")

    # 3. Alice chiffre, Bob déchiffre.
    chiffre = encrypt(cle_alice, args.message.encode("utf-8"))
    recu = decrypt(cle_bob, chiffre).decode("utf-8")
    print(f"Message chiffré par Alice    : {chiffre.hex()}")
    print(f"Message déchiffré par Bob    : {recu}")
    return 0 if recu == args.message else 1


def construire_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m src.cli",
                                     description="Outil ECC : clés, signatures ECDSA et échange ECDH.")
    commandes = parser.add_subparsers(dest="commande", required=True)

    p = commandes.add_parser("keygen", help="créer une paire de clés")
    p.add_argument("--out", required=True, help="début du nom des fichiers, ex. alice")
    p.set_defaults(fonction=cmd_keygen)

    p = commandes.add_parser("sign", help="signer un fichier")
    p.add_argument("--key", required=True, help="clé privée (.priv.json)")
    p.add_argument("--file", required=True, help="fichier à signer")
    p.add_argument("--out", required=True, help="fichier de signature à écrire (.sig.json)")
    p.set_defaults(fonction=cmd_sign)

    p = commandes.add_parser("verify", help="vérifier la signature d'un fichier")
    p.add_argument("--pub", required=True, help="clé publique (.pub.json)")
    p.add_argument("--file", required=True, help="fichier signé")
    p.add_argument("--sig", required=True, help="fichier de signature (.sig.json)")
    p.set_defaults(fonction=cmd_verify)

    p = commandes.add_parser("exchange", help="simuler un échange chiffré entre Alice et Bob")
    p.add_argument("--message", required=True, help="message envoyé par Alice")
    p.set_defaults(fonction=cmd_exchange)
    return parser


def main(argv=None) -> int:
    args = construire_parser().parse_args(argv)
    try:
        return args.fonction(args)
    except KeyError as erreur:
        print(f"Erreur : champ {erreur} absent du fichier JSON", file=sys.stderr)
    except (OSError, ValueError) as erreur:
        print(f"Erreur : {erreur}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
