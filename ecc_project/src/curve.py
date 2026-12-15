"""
Classes Point et EllipticCurve sur un corps fini F_p.

JALONS 1 et 2 — à compléter.
"""
from typing import Optional

from src.math_utils import mod_inverse


class Point:
    """Point affine (x, y) d'une courbe, ou point à l'infini O (élément neutre)."""

    def __init__(self, x: Optional[int], y: Optional[int], is_infinity: bool = False):
        self.x = None if is_infinity else x
        self.y = None if is_infinity else y
        self.is_infinity = is_infinity

    @classmethod
    def infinity(cls) -> "Point":
        """Construit le point à l'infini O."""
        return cls(None, None, is_infinity=True)

    def __eq__(self, other: object) -> bool:
        # TODO (Jalon 1) : deux points à l'infini sont égaux ;
        # un point à l'infini n'est égal à aucun point affine.
        if not isinstance(other, Point):
            return NotImplemented
        if self.is_infinity or other.is_infinity:
            return self.is_infinity and other.is_infinity
        return self.x == other.x and self.y == other.y

    def __hash__(self) -> int:
        return hash((self.x, self.y, self.is_infinity))

    def __repr__(self) -> str:
        # TODO (Jalon 1) : affichage lisible, par ex. "Point(3, 6)" ou "Point(O)"
        if self.is_infinity:
            return "Point(O)"
        return f"Point({self.x}, {self.y})"


class EllipticCurve:
    """Courbe sous forme courte de Weierstrass : y^2 = x^3 + a*x + b (mod p)."""

    def __init__(self, p: int, a: int, b: int): # Si 4a³ + 27b² ≡ 0 (mod p), la courbe est singulière.
        # TODO (Jalon 1) : lever ValueError si la courbe est singulière
       
        valeurCourbe = 4 * a**3 + 27 * b**2 
        discriminant = valeurCourbe % p 

        if  discriminant == 0 : 
            raise ValueError(" courbe singulière : 4a³ + 27b² ≡ 0 (mod p)  ")
       
        self.p = p
        self.a = a % p
        self.b = b % p
        

    def is_on_curve(self, pt: Point) -> bool: # y² ≡ x³ + a·x + b (mod p) pour etre egale 
        """Vrai si pt appartient à la courbe (O y appartient toujours)."""

        if pt.is_infinity  : 
            return True

        gauche = (pt.y**2)% self.p
        droite = (pt.x**3 + self.a * pt.x + self.b) %self.p
        
        return gauche == droite 


    

    def neg(self, P: Point) -> Point: # on change que l'inverse de y 
        """Opposé de P."""
        if P.is_infinity:
            return Point.infinity()

        return Point(P.x, (-P.y) % self.p) 




    

    def add(self, P: Point, Q: Point) -> Point:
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
        return Point(x3, y3)

    



    

    def scalar_mult(self, k: int, P: Point) -> Point:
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
        return result
