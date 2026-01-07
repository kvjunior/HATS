"""
HATS: Hierarchical Accountable Threshold Signatures
Cryptographic Primitives Module

=============================================================================
ABSTRACT
=============================================================================

This module implements the core cryptographic primitives for HATS:

1. ELLIPTIC CURVE ARITHMETIC (Scalar, GroupElement)
2. BIRKHOFF INTERPOLATION (hierarchical secret sharing foundation)
3. POLYNOMIAL OPERATIONS (sampling, evaluation, commitment)
4. PEDERSEN COMMITMENTS (hiding and binding)
5. ZERO-KNOWLEDGE PROOFS (Schnorr, DLEQ)
6. HIERARCHICAL ACCESS STRUCTURES

All primitives are designed with formal security definitions and proofs.

=============================================================================
FORMAL DEFINITIONS
=============================================================================

DEFINITION 1 (Prime-Order Group):

    A prime-order group G is a cyclic group of prime order q with generator g.
    We use additive notation for group operations:
    
    - Identity element: O (point at infinity)
    - Group operation: P + Q (point addition)
    - Scalar multiplication: k·P = P + P + ... + P (k times)
    - Inverse: -P such that P + (-P) = O

DEFINITION 2 (Discrete Logarithm Problem - DLP):

    Given g, h ∈ G, find x ∈ Z_q such that h = x·g.
    
    Security assumption: DLP is computationally hard in G.
    
    For secp256k1: Best known attack requires O(2^{128}) operations
    (Pollard's rho with negation map).

DEFINITION 3 (Random Oracle Model - ROM):

    Hash function H: {0,1}* → Z_q modeled as random function.
    
    Properties:
    - Uniformly random outputs
    - Consistent (same input → same output)
    - Efficiently computable
    
    Instantiation: SHA-256 with domain separation.

DEFINITION 4 (Pedersen Commitment Scheme):

    Setup: G prime-order group, g generator, h = x·g for unknown x
    
    Commit(m; r): C = m·g + r·h
    
    Open(C, m, r): Verify C = m·g + r·h
    
    THEOREM (Security):
    - Perfectly hiding: C reveals no information about m
    - Computationally binding: Cannot find (m', r') ≠ (m, r) with
      same C unless DLP is broken

DEFINITION 5 (Schnorr Proof of Knowledge):

    Relation: R = {(Y, x) : Y = x·g}
    
    Proves knowledge of x without revealing it.
    
    Protocol (Fiat-Shamir in ROM):
    1. P: k ←$ Z_q, R = k·g
    2. c = H(R, Y, ctx)
    3. z = k + c·x
    4. V: Check z·g = R + c·Y
    
    THEOREM (Soundness): Under DLP, extractor recovers x from
    two accepting transcripts with same R but different c.
    
    THEOREM (Zero-Knowledge): Simulator produces indistinguishable
    transcripts without knowing x.

=============================================================================
BIRKHOFF INTERPOLATION - MATHEMATICAL FOUNDATION
=============================================================================

DEFINITION 6 (Birkhoff Interpolation Problem) [Schoenberg 1966]:

    Given n interpolation conditions {(α_i, β_i, v_i)}_{i=1}^n where:
    - α_i ∈ F: evaluation point
    - β_i ∈ N: derivative order
    - v_i ∈ F: target value
    
    Find polynomial f(x) of degree < n such that:
        f^{(β_i)}(α_i) / β_i! = v_i  for all i
    
    where f^{(k)} denotes the k-th formal derivative.

DEFINITION 7 (Birkhoff Matrix):

    The Birkhoff matrix B ∈ F^{n×n} has entries:
    
    B[i,j] = C(j, β_i) · α_i^{j-β_i}  if j ≥ β_i
           = 0                         otherwise
    
    where C(j, β_i) = j! / (β_i! · (j-β_i)!) is the binomial coefficient.

THEOREM 1 (Birkhoff Solvability) [Tassa 2007]:

    The Birkhoff interpolation problem has a unique solution iff
    the Birkhoff matrix B is non-singular.
    
    For hierarchical secret sharing with derivative orders β ∈ {0,...,L-1}
    and distinct α values, B is non-singular (Pólya conditions satisfied).

DEFINITION 8 (Birkhoff Coefficient):

    For reconstructing f(0) from shares {(α_i, β_i, s_i)}, the
    Birkhoff coefficient λ_i is:
    
    λ_i = [B^{-1}]_{0,i}
    
    such that f(0) = Σ_i λ_i · s_i

COMPARISON WITH PRIOR WORK:

    | Scheme              | Polynomial Structure | DKG Overhead |
    |---------------------|---------------------|--------------|
    | Shamir [CACM 1979]  | Single, Lagrange    | O(1)         |
    | Tassa [J.Crypto 07] | Single, Birkhoff    | O(1)         |
    | FlexHi [SCI 2024]   | L separate polys    | O(L)         |
    | HATS (Ours)         | Single, Birkhoff    | O(1)         |

    HATS advantage: Unified polynomial with Birkhoff interpolation
    achieves hierarchy without O(L) overhead.

=============================================================================
REFERENCES
=============================================================================

@article{schoenberg1966hermite,
  title={On Hermite-Birkhoff interpolation},
  author={Schoenberg, Isaac J},
  journal={Journal of Mathematical Analysis and Applications},
  volume={16},
  pages={538--543},
  year={1966}
}

@article{tassa2007hierarchical,
  title={Hierarchical Threshold Secret Sharing},
  author={Tassa, Tamir},
  journal={Journal of Cryptology},
  volume={20},
  number={2},
  pages={237--264},
  year={2007}
}

@article{pedersen1991non,
  title={Non-interactive and information-theoretic secure verifiable
         secret sharing},
  author={Pedersen, Torben Pryds},
  booktitle={CRYPTO},
  year={1991}
}

@inproceedings{schnorr1989efficient,
  title={Efficient identification and signatures for smart cards},
  author={Schnorr, Claus-Peter},
  booktitle={CRYPTO},
  year={1989}
}

@inproceedings{chaum1992wallet,
  title={Wallet databases with observers},
  author={Chaum, David and Pedersen, Torben Pryds},
  booktitle={CRYPTO},
  year={1992}
}

@article{shamir1979share,
  title={How to share a secret},
  author={Shamir, Adi},
  journal={Communications of the ACM},
  volume={22},
  number={11},
  pages={612--613},
  year={1979}
}

=============================================================================
AUTHORS
=============================================================================

[Anonymous for CCS 2026 submission]
"""

from __future__ import annotations

import hashlib
import secrets
import hmac
from dataclasses import dataclass, field
from typing import (
    List, Dict, Tuple, Optional, Set, Union, Any,
    Callable, Iterator, TYPE_CHECKING
)
from abc import ABC, abstractmethod
from functools import lru_cache
import math


# =============================================================================
# CURVE PARAMETERS (secp256k1)
# =============================================================================

# secp256k1 is used for Bitcoin/Ethereum compatibility
# Parameters from SEC 2: Recommended Elliptic Curve Domain Parameters
# https://www.secg.org/sec2-v2.pdf

# Field prime: p = 2^256 - 2^32 - 977
FIELD_PRIME = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# Curve order (number of points): n
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Curve equation: y² = x³ + 7 (mod p)
# Coefficient a = 0, b = 7
CURVE_A = 0
CURVE_B = 7

# Generator point G (uncompressed)
GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# Second generator H for Pedersen commitments
# NUMS (Nothing Up My Sleeve): H = HashToCurve("HATS_GENERATOR_H")
# Pre-computed for efficiency
GENERATOR_H_X = 0x50929B74C1A04954B78B4B6035E97A5E078A5A0F28EC96D547BFEE9ACE803AC0
GENERATOR_H_Y = 0x31D3C6863973926E049E637CB1B5F40A36DAC28AF1766968C30C2313F3A38904

# Security parameter
SECURITY_BITS = 128
SCALAR_BYTES = 32
POINT_BYTES_COMPRESSED = 33
POINT_BYTES_UNCOMPRESSED = 65

# Domain separation tags (following BIP-340 and FROST conventions)
DOMAIN_HASH_TO_SCALAR = b"HATS/v1/hash_to_scalar"
DOMAIN_HASH_TO_POINT = b"HATS/v1/hash_to_point"
DOMAIN_SCHNORR_PROOF = b"HATS/v1/schnorr"
DOMAIN_DLEQ_PROOF = b"HATS/v1/dleq"
DOMAIN_PEDERSEN = b"HATS/v1/pedersen"
DOMAIN_POLYNOMIAL = b"HATS/v1/polynomial"
DOMAIN_NONCE = b"HATS/v1/nonce"
DOMAIN_CHALLENGE = b"HATS/v1/challenge"


# =============================================================================
# SCALAR FIELD ARITHMETIC (Z_q)
# =============================================================================

class Scalar:
    """
    Element of the scalar field Z_q where q is the curve order.
    
    MATHEMATICAL DEFINITION:
    
    Z_q = {0, 1, 2, ..., q-1} with arithmetic modulo q.
    
    Operations:
    - Addition: (a + b) mod q
    - Multiplication: (a · b) mod q
    - Negation: (-a) mod q = (q - a) mod q
    - Inverse: a^{-1} such that a · a^{-1} ≡ 1 (mod q)
    
    SECURITY CONSIDERATIONS:
    
    - Scalars may contain secrets (private keys, nonces)
    - Production code should use constant-time operations
    - Memory should be securely cleared after use
    
    IMPLEMENTATION NOTE:
    
    This implementation uses Python's arbitrary precision integers.
    For production, use a proper cryptographic library with:
    - Constant-time arithmetic
    - Secure memory handling
    - Side-channel resistance
    """
    
    __slots__ = ('_value',)
    
    def __init__(self, value: int):
        """
        Create scalar from integer.
        
        Args:
            value: Integer (automatically reduced mod ORDER)
        """
        self._value = value % ORDER
    
    @classmethod
    def zero(cls) -> 'Scalar':
        """Additive identity: 0."""
        return cls(0)
    
    @classmethod
    def one(cls) -> 'Scalar':
        """Multiplicative identity: 1."""
        return cls(1)
    
    @classmethod
    def random(cls) -> 'Scalar':
        """
        Generate cryptographically random scalar in [1, q-1].
        
        Uses rejection sampling for uniform distribution.
        Excludes 0 to ensure invertibility.
        """
        while True:
            candidate = int.from_bytes(secrets.token_bytes(SCALAR_BYTES), 'big')
            if 0 < candidate < ORDER:
                return cls(candidate)
    
    @classmethod
    def random_nonzero(cls) -> 'Scalar':
        """Generate random non-zero scalar."""
        return cls.random()
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'Scalar':
        """
        Deserialize scalar from big-endian bytes.
        
        Args:
            data: Exactly 32 bytes
        
        Raises:
            ValueError: If length incorrect
        """
        if len(data) != SCALAR_BYTES:
            raise ValueError(f"Expected {SCALAR_BYTES} bytes, got {len(data)}")
        value = int.from_bytes(data, 'big')
        if value >= ORDER:
            raise ValueError("Scalar value out of range")
        return cls(value)
    
    @classmethod
    def from_bytes_reduce(cls, data: bytes) -> 'Scalar':
        """
        Deserialize and reduce modulo ORDER.
        
        Safe for arbitrary-length input (e.g., hash output).
        """
        value = int.from_bytes(data, 'big')
        return cls(value)
    
    def to_bytes(self) -> bytes:
        """Serialize to 32 big-endian bytes."""
        return self._value.to_bytes(SCALAR_BYTES, 'big')
    
    @property
    def value(self) -> int:
        """Get underlying integer value."""
        return self._value
    
    def is_zero(self) -> bool:
        """Check if scalar equals zero."""
        return self._value == 0
    
    def __add__(self, other: 'Scalar') -> 'Scalar':
        """Addition in Z_q."""
        if not isinstance(other, Scalar):
            return NotImplemented
        return Scalar((self._value + other._value) % ORDER)
    
    def __sub__(self, other: 'Scalar') -> 'Scalar':
        """Subtraction in Z_q."""
        if not isinstance(other, Scalar):
            return NotImplemented
        return Scalar((self._value - other._value) % ORDER)
    
    def __mul__(self, other: Union['Scalar', 'GroupElement']) -> Union['Scalar', 'GroupElement']:
        """
        Multiplication.
        
        Scalar * Scalar → Scalar (field multiplication)
        Scalar * GroupElement → GroupElement (scalar multiplication)
        """
        if isinstance(other, Scalar):
            return Scalar((self._value * other._value) % ORDER)
        elif isinstance(other, GroupElement):
            return other.__rmul__(self)
        return NotImplemented
    
    def __rmul__(self, other: int) -> 'Scalar':
        """Integer * Scalar → Scalar."""
        if isinstance(other, int):
            return Scalar((other * self._value) % ORDER)
        return NotImplemented
    
    def __neg__(self) -> 'Scalar':
        """Additive inverse: -a mod q."""
        return Scalar((-self._value) % ORDER)
    
    def __pow__(self, exp: int) -> 'Scalar':
        """Exponentiation: a^exp mod q."""
        if exp < 0:
            return self.inverse() ** (-exp)
        return Scalar(pow(self._value, exp, ORDER))
    
    def __eq__(self, other: object) -> bool:
        """Equality comparison."""
        if isinstance(other, Scalar):
            return self._value == other._value
        if isinstance(other, int):
            return self._value == (other % ORDER)
        return False
    
    def __hash__(self) -> int:
        """Hash for use in sets/dicts."""
        return hash(self._value)
    
    def __repr__(self) -> str:
        """Truncated string representation."""
        hex_str = hex(self._value)
        if len(hex_str) > 18:
            return f"Scalar(0x{hex_str[2:8]}...{hex_str[-6:]})"
        return f"Scalar({hex_str})"
    
    def __bool__(self) -> bool:
        """Boolean: True if non-zero."""
        return self._value != 0
    
    def inverse(self) -> 'Scalar':
        """
        Multiplicative inverse using Fermat's little theorem.
        
        a^{-1} = a^{q-2} mod q
        
        Raises:
            ValueError: If scalar is zero
        """
        if self._value == 0:
            raise ValueError("Cannot invert zero")
        return Scalar(pow(self._value, ORDER - 2, ORDER))
    
    def __truediv__(self, other: 'Scalar') -> 'Scalar':
        """Division: a / b = a · b^{-1}."""
        if not isinstance(other, Scalar):
            return NotImplemented
        return self * other.inverse()
    
    def sqrt(self) -> Optional['Scalar']:
        """
        Square root in Z_q (if exists).
        
        Uses Tonelli-Shanks for q ≡ 3 (mod 4).
        Returns None if no square root exists.
        """
        # For secp256k1, q ≡ 3 (mod 4), so sqrt(a) = a^{(q+1)/4}
        if ORDER % 4 != 3:
            raise NotImplementedError("General Tonelli-Shanks not implemented")
        
        candidate = Scalar(pow(self._value, (ORDER + 1) // 4, ORDER))
        if candidate * candidate == self:
            return candidate
        return None


# =============================================================================
# ELLIPTIC CURVE GROUP (secp256k1)
# =============================================================================

class GroupElement:
    """
    Point on the secp256k1 elliptic curve.
    
    MATHEMATICAL DEFINITION:
    
    secp256k1: y² = x³ + 7 over F_p where p = 2^256 - 2^32 - 977
    
    Group G = {(x, y) ∈ F_p² : y² = x³ + 7} ∪ {O}
    
    Operations (additive notation):
    - Identity: O (point at infinity)
    - Addition: P + Q (chord-and-tangent)
    - Negation: -(x, y) = (x, -y)
    - Scalar multiplication: k·P = P + P + ... + P
    
    SECURITY:
    
    DLP hardness: Given g, h, finding x such that h = x·g
    requires O(√q) ≈ 2^{128} operations (generic attacks).
    
    IMPLEMENTATION NOTE:
    
    This is a simplified implementation for correctness.
    Production should use:
    - Projective/Jacobian coordinates (avoid inversions)
    - Constant-time scalar multiplication
    - Point validation on deserialization
    """
    
    __slots__ = ('_x', '_y', '_is_identity')
    
    def __init__(self, x: int, y: int, is_identity: bool = False):
        """
        Create group element from affine coordinates.
        
        Args:
            x, y: Affine coordinates (ignored if is_identity=True)
            is_identity: True for point at infinity
        """
        self._x = x % FIELD_PRIME if not is_identity else 0
        self._y = y % FIELD_PRIME if not is_identity else 0
        self._is_identity = is_identity
    
    @classmethod
    def identity(cls) -> 'GroupElement':
        """
        Return identity element O (point at infinity).
        
        Properties:
        - P + O = P for all P
        - P + (-P) = O
        """
        return cls(0, 0, is_identity=True)
    
    @classmethod
    def generator(cls) -> 'GroupElement':
        """Return the standard generator G."""
        return cls(GENERATOR_X, GENERATOR_Y)
    
    @classmethod
    def generator_h(cls) -> 'GroupElement':
        """
        Return second generator H for Pedersen commitments.
        
        NUMS (Nothing Up My Sleeve): H derived from hash,
        ensuring log_G(H) is unknown.
        """
        return cls(GENERATOR_H_X, GENERATOR_H_Y)
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'GroupElement':
        """
        Deserialize from SEC 1 encoding.
        
        Supports:
        - Compressed (33 bytes): 02/03 || x
        - Uncompressed (65 bytes): 04 || x || y
        
        Validates point is on curve.
        """
        if not data:
            raise ValueError("Empty point encoding")
        
        prefix = data[0]
        
        if prefix == 0x00 and len(data) in (33, 65):
            # All zeros = identity (convention)
            if all(b == 0 for b in data):
                return cls.identity()
        
        if prefix in (0x02, 0x03) and len(data) == POINT_BYTES_COMPRESSED:
            return cls._decompress(data)
        elif prefix == 0x04 and len(data) == POINT_BYTES_UNCOMPRESSED:
            return cls._parse_uncompressed(data)
        else:
            raise ValueError(f"Invalid point encoding: prefix={hex(prefix)}, len={len(data)}")
    
    @classmethod
    def from_bytes_compressed(cls, data: bytes) -> 'GroupElement':
        """Deserialize from compressed format."""
        if len(data) != POINT_BYTES_COMPRESSED:
            raise ValueError(f"Expected {POINT_BYTES_COMPRESSED} bytes")
        return cls._decompress(data)
    
    @classmethod
    def _decompress(cls, data: bytes) -> 'GroupElement':
        """
        Decompress point from 33-byte encoding.
        
        Format: prefix || x-coordinate
        - prefix = 0x02 if y is even
        - prefix = 0x03 if y is odd
        """
        prefix = data[0]
        x = int.from_bytes(data[1:], 'big')
        
        if x >= FIELD_PRIME:
            raise ValueError("x-coordinate out of range")
        
        # Compute y² = x³ + 7 (mod p)
        y_squared = (pow(x, 3, FIELD_PRIME) + CURVE_B) % FIELD_PRIME
        
        # Compute y = y_squared^{(p+1)/4} (works because p ≡ 3 mod 4)
        y = pow(y_squared, (FIELD_PRIME + 1) // 4, FIELD_PRIME)
        
        # Verify
        if (y * y) % FIELD_PRIME != y_squared:
            raise ValueError("Point not on curve (no valid y)")
        
        # Select correct y based on parity
        if (prefix == 0x02 and y % 2 != 0) or (prefix == 0x03 and y % 2 == 0):
            y = FIELD_PRIME - y
        
        return cls(x, y)
    
    @classmethod
    def _parse_uncompressed(cls, data: bytes) -> 'GroupElement':
        """Parse uncompressed point format."""
        x = int.from_bytes(data[1:33], 'big')
        y = int.from_bytes(data[33:65], 'big')
        
        if x >= FIELD_PRIME or y >= FIELD_PRIME:
            raise ValueError("Coordinates out of range")
        
        # Verify point is on curve
        lhs = (y * y) % FIELD_PRIME
        rhs = (pow(x, 3, FIELD_PRIME) + CURVE_B) % FIELD_PRIME
        if lhs != rhs:
            raise ValueError("Point not on curve")
        
        return cls(x, y)
    
    def to_bytes(self) -> bytes:
        """Serialize to uncompressed format (65 bytes)."""
        if self._is_identity:
            return b'\x00' * POINT_BYTES_UNCOMPRESSED
        return (
            b'\x04' +
            self._x.to_bytes(32, 'big') +
            self._y.to_bytes(32, 'big')
        )
    
    def to_bytes_compressed(self) -> bytes:
        """Serialize to compressed format (33 bytes)."""
        if self._is_identity:
            return b'\x00' * POINT_BYTES_COMPRESSED
        prefix = 0x02 if self._y % 2 == 0 else 0x03
        return bytes([prefix]) + self._x.to_bytes(32, 'big')
    
    @property
    def x(self) -> int:
        """X-coordinate (0 if identity)."""
        return self._x
    
    @property
    def y(self) -> int:
        """Y-coordinate (0 if identity)."""
        return self._y
    
    def is_identity(self) -> bool:
        """Check if this is the identity element."""
        return self._is_identity
    
    def is_on_curve(self) -> bool:
        """Verify point satisfies curve equation."""
        if self._is_identity:
            return True
        lhs = (self._y * self._y) % FIELD_PRIME
        rhs = (pow(self._x, 3, FIELD_PRIME) + CURVE_B) % FIELD_PRIME
        return lhs == rhs
    
    def __add__(self, other: 'GroupElement') -> 'GroupElement':
        """
        Point addition using chord-and-tangent method.
        
        Cases:
        1. P + O = P (identity)
        2. P + (-P) = O (inverse)
        3. P + P = 2P (doubling)
        4. P + Q general case
        """
        if not isinstance(other, GroupElement):
            return NotImplemented
        
        # Identity cases
        if self._is_identity:
            return other
        if other._is_identity:
            return self
        
        # Same x-coordinate
        if self._x == other._x:
            if self._y == other._y and self._y != 0:
                # Point doubling
                return self._double()
            else:
                # P + (-P) = O
                return GroupElement.identity()
        
        # General addition
        # λ = (y₂ - y₁) / (x₂ - x₁)
        dx = (other._x - self._x) % FIELD_PRIME
        dy = (other._y - self._y) % FIELD_PRIME
        dx_inv = pow(dx, FIELD_PRIME - 2, FIELD_PRIME)  # Modular inverse
        lam = (dy * dx_inv) % FIELD_PRIME
        
        # x₃ = λ² - x₁ - x₂
        x3 = (lam * lam - self._x - other._x) % FIELD_PRIME
        
        # y₃ = λ(x₁ - x₃) - y₁
        y3 = (lam * (self._x - x3) - self._y) % FIELD_PRIME
        
        return GroupElement(x3, y3)
    
    def _double(self) -> 'GroupElement':
        """
        Point doubling (P + P = 2P).
        
        λ = (3x₁² + a) / (2y₁) where a = 0 for secp256k1
        """
        if self._is_identity or self._y == 0:
            return GroupElement.identity()
        
        # λ = 3x² / 2y
        num = (3 * self._x * self._x) % FIELD_PRIME
        den = (2 * self._y) % FIELD_PRIME
        den_inv = pow(den, FIELD_PRIME - 2, FIELD_PRIME)
        lam = (num * den_inv) % FIELD_PRIME
        
        # x₃ = λ² - 2x₁
        x3 = (lam * lam - 2 * self._x) % FIELD_PRIME
        
        # y₃ = λ(x₁ - x₃) - y₁
        y3 = (lam * (self._x - x3) - self._y) % FIELD_PRIME
        
        return GroupElement(x3, y3)
    
    def __sub__(self, other: 'GroupElement') -> 'GroupElement':
        """Point subtraction: P - Q = P + (-Q)."""
        if not isinstance(other, GroupElement):
            return NotImplemented
        return self + (-other)
    
    def __neg__(self) -> 'GroupElement':
        """Point negation: -(x, y) = (x, -y)."""
        if self._is_identity:
            return self
        return GroupElement(self._x, (FIELD_PRIME - self._y) % FIELD_PRIME)
    
    def __rmul__(self, scalar: Union[int, Scalar]) -> 'GroupElement':
        """
        Scalar multiplication using double-and-add.
        
        Computes k·P = P + P + ... + P (k times).
        
        WARNING: This implementation is NOT constant-time.
        Production code must use constant-time algorithms
        (e.g., Montgomery ladder) to prevent timing attacks.
        """
        if isinstance(scalar, Scalar):
            k = scalar.value
        elif isinstance(scalar, int):
            k = scalar % ORDER
        else:
            return NotImplemented
        
        if k == 0 or self._is_identity:
            return GroupElement.identity()
        
        if k < 0:
            return (-self).__rmul__(-k)
        
        # Double-and-add (NOT constant-time)
        result = GroupElement.identity()
        addend = self
        
        while k > 0:
            if k & 1:
                result = result + addend
            addend = addend._double()
            k >>= 1
        
        return result
    
    def __eq__(self, other: object) -> bool:
        """Point equality."""
        if not isinstance(other, GroupElement):
            return False
        if self._is_identity and other._is_identity:
            return True
        if self._is_identity or other._is_identity:
            return False
        return self._x == other._x and self._y == other._y
    
    def __hash__(self) -> int:
        """Hash for sets/dicts."""
        if self._is_identity:
            return hash(("identity",))
        return hash((self._x, self._y))
    
    def __repr__(self) -> str:
        """String representation."""
        if self._is_identity:
            return "GroupElement(O)"
        return f"GroupElement(x=0x{self._x:064x}..., y=0x{self._y:064x}...)"[:80]


# Create standard generators as module constants
GENERATOR = GroupElement.generator()
GENERATOR_H = GroupElement.generator_h()


# =============================================================================
# HASH FUNCTIONS
# =============================================================================

def hash_to_scalar(*args, domain: bytes = DOMAIN_HASH_TO_SCALAR) -> Scalar:
    """
    Hash arbitrary inputs to a scalar element.
    
    H: {0,1}* → Z_q
    
    Uses SHA-256 with domain separation following BIP-340 conventions.
    Output is reduced modulo ORDER.
    
    Args:
        *args: Items to hash (bytes, int, Scalar, GroupElement, or stringifiable)
        domain: Domain separation tag
    
    Returns:
        Scalar derived from hash
    
    SECURITY:
    - Domain separation prevents cross-protocol attacks
    - SHA-256 provides 128-bit security (birthday bound)
    - Modular reduction introduces negligible bias (< 2^{-128})
    """
    hasher = hashlib.sha256()
    
    # Tagged hash following BIP-340: SHA256(tag || tag || data)
    tag_hash = hashlib.sha256(domain).digest()
    hasher.update(tag_hash)
    hasher.update(tag_hash)
    
    for arg in args:
        if isinstance(arg, bytes):
            hasher.update(len(arg).to_bytes(8, 'big'))
            hasher.update(arg)
        elif isinstance(arg, int):
            hasher.update(arg.to_bytes(32, 'big'))
        elif isinstance(arg, Scalar):
            hasher.update(arg.to_bytes())
        elif isinstance(arg, GroupElement):
            hasher.update(arg.to_bytes_compressed())
        elif hasattr(arg, 'to_bytes'):
            data = arg.to_bytes()
            hasher.update(len(data).to_bytes(8, 'big'))
            hasher.update(data)
        else:
            data = str(arg).encode('utf-8')
            hasher.update(len(data).to_bytes(8, 'big'))
            hasher.update(data)
    
    return Scalar.from_bytes_reduce(hasher.digest())


def hash_to_bytes(*args, domain: bytes = b"", length: int = 32) -> bytes:
    """
    Hash arbitrary inputs to bytes.
    
    Uses SHA-256 with optional domain separation.
    Supports variable output length via counter-mode expansion.
    """
    hasher = hashlib.sha256()
    
    if domain:
        tag_hash = hashlib.sha256(domain).digest()
        hasher.update(tag_hash)
        hasher.update(tag_hash)
    
    for arg in args:
        if isinstance(arg, bytes):
            hasher.update(arg)
        elif isinstance(arg, int):
            hasher.update(arg.to_bytes(32, 'big'))
        elif isinstance(arg, Scalar):
            hasher.update(arg.to_bytes())
        elif isinstance(arg, GroupElement):
            hasher.update(arg.to_bytes_compressed())
        elif hasattr(arg, 'to_bytes'):
            hasher.update(arg.to_bytes())
        else:
            hasher.update(str(arg).encode('utf-8'))
    
    base_hash = hasher.digest()
    
    if length <= 32:
        return base_hash[:length]
    
    # HKDF-style expansion for longer outputs
    output = b""
    counter = 0
    while len(output) < length:
        h = hashlib.sha256()
        h.update(base_hash)
        h.update(counter.to_bytes(4, 'big'))
        output += h.digest()
        counter += 1
    
    return output[:length]


# =============================================================================
# POLYNOMIAL ARITHMETIC
# =============================================================================

def sample_polynomial(degree: int, constant_term: Optional[Scalar] = None) -> List[Scalar]:
    """
    Sample a random polynomial of given degree.
    
    f(x) = a₀ + a₁x + a₂x² + ... + aₐx^d
    
    Args:
        degree: Polynomial degree d (resulting in d+1 coefficients)
        constant_term: Optional fixed a₀ (random if None)
    
    Returns:
        Coefficients [a₀, a₁, ..., aₐ]
    
    SECURITY: All coefficients (except possibly a₀) are uniformly random.
    """
    if degree < 0:
        raise ValueError("Degree must be non-negative")
    
    coefficients = []
    
    # Constant term
    if constant_term is not None:
        coefficients.append(constant_term)
    else:
        coefficients.append(Scalar.random())
    
    # Higher-degree terms (always random)
    for _ in range(degree):
        coefficients.append(Scalar.random())
    
    return coefficients


def evaluate_polynomial(coefficients: List[Scalar], x: Union[int, Scalar]) -> Scalar:
    """
    Evaluate polynomial at point x using Horner's method.
    
    f(x) = a₀ + x(a₁ + x(a₂ + ... + x·aₙ))
    
    Horner's method: O(n) multiplications and additions.
    
    Args:
        coefficients: [a₀, a₁, ..., aₙ]
        x: Evaluation point
    
    Returns:
        f(x) as Scalar
    """
    if not coefficients:
        return Scalar.zero()
    
    if isinstance(x, int):
        x = Scalar(x)
    
    # Horner's method: evaluate from highest degree down
    result = coefficients[-1]
    for coef in reversed(coefficients[:-1]):
        result = result * x + coef
    
    return result


def evaluate_polynomial_derivative(
    coefficients: List[Scalar],
    x: Union[int, Scalar],
    derivative_order: int
) -> Scalar:
    """
    Evaluate k-th derivative of polynomial at point x.
    
    f^{(k)}(x) = Σᵢ₌ₖ aᵢ · i!/(i-k)! · x^{i-k}
    
    This is essential for Birkhoff interpolation.
    
    Args:
        coefficients: [a₀, a₁, ..., aₙ]
        x: Evaluation point
        derivative_order: k (0 = function value)
    
    Returns:
        f^{(k)}(x) as Scalar
    """
    if derivative_order < 0:
        raise ValueError("Derivative order must be non-negative")
    
    n = len(coefficients)
    k = derivative_order
    
    if k >= n:
        return Scalar.zero()
    
    if isinstance(x, int):
        x = Scalar(x)
    
    # Compute derivative polynomial coefficients
    # f^{(k)}(x) = Σᵢ₌ₖ aᵢ · (i)_k · x^{i-k}
    # where (i)_k = i!/(i-k)! = i·(i-1)·...·(i-k+1) is falling factorial
    
    result = Scalar.zero()
    x_power = Scalar.one()
    
    for i in range(k, n):
        # Falling factorial (i)_k
        falling_fact = 1
        for j in range(k):
            falling_fact *= (i - j)
        
        term = Scalar(falling_fact) * coefficients[i] * x_power
        result = result + term
        x_power = x_power * x
    
    return result


def lagrange_coefficient(
    target_x: Union[int, Scalar],
    i: int,
    points: List[Union[int, Scalar]]
) -> Scalar:
    """
    Compute Lagrange basis polynomial evaluated at target_x.
    
    Lᵢ(target_x) = Π_{j≠i} (target_x - xⱼ) / (xᵢ - xⱼ)
    
    Args:
        target_x: Point to evaluate at (usually 0 for secret reconstruction)
        i: Index of basis polynomial
        points: List of all x-coordinates [x₀, x₁, ..., xₙ₋₁]
    
    Returns:
        Lᵢ(target_x) as Scalar
    """
    if isinstance(target_x, int):
        target_x = Scalar(target_x)
    
    points = [Scalar(p) if isinstance(p, int) else p for p in points]
    xi = points[i]
    
    numerator = Scalar.one()
    denominator = Scalar.one()
    
    for j, xj in enumerate(points):
        if i != j:
            numerator = numerator * (target_x - xj)
            denominator = denominator * (xi - xj)
    
    return numerator / denominator


# =============================================================================
# BIRKHOFF INTERPOLATION
# =============================================================================

class BirkhoffInterpolation:
    """
    Birkhoff (Hermite-Birkhoff) interpolation for hierarchical secret sharing.
    
    MATHEMATICAL FOUNDATION [Schoenberg 1966, Tassa 2007]:
    
    Standard Lagrange: Given {(αᵢ, f(αᵢ))}, reconstruct f.
    Birkhoff: Given {(αᵢ, βᵢ, f^{(βᵢ)}(αᵢ)/βᵢ!)}, reconstruct f.
    
    βᵢ specifies the derivative order:
    - β = 0: function value f(α)
    - β = 1: first derivative f'(α)
    - β = k: k-th derivative f^{(k)}(α)/k!
    
    HIERARCHICAL APPLICATION:
    
    In HATS, hierarchy is encoded through derivative orders:
    - Level 0 (executives): β = 0 (strongest)
    - Level ℓ: β = ℓ (weaker as ℓ increases)
    
    Higher derivatives require more shares to reconstruct,
    creating natural organizational hierarchy.
    
    SOLVABILITY CONDITION:
    
    The Birkhoff matrix must be non-singular.
    For distinct α values and β ∈ {0,1,...,L-1}, this is guaranteed
    when Pólya conditions are satisfied (Theorem 3.1 in Tassa 2007).
    """
    
    @staticmethod
    def factorial(n: int) -> int:
        """Compute n! (factorial)."""
        if n < 0:
            raise ValueError("Factorial undefined for negative numbers")
        result = 1
        for i in range(2, n + 1):
            result *= i
        return result
    
    @staticmethod
    def falling_factorial(n: int, k: int) -> int:
        """
        Compute falling factorial (n)_k = n·(n-1)·...·(n-k+1).
        
        Also written as n!/(n-k)!
        """
        if k < 0 or k > n:
            return 0
        result = 1
        for i in range(k):
            result *= (n - i)
        return result
    
    @staticmethod
    def binomial(n: int, k: int) -> int:
        """
        Compute binomial coefficient C(n,k) = n!/(k!(n-k)!).
        """
        if k < 0 or k > n:
            return 0
        if k == 0 or k == n:
            return 1
        
        # Use symmetry for efficiency
        k = min(k, n - k)
        
        result = 1
        for i in range(k):
            result = result * (n - i) // (i + 1)
        return result
    
    @staticmethod
    def evaluate_at_point(
        coefficients: List[Scalar],
        alpha: int,
        beta: int
    ) -> Scalar:
        """
        Evaluate polynomial (or derivative) at Birkhoff point (α, β).
        
        Computes f^{(β)}(α) / β! (normalized for share computation).
        
        This is the key operation for creating hierarchical shares.
        
        Args:
            coefficients: Polynomial coefficients [a₀, a₁, ..., aₙ]
            alpha: Evaluation point
            beta: Derivative order (0 = function value)
        
        Returns:
            f^{(β)}(α) / β! as Scalar
        """
        if beta < 0:
            raise ValueError("Derivative order must be non-negative")
        
        if beta >= len(coefficients):
            return Scalar.zero()
        
        # f^{(β)}(α)/β! = Σᵢ₌β C(i,β) · aᵢ · α^{i-β}
        # where C(i,β) = i!/(β!(i-β)!)
        
        result = Scalar.zero()
        alpha_power = Scalar.one()
        alpha_scalar = Scalar(alpha)
        
        for i in range(beta, len(coefficients)):
            binom = BirkhoffInterpolation.binomial(i, beta)
            term = Scalar(binom) * coefficients[i] * alpha_power
            result = result + term
            alpha_power = alpha_power * alpha_scalar
        
        return result
    
    @staticmethod
    def build_birkhoff_matrix(
        birkhoff_points: List[Tuple[int, int]],
        modulus: int = ORDER
    ) -> List[List[int]]:
        """
        Build the Birkhoff interpolation matrix.
        
        Matrix entry B[i][j] = C(j, βᵢ) · αᵢ^{j-βᵢ} for j ≥ βᵢ, else 0.
        
        Args:
            birkhoff_points: List of (α, β) pairs
            modulus: Modulus for arithmetic
        
        Returns:
            n×n matrix as nested list
        """
        n = len(birkhoff_points)
        matrix = [[0] * n for _ in range(n)]
        
        for i, (alpha, beta) in enumerate(birkhoff_points):
            for j in range(n):
                if j >= beta:
                    binom = BirkhoffInterpolation.binomial(j, beta)
                    alpha_power = pow(alpha, j - beta, modulus)
                    matrix[i][j] = (binom * alpha_power) % modulus
        
        return matrix
    
    @staticmethod
    def matrix_inverse_mod(
        matrix: List[List[int]],
        modulus: int
    ) -> List[List[int]]:
        """
        Compute matrix inverse modulo a prime using Gaussian elimination.
        
        Args:
            matrix: n×n matrix
            modulus: Prime modulus
        
        Returns:
            Inverse matrix
        
        Raises:
            ValueError: If matrix is singular
        """
        n = len(matrix)
        
        # Augment with identity matrix [A | I]
        aug = []
        for i in range(n):
            row = [x % modulus for x in matrix[i]]
            row.extend([1 if i == j else 0 for j in range(n)])
            aug.append(row)
        
        # Forward elimination with partial pivoting
        for col in range(n):
            # Find pivot (first non-zero in column)
            pivot_row = None
            for row in range(col, n):
                if aug[row][col] != 0:
                    pivot_row = row
                    break
            
            if pivot_row is None:
                raise ValueError("Matrix is singular - Birkhoff points not in general position")
            
            # Swap rows
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
            
            # Scale pivot row to have 1 on diagonal
            pivot_val = aug[col][col]
            pivot_inv = pow(pivot_val, modulus - 2, modulus)
            for j in range(2 * n):
                aug[col][j] = (aug[col][j] * pivot_inv) % modulus
            
            # Eliminate column in other rows
            for row in range(n):
                if row != col and aug[row][col] != 0:
                    factor = aug[row][col]
                    for j in range(2 * n):
                        aug[row][j] = (aug[row][j] - factor * aug[col][j]) % modulus
        
        # Extract inverse from right half
        return [row[n:] for row in aug]
    
    @staticmethod
    def compute_coefficient(
        target_id: int,
        participant_ids: List[int],
        birkhoff_points: List[Tuple[int, int]]
    ) -> Scalar:
        """
        Compute Birkhoff interpolation coefficient for a participant.
        
        The coefficient λᵢ satisfies: f(0) = Σᵢ λᵢ · sᵢ
        where sᵢ are the shares.
        
        Mathematically: λᵢ = [B^{-1}]_{0,i}
        where B is the Birkhoff matrix and we want f(0) (row 0 of inverse
        corresponds to reconstructing the constant term).
        
        Args:
            target_id: Participant whose coefficient to compute
            participant_ids: List of all participant IDs
            birkhoff_points: Corresponding (α, β) points
        
        Returns:
            Interpolation coefficient λᵢ
        """
        n = len(participant_ids)
        
        if n == 0:
            raise ValueError("Empty participant set")
        if len(birkhoff_points) != n:
            raise ValueError("Mismatched points and participants")
        
        try:
            target_idx = participant_ids.index(target_id)
        except ValueError:
            raise ValueError(f"Target {target_id} not in participant set")
        
        # Special case: all β = 0 (standard Lagrange)
        if all(bp[1] == 0 for bp in birkhoff_points):
            alphas = [bp[0] for bp in birkhoff_points]
            return lagrange_coefficient(Scalar.zero(), target_idx, alphas)
        
        # General Birkhoff case
        matrix = BirkhoffInterpolation.build_birkhoff_matrix(birkhoff_points)
        
        try:
            inv_matrix = BirkhoffInterpolation.matrix_inverse_mod(matrix, ORDER)
        except ValueError as e:
            raise ValueError(f"Cannot compute coefficients: {e}")
        
        # First row of inverse gives coefficients for f(0)
        return Scalar(inv_matrix[0][target_idx])
    
    @staticmethod
    def verify_share(
        commitment: 'PolynomialCommitment',
        alpha: int,
        beta: int,
        share: Scalar,
        blinding: Scalar
    ) -> bool:
        """
        Verify a Birkhoff share against polynomial commitment.
        
        Checks: g^{share} · h^{blinding} = Commit^{(β)}(α)
        
        Args:
            commitment: Polynomial commitment
            alpha: Evaluation point
            beta: Derivative order
            share: Share value
            blinding: Blinding value
        
        Returns:
            True if share is valid
        """
        expected = commitment.evaluate_birkhoff(alpha, beta)
        actual = (share * GENERATOR) + (blinding * GENERATOR_H)
        return expected == actual
    
    @staticmethod
    def reconstruct_secret(
        shares: List[Tuple[int, int, Scalar]]
    ) -> Scalar:
        """
        Reconstruct secret f(0) from Birkhoff shares.
        
        Args:
            shares: List of (alpha, beta, share_value) tuples
        
        Returns:
            Reconstructed secret f(0)
        """
        n = len(shares)
        if n == 0:
            raise ValueError("No shares provided")
        
        birkhoff_points = [(alpha, beta) for alpha, beta, _ in shares]
        participant_ids = list(range(n))
        
        secret = Scalar.zero()
        for i, (_, _, share_val) in enumerate(shares):
            coef = BirkhoffInterpolation.compute_coefficient(
                i, participant_ids, birkhoff_points
            )
            secret = secret + coef * share_val
        
        return secret


# =============================================================================
# POLYNOMIAL COMMITMENT
# =============================================================================

@dataclass
class PolynomialCommitment:
    """
    Pedersen commitment to polynomial coefficients.
    
    For polynomial f(x) = a₀ + a₁x + ... + aₙxⁿ with blinding polynomial
    r(x) = r₀ + r₁x + ... + rₙxⁿ:
    
    Commitment: C = [a₀·g + r₀·h, a₁·g + r₁·h, ..., aₙ·g + rₙ·h]
    
    PROPERTIES:
    
    - Perfectly hiding: Each Cᵢ reveals nothing about aᵢ
    - Computationally binding: Cannot change aᵢ without breaking DLP
    - Homomorphic: Supports Birkhoff evaluation verification
    
    USAGE IN HATS:
    
    Used in DKG for verifiable secret sharing:
    1. Each participant commits to their polynomial
    2. Shares can be verified against commitment without revealing polynomial
    """
    coefficients: List[GroupElement]
    
    @classmethod
    def commit(
        cls,
        polynomial: List[Scalar],
        blinding: List[Scalar]
    ) -> 'PolynomialCommitment':
        """
        Create Pedersen commitment to polynomial.
        
        Cᵢ = aᵢ·g + rᵢ·h
        
        Args:
            polynomial: Coefficients [a₀, ..., aₙ]
            blinding: Blinding values [r₀, ..., rₙ]
        
        Returns:
            PolynomialCommitment
        """
        if len(polynomial) != len(blinding):
            raise ValueError("Polynomial and blinding must have same length")
        
        commitments = []
        for a, r in zip(polynomial, blinding):
            # Cᵢ = aᵢ·g + rᵢ·h
            C_i = (a * GENERATOR) + (r * GENERATOR_H)
            commitments.append(C_i)
        
        return cls(coefficients=commitments)
    
    @classmethod
    def commit_with_random_blinding(
        cls,
        polynomial: List[Scalar]
    ) -> Tuple['PolynomialCommitment', List[Scalar]]:
        """
        Create commitment with fresh random blinding.
        
        Returns:
            (commitment, blinding_polynomial)
        """
        blinding = [Scalar.random() for _ in polynomial]
        return cls.commit(polynomial, blinding), blinding
    
    def evaluate(self, x: Union[int, Scalar]) -> GroupElement:
        """
        Evaluate commitment at point x.
        
        C(x) = Σᵢ Cᵢ · xⁱ = f(x)·g + r(x)·h
        
        Due to homomorphism, this equals commitment to f(x) with blinding r(x).
        """
        if isinstance(x, int):
            x = Scalar(x)
        
        result = GroupElement.identity()
        x_power = Scalar.one()
        
        for coef in self.coefficients:
            result = result + (x_power * coef)
            x_power = x_power * x
        
        return result
    
    def evaluate_birkhoff(self, alpha: int, beta: int) -> GroupElement:
        """
        Evaluate commitment at Birkhoff point (α, β).
        
        For β-th derivative at α:
        C^{(β)}(α)/β! = f^{(β)}(α)/β!·g + r^{(β)}(α)/β!·h
        
        Uses same formula as BirkhoffInterpolation.evaluate_at_point
        but operates on group elements.
        """
        if beta >= len(self.coefficients):
            return GroupElement.identity()
        
        result = GroupElement.identity()
        alpha_power = Scalar.one()
        alpha_scalar = Scalar(alpha)
        
        for i in range(beta, len(self.coefficients)):
            binom = BirkhoffInterpolation.binomial(i, beta)
            scalar = Scalar(binom) * alpha_power
            result = result + (scalar * self.coefficients[i])
            alpha_power = alpha_power * alpha_scalar
        
        return result
    
    def to_bytes(self) -> bytes:
        """Serialize commitment."""
        result = len(self.coefficients).to_bytes(4, 'big')
        for coef in self.coefficients:
            result += coef.to_bytes_compressed()
        return result
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'PolynomialCommitment':
        """Deserialize commitment."""
        n = int.from_bytes(data[:4], 'big')
        coefficients = []
        offset = 4
        
        for _ in range(n):
            point = GroupElement.from_bytes_compressed(
                data[offset:offset + POINT_BYTES_COMPRESSED]
            )
            coefficients.append(point)
            offset += POINT_BYTES_COMPRESSED
        
        return cls(coefficients=coefficients)
    
    def __len__(self) -> int:
        """Number of coefficients (degree + 1)."""
        return len(self.coefficients)


# =============================================================================
# PEDERSEN COMMITMENT (Single Value)
# =============================================================================

@dataclass
class PedersenCommitment:
    """
    Pedersen commitment to a single value.
    
    C = m·g + r·h
    
    SECURITY [Pedersen 1991]:
    
    - Perfectly hiding: Given C, m is information-theoretically hidden
    - Computationally binding: Finding (m', r') ≠ (m, r) with C = m'·g + r'·h
      requires computing log_g(h) (DLP)
    
    HOMOMORPHIC PROPERTIES:
    
    - Addition: Commit(m₁, r₁) + Commit(m₂, r₂) = Commit(m₁+m₂, r₁+r₂)
    - Scalar mult: k·Commit(m, r) = Commit(k·m, k·r)
    """
    value: GroupElement
    
    @classmethod
    def commit(cls, message: Scalar, randomness: Scalar) -> 'PedersenCommitment':
        """
        Create commitment C = m·g + r·h.
        
        Args:
            message: Value to commit to
            randomness: Blinding factor
        
        Returns:
            PedersenCommitment
        """
        return cls(value=(message * GENERATOR) + (randomness * GENERATOR_H))
    
    @classmethod
    def commit_random(cls, message: Scalar) -> Tuple['PedersenCommitment', Scalar]:
        """
        Create commitment with fresh random blinding.
        
        Returns:
            (commitment, randomness)
        """
        r = Scalar.random()
        return cls.commit(message, r), r
    
    def verify_opening(self, message: Scalar, randomness: Scalar) -> bool:
        """Verify that (message, randomness) opens this commitment."""
        expected = (message * GENERATOR) + (randomness * GENERATOR_H)
        return self.value == expected
    
    def __add__(self, other: 'PedersenCommitment') -> 'PedersenCommitment':
        """Homomorphic addition."""
        if not isinstance(other, PedersenCommitment):
            return NotImplemented
        return PedersenCommitment(value=self.value + other.value)
    
    def __mul__(self, scalar: Scalar) -> 'PedersenCommitment':
        """Scalar multiplication."""
        if not isinstance(scalar, Scalar):
            return NotImplemented
        return PedersenCommitment(value=scalar * self.value)
    
    def __rmul__(self, scalar: Scalar) -> 'PedersenCommitment':
        return self.__mul__(scalar)
    
    def to_bytes(self) -> bytes:
        """Serialize."""
        return self.value.to_bytes_compressed()
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'PedersenCommitment':
        """Deserialize."""
        return cls(value=GroupElement.from_bytes_compressed(data))


# =============================================================================
# SCHNORR PROOF OF KNOWLEDGE
# =============================================================================

@dataclass
class SchnorrProof:
    """
    Non-interactive Schnorr proof of knowledge.
    
    RELATION: R = {(Y; x) : Y = x·g}
    
    Proves knowledge of discrete logarithm x without revealing it.
    
    PROTOCOL (Fiat-Shamir):
    
    1. Prover: k ←$ Z_q*, R = k·g
    2. Challenge: c = H(R, Y, context)
    3. Response: z = k + c·x
    4. Verifier: Check z·g = R + c·Y
    
    SECURITY:
    
    THEOREM (Special Soundness):
        Given two accepting transcripts (R, c, z) and (R, c', z') with c ≠ c',
        the extractor computes x = (z - z')/(c - c').
        
    THEOREM (Zero-Knowledge in ROM):
        Simulator S on input Y:
        1. Sample z ←$ Z_q*, c ←$ Z_q*
        2. Compute R = z·g - c·Y
        3. Program H(R, Y, ctx) = c
        Output (R, z) is indistinguishable from real proof.
    
    Reference: Schnorr, CRYPTO 1989 / J. Cryptology 1991
    """
    R: GroupElement  # Commitment k·g
    z: Scalar        # Response k + c·x
    
    @classmethod
    def prove(
        cls,
        secret: Scalar,
        public: GroupElement,
        context: bytes = b""
    ) -> 'SchnorrProof':
        """
        Create Schnorr proof of knowledge.
        
        Args:
            secret: x such that public = x·g
            public: Y = x·g
            context: Additional context for domain separation
        
        Returns:
            SchnorrProof
        """
        # Sample random nonce
        k = Scalar.random()
        R = k * GENERATOR
        
        # Fiat-Shamir challenge
        c = hash_to_scalar(
            R, public, context,
            domain=DOMAIN_SCHNORR_PROOF
        )
        
        # Response
        z = k + c * secret
        
        return cls(R=R, z=z)
    
    def verify(
        self,
        public: GroupElement,
        context: bytes = b""
    ) -> bool:
        """
        Verify Schnorr proof.
        
        Checks: z·g = R + c·Y
        
        Args:
            public: Claimed public key Y
            context: Context used in proof
        
        Returns:
            True if proof is valid
        """
        # Recompute challenge
        c = hash_to_scalar(
            self.R, public, context,
            domain=DOMAIN_SCHNORR_PROOF
        )
        
        # Verify: z·g = R + c·Y
        lhs = self.z * GENERATOR
        rhs = self.R + (c * public)
        
        return lhs == rhs
    
    def to_bytes(self) -> bytes:
        """Serialize proof."""
        return self.R.to_bytes_compressed() + self.z.to_bytes()
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'SchnorrProof':
        """Deserialize proof."""
        if len(data) != POINT_BYTES_COMPRESSED + SCALAR_BYTES:
            raise ValueError("Invalid proof length")
        
        R = GroupElement.from_bytes_compressed(data[:POINT_BYTES_COMPRESSED])
        z = Scalar.from_bytes(data[POINT_BYTES_COMPRESSED:])
        return cls(R=R, z=z)


# =============================================================================
# DLEQ PROOF (Discrete Log Equality)
# =============================================================================

@dataclass
class DLEQProof:
    """
    Proof of discrete logarithm equality.
    
    RELATION: R = {(g, A, h, B; x) : A = x·g ∧ B = x·h}
    
    Proves log_g(A) = log_h(B) without revealing the discrete log.
    
    PROTOCOL (Fiat-Shamir):
    
    1. Prover: k ←$ Z_q*, R₁ = k·g, R₂ = k·h
    2. Challenge: c = H(R₁, R₂, g, A, h, B, context)
    3. Response: z = k + c·x
    4. Verifier: Check z·g = R₁ + c·A AND z·h = R₂ + c·B
    
    USAGE IN HATS:
    
    - Verifiable Pedersen commitment opening
    - Key share consistency verification
    - Cross-base equality proofs
    
    Reference: Chaum-Pedersen, CRYPTO 1992
    """
    R1: GroupElement  # k·g
    R2: GroupElement  # k·h
    z: Scalar         # k + c·x
    
    @classmethod
    def prove(
        cls,
        secret: Scalar,
        g: GroupElement,
        A: GroupElement,
        h: GroupElement,
        B: GroupElement,
        context: bytes = b""
    ) -> 'DLEQProof':
        """
        Create DLEQ proof.
        
        Proves: A = x·g AND B = x·h
        
        Args:
            secret: x such that A = x·g and B = x·h
            g, A: First base and result
            h, B: Second base and result
            context: Additional context
        
        Returns:
            DLEQProof
        """
        # Random nonce
        k = Scalar.random()
        R1 = k * g
        R2 = k * h
        
        # Fiat-Shamir challenge
        c = hash_to_scalar(
            R1, R2, g, A, h, B, context,
            domain=DOMAIN_DLEQ_PROOF
        )
        
        # Response
        z = k + c * secret
        
        return cls(R1=R1, R2=R2, z=z)
    
    def verify(
        self,
        g: GroupElement,
        A: GroupElement,
        h: GroupElement,
        B: GroupElement,
        context: bytes = b""
    ) -> bool:
        """
        Verify DLEQ proof.
        
        Checks:
        - z·g = R₁ + c·A
        - z·h = R₂ + c·B
        """
        # Recompute challenge
        c = hash_to_scalar(
            self.R1, self.R2, g, A, h, B, context,
            domain=DOMAIN_DLEQ_PROOF
        )
        
        # Verify first equation
        lhs1 = self.z * g
        rhs1 = self.R1 + (c * A)
        if lhs1 != rhs1:
            return False
        
        # Verify second equation
        lhs2 = self.z * h
        rhs2 = self.R2 + (c * B)
        if lhs2 != rhs2:
            return False
        
        return True
    
    def to_bytes(self) -> bytes:
        """Serialize proof."""
        return (
            self.R1.to_bytes_compressed() +
            self.R2.to_bytes_compressed() +
            self.z.to_bytes()
        )
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'DLEQProof':
        """Deserialize proof."""
        expected_len = 2 * POINT_BYTES_COMPRESSED + SCALAR_BYTES
        if len(data) != expected_len:
            raise ValueError(f"Expected {expected_len} bytes, got {len(data)}")
        
        offset = 0
        R1 = GroupElement.from_bytes_compressed(data[offset:offset + POINT_BYTES_COMPRESSED])
        offset += POINT_BYTES_COMPRESSED
        
        R2 = GroupElement.from_bytes_compressed(data[offset:offset + POINT_BYTES_COMPRESSED])
        offset += POINT_BYTES_COMPRESSED
        
        z = Scalar.from_bytes(data[offset:])
        
        return cls(R1=R1, R2=R2, z=z)


# =============================================================================
# HIERARCHICAL ACCESS STRUCTURE
# =============================================================================

@dataclass
class HierarchicalAccessStructure:
    """
    Hierarchical threshold access structure for HATS.
    
    FORMAL DEFINITION:
    
    An (L, {n_ℓ}, {t_ℓ})-hierarchical access structure Γ over n parties
    partitioned into levels Level_0, ..., Level_{L-1} is:
    
    Γ = {S ⊆ [n] : ∃ℓ, |S ∩ (∪_{j≤ℓ} Level_j)| ≥ t_ℓ}
    
    where:
    - L = number of levels
    - n_ℓ = |Level_ℓ| = participants at level ℓ
    - t_ℓ = cumulative threshold (non-decreasing)
    
    HIERARCHY INTERPRETATION:
    
    - Level 0: Highest authority (executives)
    - Level L-1: Lowest authority (general staff)
    - Higher levels can substitute for lower levels
    
    BIRKHOFF ENCODING:
    
    Participant i at level ℓ gets Birkhoff point (α_i, β_i) where:
    - α_i = i + 1 (distinct evaluation points)
    - β_i = ℓ (derivative order = level)
    
    EXAMPLE:
    
    Organization with:
    - 2 executives (level 0, threshold 1)
    - 5 managers (level 1, cumulative threshold 3)
    - 10 staff (level 2, cumulative threshold 8)
    
    Authorized sets include:
    - {executive} (1 from level 0)
    - {manager, manager, manager} (3 from levels 0-1)
    - {8 staff members} (8 from levels 0-2)
    - {executive, manager, manager} (3 from levels 0-1)
    """
    num_levels: int
    level_sizes: List[int]
    level_thresholds: List[int]
    
    # Computed
    total_participants: int = field(init=False)
    polynomial_degree: int = field(init=False)
    
    # Birkhoff points cache
    _birkhoff_points: Dict[int, Tuple[int, int]] = field(
        default_factory=dict, init=False, repr=False
    )
    _participant_levels: Dict[int, int] = field(
        default_factory=dict, init=False, repr=False
    )
    _level_participants: Dict[int, List[int]] = field(
        default_factory=dict, init=False, repr=False
    )
    
    # Group public key (set after DKG)
    group_public_key: Optional[GroupElement] = field(default=None, repr=False)
    
    def __post_init__(self):
        """Validate and initialize structure."""
        self._validate()
        self.total_participants = sum(self.level_sizes)
        self.polynomial_degree = self.level_thresholds[-1]
        self._compute_birkhoff_assignment()
    
    def _validate(self):
        """Validate structure parameters."""
        if self.num_levels < 1:
            raise ValueError("Must have at least 1 level")
        if len(self.level_sizes) != self.num_levels:
            raise ValueError("level_sizes length must match num_levels")
        if len(self.level_thresholds) != self.num_levels:
            raise ValueError("level_thresholds length must match num_levels")
        if any(s < 0 for s in self.level_sizes):
            raise ValueError("Level sizes must be non-negative")
        if any(t < 1 for t in self.level_thresholds):
            raise ValueError("Thresholds must be at least 1")
        
        # Thresholds must be non-decreasing
        for i in range(1, self.num_levels):
            if self.level_thresholds[i] < self.level_thresholds[i - 1]:
                raise ValueError("Thresholds must be non-decreasing")
        
        # Thresholds must be achievable
        cumulative = 0
        for i in range(self.num_levels):
            cumulative += self.level_sizes[i]
            if self.level_thresholds[i] > cumulative:
                raise ValueError(
                    f"Threshold t_{i}={self.level_thresholds[i]} exceeds "
                    f"cumulative participants {cumulative}"
                )
    
    def _compute_birkhoff_assignment(self):
        """
        Assign Birkhoff points to participants.
        
        Strategy:
        - Level ℓ participants get β = ℓ
        - α values are distinct positive integers (1, 2, 3, ...)
        """
        pid = 0
        alpha = 1
        
        for level in range(self.num_levels):
            self._level_participants[level] = []
            
            for _ in range(self.level_sizes[level]):
                self._birkhoff_points[pid] = (alpha, level)
                self._participant_levels[pid] = level
                self._level_participants[level].append(pid)
                pid += 1
                alpha += 1
    
    def get_birkhoff_point(self, participant_id: int) -> Tuple[int, int]:
        """Get (α, β) for participant."""
        if participant_id not in self._birkhoff_points:
            raise ValueError(f"Unknown participant: {participant_id}")
        return self._birkhoff_points[participant_id]
    
    def get_participant_level(self, participant_id: int) -> int:
        """Get hierarchy level of participant."""
        if participant_id not in self._participant_levels:
            raise ValueError(f"Unknown participant: {participant_id}")
        return self._participant_levels[participant_id]
    
    def get_level_participants(self, level: int) -> List[int]:
        """Get all participants at a level."""
        if level < 0 or level >= self.num_levels:
            raise ValueError(f"Invalid level: {level}")
        return list(self._level_participants[level])
    
    def is_authorized(self, participant_set: Set[int]) -> bool:
        """
        Check if participant set satisfies access structure.
        
        Set S is authorized iff ∃ℓ: |S ∩ (∪_{j≤ℓ} Level_j)| ≥ t_ℓ
        """
        if not participant_set:
            return False
        
        cumulative_count = 0
        for level in range(self.num_levels):
            # Count participants at this level
            level_count = sum(
                1 for pid in participant_set
                if self._participant_levels.get(pid) == level
            )
            cumulative_count += level_count
            
            # Check threshold
            if cumulative_count >= self.level_thresholds[level]:
                return True
        
        return False
    
    def get_minimal_authorized_set(self) -> Set[int]:
        """
        Get a minimal authorized set (for testing).
        
        Greedily selects from highest-authority levels.
        """
        result = set()
        needed = 0
        
        for level in range(self.num_levels):
            threshold = self.level_thresholds[level]
            to_add = threshold - needed
            
            level_pids = self._level_participants[level]
            for pid in level_pids[:to_add]:
                result.add(pid)
            
            needed = len(result)
            if needed >= threshold:
                break
        
        return result
    
    def __repr__(self) -> str:
        return (
            f"HierarchicalAccessStructure("
            f"levels={self.num_levels}, "
            f"sizes={self.level_sizes}, "
            f"thresholds={self.level_thresholds})"
        )


# =============================================================================
# MODULE EXPORTS
# =============================================================================

__all__ = [
    # Core types
    "Scalar",
    "GroupElement",
    "GENERATOR",
    "GENERATOR_H",
    "ORDER",
    "FIELD_PRIME",
    
    # Hash functions
    "hash_to_scalar",
    "hash_to_bytes",
    
    # Polynomial operations
    "sample_polynomial",
    "evaluate_polynomial",
    "evaluate_polynomial_derivative",
    "lagrange_coefficient",
    
    # Birkhoff interpolation
    "BirkhoffInterpolation",
    
    # Commitments
    "PolynomialCommitment",
    "PedersenCommitment",
    
    # Zero-knowledge proofs
    "SchnorrProof",
    "DLEQProof",
    
    # Access structure
    "HierarchicalAccessStructure",
    
    # Constants
    "SCALAR_BYTES",
    "POINT_BYTES_COMPRESSED",
    "POINT_BYTES_UNCOMPRESSED",
    "SECURITY_BITS",
]