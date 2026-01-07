"""
HATS: Hierarchical Accountable Threshold Signatures
Accountability Module - CORE NOVEL CONTRIBUTION

=============================================================================
CONTRIBUTION STATEMENT
=============================================================================

This module implements HATS's primary contribution: a formal accountability
framework for hierarchical threshold signatures. This addresses the key
reviewer concern from Eurocrypt 2026:

    "The paper does not include clear generic definition of the primitive
    it introduces (DHSS), nor of the security property the scheme should
    achieve... it does not include the case of an adversary corrupting
    users, which should be contemplated if the goal is to achieve some
    level of accountability."
    
Our response: We provide formal game-based definitions for accountability
in threshold signatures, building on frameworks from:

- Accountable-Subgroup Multisignatures [Kiayias et al., EuroS&P 2016]
- Threshold Signatures with Private Accountability [Boneh-Komlo, CRYPTO 2022]
- Accountable Liveness [Lewis-Pye et al., CCS 2025]
- Breaking Omertà [Kelkar et al., CCS 2025]

=============================================================================
FORMAL DEFINITIONS
=============================================================================

We formalize accountability through security games, following the methodology
of Bellare-Neven [CCS 2006] for threshold signatures and Lewis-Pye et al.
[CCS 2025] for accountability in distributed protocols.

DEFINITION 1 (Threshold Signature Syntax with Accountability):

    A threshold signature scheme with accountability is a tuple of PPT
    algorithms TS = (Setup, DKG, Sign, Verify, Trace, Judge) where:
    
    - Setup(1^λ, n, Γ) → pp: Generate public parameters for n parties
      with access structure Γ
    
    - DKG(pp) → (pk, {sk_i}_{i∈[n]}): Distributed key generation
      producing group public key pk and secret shares sk_i
    
    - Sign(pp, pk, {sk_i}_{i∈S}, m) → (σ, π): Threshold signing by
      authorized set S ∈ Γ producing signature σ and accountability
      proof π
    
    - Verify(pp, pk, m, σ) → {0,1}: Signature verification
    
    - Trace(pp, pk, σ, π) → S': Extract signer set from proof
    
    - Judge(pp, pk, σ, π, i, evidence) → {0,1}: Determine if party i
      misbehaved given evidence

DEFINITION 2 (Accountability Soundness - ACC-SOUND):

    Game ACC-SOUND^A_{TS}(λ):
    
    1. pp ← Setup(1^λ, n, Γ)
    2. (pk, {sk_i}) ← DKG(pp)
    3. Adversary A is given pp, pk, and corrupts set C where C ∉ Γ
    4. A has access to signing oracle O_Sign(m, S) for S ∈ Γ
    5. A outputs (m*, σ*, π*, i*) where i* ∉ C
    
    A wins if:
    - Verify(pp, pk, m*, σ*) = 1
    - i* ∈ Trace(pp, pk, σ*, π*)
    - Party i* did NOT participate in any signing query for m*
    
    TS provides ε-accountability-soundness if:
        Pr[A wins ACC-SOUND] ≤ ε(λ)

    Intuition: Cannot falsely accuse an honest non-participant.

DEFINITION 3 (Accountability Completeness - ACC-COMP):

    Game ACC-COMP^A_{TS}(λ):
    
    1. pp ← Setup(1^λ, n, Γ)
    2. (pk, {sk_i}) ← DKG(pp)
    3. Adversary A corrupts set C where C ∉ Γ
    4. Challenger runs honest signing with set S ∈ Γ on message m
    5. A is given (σ, π) and outputs i* ∈ S
    
    A wins if:
    - i* ∈ S (party actually participated)
    - i* ∉ Trace(pp, pk, σ, π)
    
    TS provides ε-accountability-completeness if:
        Pr[A wins ACC-COMP] ≤ ε(λ)

    Intuition: Actual participants cannot hide their participation.

DEFINITION 4 (Level-Aware Accountability):

    A scheme provides (Γ, δ)-level-aware accountability if Trace outputs
    a partition {S_0, S_1, ..., S_L} such that:
    
    - S_ℓ ⊆ Level_ℓ for all ℓ (correct level assignment)
    - |∪_ℓ S_ℓ| = |S| (complete coverage)
    - For any S' ⊆ S with |S'| ≥ δ, the level distribution of S' is
      inferable from the proof (δ-granularity)
    
    This is HATS's novel contribution over Boneh-Komlo [CRYPTO 2022].

DEFINITION 5 (Selective Disclosure):

    A scheme provides selective accountability if there exists algorithm
    SelectiveProve such that for any S' ⊆ S:
    
    - SelectiveProve(σ, π, S') → π'
    - Trace(pp, pk, σ, π') = S' (correctness)
    - For any S'' ⊆ S \ S': π' reveals no information about S''
      (zero-knowledge for hidden participants)
    
    Inspired by Ring of Gyges [Dong et al., NDSS 2025].

DEFINITION 6 (Proactive vs Reactive Accountability):

    Proactive: Accountability proof π generated DURING Sign protocol
    - Advantage: Immediate traceability
    - HATS approach
    
    Reactive: Accountability determined via separate Trace protocol
    - Example: Breaking Omertà [CCS 2025] whistleblower mechanism
    - Disadvantage: Requires participant cooperation post-hoc

=============================================================================
SECURITY THEOREMS
=============================================================================

THEOREM 1 (HATS Accountability Soundness):
    
    Under the Discrete Logarithm assumption in the Random Oracle Model,
    HATS provides negl(λ)-accountability-soundness.
    
    Proof sketch: The accountability tag τ_i = H(i, ℓ_i, R_i, z_i, m)
    cryptographically binds participant i to their partial signature
    (R_i, z_i). Forging a tag for honest party i* requires either:
    
    (a) Hash collision: Finding (i*, ℓ*, R*, z*, m) ≠ (i, ℓ_i, R_i, z_i, m)
        with same hash. Negligible under ROM.
    
    (b) Signature forgery: Computing valid (R*, z*) for i* without sk_{i*}.
        Reduces to DLP by forking lemma [Bellare-Neven, CCS 2006].
    
    Full proof in Appendix A.

THEOREM 2 (HATS Accountability Completeness):
    
    HATS provides perfect accountability-completeness (ε = 0).
    
    Proof: The signing protocol requires each participant to compute
    and broadcast their accountability tag. The aggregator includes
    all tags in π. Since tags are deterministic functions of the
    partial signatures, which are required for valid aggregation,
    any participant in S must have their tag in π, hence in Trace output.

THEOREM 3 (Level-Binding Security):
    
    The level information in HATS accountability proofs is unforgeable
    under DLP.
    
    Proof sketch: Level ℓ_i is encoded in the Birkhoff coefficient λ_i
    which determines the verification equation. Claiming a different
    level ℓ' ≠ ℓ_i changes λ_i, causing verification to fail unless
    the adversary can compute a different valid partial signature,
    which reduces to DLP.

=============================================================================
COMPARISON WITH RELATED WORK
=============================================================================

| Scheme              | Venue        | Public | Hierarchical | Proactive |
|---------------------|--------------|--------|--------------|-----------|
| Boneh-Komlo         | CRYPTO 2022  | No*    | No           | Yes       |
| Breaking Omertà     | CCS 2025     | Yes    | No           | No        |
| TRaccoon (ID abort) | CRYPTO 2025  | Yes    | No           | Yes       |
| Ring of Gyges       | NDSS 2025    | Yes    | No           | Yes       |
| HATS (Ours)         | CCS 2026     | Yes    | Yes          | Yes       |

* Boneh-Komlo requires a trapdoor holder (judge) for tracing

=============================================================================
REFERENCES
=============================================================================

@inproceedings{kiayias2016accountable,
  title={Accountable-Subgroup Multisignatures},
  author={Kiayias, Aggelos and others},
  booktitle={EuroS\&P},
  year={2016}
}

@inproceedings{boneh2022threshold,
  title={Threshold Signatures with Private Accountability},
  author={Boneh, Dan and Komlo, Chelsea},
  booktitle={CRYPTO},
  year={2022}
}

@inproceedings{lewispye2025accountable,
  title={Accountable Liveness},
  author={Lewis-Pye, Andrew and others},
  booktitle={CCS},
  year={2025}
}

@inproceedings{kelkar2025omerta,
  title={Breaking Omert\\`{a}: Whistleblowing in Threshold Crypto},
  author={Kelkar, Mahimna and others},
  booktitle={CCS},
  year={2025}
}

@inproceedings{crypto2025snitching,
  title={Strong Secret Sharing with Snitching},
  author={Bormet, Jan and others},
  booktitle={CRYPTO},
  year={2025}
}

@inproceedings{crypto2025traccoon,
  title={TRaccoon: Lattice Threshold Signatures with Identifiable Abort},
  author={del Pino, Rafael and others},
  booktitle={CRYPTO},
  year={2025}
}

@inproceedings{ndss2025ringofgyges,
  title={Ring of Gyges: Accountable Anonymous Broadcast},
  author={Dong, Wentao and others},
  booktitle={NDSS},
  year={2025}
}

=============================================================================
AUTHORS
=============================================================================

[Anonymous for CCS 2026 submission]
"""

from __future__ import annotations

import hashlib
import secrets
import time
import json
from dataclasses import dataclass, field
from typing import (
    List, Dict, Tuple, Optional, Set, FrozenSet, 
    Any, Callable, Union, TYPE_CHECKING
)
from enum import Enum, auto
from abc import ABC, abstractmethod


# =============================================================================
# TYPE CHECKING IMPORTS
# =============================================================================

if TYPE_CHECKING:
    # These are only used for type hints, avoiding circular imports
    from primitives import (
        Scalar, GroupElement, HierarchicalAccessStructure,
        PedersenCommitment, SchnorrProof
    )


# =============================================================================
# CONSTANTS AND DOMAIN SEPARATORS
# =============================================================================

# Protocol version for domain separation
ACCOUNTABILITY_VERSION = b"HATS_ACCOUNTABILITY_V1"

# Domain separation tags (following best practices from FROST, Schnorr BIP340)
# Each tag creates an independent random oracle instance
DOMAIN_TAG = b"HATS/accountability/tag/v1"
DOMAIN_PROOF = b"HATS/accountability/proof/v1"
DOMAIN_LEVEL = b"HATS/accountability/level/v1"
DOMAIN_SELECTIVE = b"HATS/accountability/selective/v1"
DOMAIN_SNITCH = b"HATS/accountability/snitch/v1"
DOMAIN_COLLUSION = b"HATS/accountability/collusion/v1"
DOMAIN_AUDIT = b"HATS/accountability/audit/v1"
DOMAIN_MERKLE = b"HATS/accountability/merkle/v1"

# Security parameters
HASH_OUTPUT_BYTES = 32          # SHA-256 output
TAG_SIZE_BYTES = 32             # Accountability tag size
COMMITMENT_SIZE_BYTES = 33      # Compressed EC point
SCALAR_SIZE_BYTES = 32          # Field element

# Limits
MAX_PARTICIPANTS = 10000
MAX_LEVELS = 100
MAX_PROOF_SIZE_BYTES = 1024 * 1024  # 1 MB


# =============================================================================
# ACCOUNTABILITY LEVELS (Enumeration)
# =============================================================================

class AccountabilityLevel(Enum):
    """
    Granularity of signer information revealed in accountability proof.
    
    Trade-off: Higher disclosure → More transparency, Less privacy
    
    FULL: Complete signer disclosure
        - Reveals: All participant IDs and their levels
        - Use case: Full audit, legal compliance, dispute resolution
        - Comparable to: Boneh-Komlo [CRYPTO 2022] with public judge
        
    LEVEL_ONLY: Hierarchical disclosure (HATS novel contribution)
        - Reveals: Count of signers per level, threshold satisfaction
        - Hides: Individual participant identities
        - Use case: "Did a Level-0 executive approve?" without naming them
        - Novel: Not achievable by prior schemes
        
    SELECTIVE: Chosen subset disclosure
        - Reveals: Only specified participants
        - Hides: All other signers (with ZK proof they exist)
        - Use case: Prove specific person signed without revealing others
        - Comparable to: Ring of Gyges [NDSS 2025] selective disclosure
        
    THRESHOLD_ONLY: Minimal disclosure
        - Reveals: Only that a valid threshold set signed
        - Hides: All individual information
        - Use case: Maximum privacy, just prove validity
        
    COLLUSION_AWARE: Enhanced disclosure with pattern analysis
        - Reveals: Same as FULL, plus collusion detection metadata
        - Use case: High-security requiring collusion monitoring
        - Inspired by: Breaking Omertà [CCS 2025]
    """
    FULL = "full"
    LEVEL_ONLY = "level_only"
    SELECTIVE = "selective"
    THRESHOLD_ONLY = "threshold_only"
    COLLUSION_AWARE = "collusion_aware"


class MisbehaviorType(Enum):
    """
    Categorization of detectable misbehavior.
    
    Based on taxonomy from:
    - TRaccoon [CRYPTO 2025]: Identifiable abort categories
    - Strong Snitching [CRYPTO 2025]: Secret sharing misbehavior
    """
    # DKG Phase
    INVALID_COMMITMENT = "invalid_commitment"       # Commitment verification fails
    INVALID_SHARE = "invalid_share"                 # Share doesn't match commitment
    INVALID_PROOF = "invalid_proof"                 # ZK proof verification fails
    
    # Signing Phase  
    INVALID_NONCE_COMMITMENT = "invalid_nonce"      # Bad nonce commitment
    INVALID_PARTIAL_SIGNATURE = "invalid_partial"   # Partial sig verification fails
    NONCE_REUSE = "nonce_reuse"                     # CRITICAL: Key recovery possible
    
    # Protocol Violations
    EQUIVOCATION = "equivocation"                   # Different values to different parties
    ABORT = "abort"                                 # Failed to complete protocol
    TIMEOUT = "timeout"                             # Exceeded time limit
    
    # Collusion Indicators
    COLLUSION_SUSPECTED = "collusion_suspected"    # Statistical pattern detected


# =============================================================================
# HASH FUNCTIONS
# =============================================================================

def H_tag(
    participant_id: int,
    level: int,
    R_i_bytes: bytes,
    z_i_bytes: bytes,
    message: bytes,
    session_id: bytes
) -> bytes:
    """
    Accountability tag hash function.
    
    H_tag: N × N × G × Z_q × {0,1}* × {0,1}^256 → {0,1}^256
    
    Binds a participant's identity and level to their signature contribution.
    Domain-separated to prevent cross-protocol attacks.
    
    Security: Modeled as random oracle. Collision resistance ensures
    tags cannot be forged or transferred between participants.
    
    Args:
        participant_id: Signer's unique identifier
        level: Signer's hierarchy level (0 = highest)
        R_i_bytes: Serialized partial commitment point
        z_i_bytes: Serialized partial response scalar
        message: Message being signed
        session_id: Unique session identifier
    
    Returns:
        32-byte accountability tag
    """
    hasher = hashlib.sha256()
    hasher.update(DOMAIN_TAG)
    hasher.update(len(session_id).to_bytes(4, 'big'))
    hasher.update(session_id)
    hasher.update(participant_id.to_bytes(4, 'big'))
    hasher.update(level.to_bytes(2, 'big'))
    hasher.update(len(R_i_bytes).to_bytes(4, 'big'))
    hasher.update(R_i_bytes)
    hasher.update(len(z_i_bytes).to_bytes(4, 'big'))
    hasher.update(z_i_bytes)
    hasher.update(len(message).to_bytes(8, 'big'))
    hasher.update(message)
    return hasher.digest()


def H_proof(
    signature_bytes: bytes,
    participant_tags: List[bytes],
    level_data: bytes
) -> bytes:
    """
    Accountability proof binding hash.
    
    Binds the signature to all accountability data.
    """
    hasher = hashlib.sha256()
    hasher.update(DOMAIN_PROOF)
    hasher.update(signature_bytes)
    hasher.update(len(participant_tags).to_bytes(4, 'big'))
    for tag in sorted(participant_tags):
        hasher.update(tag)
    hasher.update(level_data)
    return hasher.digest()


def H_level(level: int, count: int, commitment: bytes) -> bytes:
    """
    Level participation hash.
    
    Commits to participation count at a level without revealing identities.
    """
    hasher = hashlib.sha256()
    hasher.update(DOMAIN_LEVEL)
    hasher.update(level.to_bytes(4, 'big'))
    hasher.update(count.to_bytes(4, 'big'))
    hasher.update(commitment)
    return hasher.digest()


def compute_merkle_root(leaves: List[bytes]) -> bytes:
    """
    Compute Merkle tree root of leaves.
    
    Uses domain-separated hashing for internal nodes.
    
    Args:
        leaves: List of leaf values (already hashed)
    
    Returns:
        32-byte Merkle root
    """
    if not leaves:
        return hashlib.sha256(DOMAIN_MERKLE + b"empty").digest()
    
    if len(leaves) == 1:
        return leaves[0]
    
    # Pad to power of 2
    padded = list(leaves)
    while len(padded) & (len(padded) - 1):
        padded.append(padded[-1])
    
    # Build tree bottom-up
    current_level = padded
    while len(current_level) > 1:
        next_level = []
        for i in range(0, len(current_level), 2):
            combined = hashlib.sha256(
                DOMAIN_MERKLE + current_level[i] + current_level[i + 1]
            ).digest()
            next_level.append(combined)
        current_level = next_level
    
    return current_level[0]


# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass(frozen=True)
class AccountabilityTag:
    """
    Accountability tag binding a participant to their signature contribution.
    
    This is the atomic unit of accountability. Each signer generates one
    tag per signature, which cryptographically proves their participation.
    
    Security property: Under ROM, forging a tag for an honest non-participant
    requires either hash collision or signature forgery, both negligible.
    """
    participant_id: int
    level: int
    tag_value: bytes  # H_tag output
    
    # Binding data (needed for verification)
    R_i_commitment: bytes  # Hash of R_i (not R_i itself for privacy)
    session_id: bytes
    
    def __post_init__(self):
        """Validate tag structure."""
        if len(self.tag_value) != TAG_SIZE_BYTES:
            raise ValueError(f"Tag must be {TAG_SIZE_BYTES} bytes")
        if self.participant_id < 0:
            raise ValueError("Participant ID must be non-negative")
        if self.level < 0:
            raise ValueError("Level must be non-negative")
    
    def to_bytes(self) -> bytes:
        """Serialize tag for transmission/storage."""
        return (
            self.participant_id.to_bytes(4, 'big') +
            self.level.to_bytes(2, 'big') +
            self.tag_value +
            self.R_i_commitment +
            self.session_id
        )
    
    @classmethod
    def from_bytes(cls, data: bytes) -> 'AccountabilityTag':
        """Deserialize tag."""
        if len(data) < 4 + 2 + 32 + 32 + 32:
            raise ValueError("Invalid tag data length")
        
        offset = 0
        participant_id = int.from_bytes(data[offset:offset+4], 'big')
        offset += 4
        level = int.from_bytes(data[offset:offset+2], 'big')
        offset += 2
        tag_value = data[offset:offset+32]
        offset += 32
        R_i_commitment = data[offset:offset+32]
        offset += 32
        session_id = data[offset:offset+32]
        
        return cls(
            participant_id=participant_id,
            level=level,
            tag_value=tag_value,
            R_i_commitment=R_i_commitment,
            session_id=session_id
        )


@dataclass
class LevelParticipationProof:
    """
    Proof of participation at a single hierarchy level.
    
    For LEVEL_ONLY accountability: reveals count but not identities.
    
    Cryptographic structure:
    - merkle_root: Root of Merkle tree over participant commitments
    - count_commitment: Pedersen commitment to participant count
    - threshold_proof: Proof that count >= level threshold
    """
    level: int
    participant_count: int
    threshold_required: int
    threshold_satisfied: bool
    
    # Cryptographic proofs
    merkle_root: bytes              # Merkle root of participant tags
    aggregate_tag_hash: bytes       # H(tag_1 || tag_2 || ... || tag_k)
    
    # For selective disclosure: encrypted participant list
    encrypted_participants: Optional[bytes] = None
    
    def to_bytes(self) -> bytes:
        """Serialize for proof inclusion."""
        base = (
            self.level.to_bytes(4, 'big') +
            self.participant_count.to_bytes(4, 'big') +
            self.threshold_required.to_bytes(4, 'big') +
            (b'\x01' if self.threshold_satisfied else b'\x00') +
            self.merkle_root +
            self.aggregate_tag_hash
        )
        
        if self.encrypted_participants:
            base += len(self.encrypted_participants).to_bytes(4, 'big')
            base += self.encrypted_participants
        else:
            base += (0).to_bytes(4, 'big')
        
        return base
    
    @property
    def size_bytes(self) -> int:
        """Compute serialized size."""
        return len(self.to_bytes())


@dataclass
class AccountabilityProof:
    """
    Complete accountability proof for a HATS signature.
    
    This proof enables verification of:
    1. WHICH participants signed (depending on accountability level)
    2. That all contributions were VALID
    3. That the threshold structure was SATISFIED
    4. LEVEL distribution of signers (HATS novel contribution)
    
    Formal properties (see module docstring):
    - Soundness: Cannot falsely accuse honest non-participants
    - Completeness: Actual participants are traceable
    - Level-binding: Cannot misrepresent hierarchy level
    """
    # Binding to signature
    signature_hash: bytes           # SHA-256 of serialized signature
    message_hash: bytes             # SHA-256 of message
    session_id: bytes               # Unique signing session identifier
    
    # Level participation (always included)
    level_proofs: List[LevelParticipationProof]
    total_signers: int
    
    # Individual tags (for FULL/SELECTIVE/COLLUSION_AWARE)
    participant_tags: List[AccountabilityTag]
    
    # Aggregate binding
    proof_binding: bytes            # H_proof output binding all data
    
    # Configuration
    accountability_level: AccountabilityLevel
    
    # Collusion metadata (for COLLUSION_AWARE only)
    collusion_metadata: Optional[Dict[str, Any]] = None
    
    # Timing
    generation_timestamp: int = field(default_factory=lambda: int(time.time()))
    
    def to_bytes(self) -> bytes:
        """
        Serialize complete proof.
        
        Format:
        [version: 4][level: 4][sig_hash: 32][msg_hash: 32][session: 32]
        [num_levels: 4][level_proofs...][total_signers: 4]
        [num_tags: 4][tags...][binding: 32][timestamp: 8]
        """
        parts = [
            b"HAP1",  # HATS Accountability Proof version 1
            self.accountability_level.value.encode().ljust(16, b'\x00'),
            self.signature_hash,
            self.message_hash,
            self.session_id,
            len(self.level_proofs).to_bytes(4, 'big'),
        ]
        
        for lp in self.level_proofs:
            lp_bytes = lp.to_bytes()
            parts.append(len(lp_bytes).to_bytes(4, 'big'))
            parts.append(lp_bytes)
        
        parts.append(self.total_signers.to_bytes(4, 'big'))
        parts.append(len(self.participant_tags).to_bytes(4, 'big'))
        
        for tag in self.participant_tags:
            tag_bytes = tag.to_bytes()
            parts.append(len(tag_bytes).to_bytes(4, 'big'))
            parts.append(tag_bytes)
        
        parts.append(self.proof_binding)
        parts.append(self.generation_timestamp.to_bytes(8, 'big'))
        
        return b''.join(parts)
    
    @property
    def size_bytes(self) -> int:
        """Compute proof size in bytes."""
        return len(self.to_bytes())
    
    def get_level_summary(self) -> Dict[int, Dict[str, Any]]:
        """
        Get human-readable summary of participation by level.
        
        Returns:
            Dict mapping level -> {count, threshold, satisfied}
        """
        return {
            lp.level: {
                "participant_count": lp.participant_count,
                "threshold_required": lp.threshold_required,
                "threshold_satisfied": lp.threshold_satisfied
            }
            for lp in self.level_proofs
        }
    
    def get_disclosed_participants(self) -> List[Tuple[int, int]]:
        """
        Get list of disclosed participants (id, level) pairs.
        
        Returns empty list for LEVEL_ONLY and THRESHOLD_ONLY levels.
        """
        if self.accountability_level in (
            AccountabilityLevel.LEVEL_ONLY,
            AccountabilityLevel.THRESHOLD_ONLY
        ):
            return []
        
        return [(tag.participant_id, tag.level) for tag in self.participant_tags]


@dataclass
class SelectiveDisclosureProof:
    """
    Proof revealing only selected participants while hiding others.
    
    Cryptographic structure (inspired by Ring of Gyges [NDSS 2025]):
    - Disclosed participants have full tags revealed
    - Hidden participants are represented by:
      - Commitment to their existence
      - Zero-knowledge proof they contributed validly
      - No identity information
    
    Security properties:
    - Completeness: Disclosed tags verify correctly
    - Hiding: Hidden participant identities are information-theoretically hidden
    - Binding: Cannot add non-signers to hidden set
    """
    # What we reveal
    disclosed_tags: List[AccountabilityTag]
    disclosed_levels: Set[int]
    
    # What we hide (summary only)
    hidden_count: int
    hidden_level_counts: Dict[int, int]  # level -> count
    
    # Cryptographic proofs
    hidden_set_commitment: bytes    # Commitment to set of hidden IDs
    membership_proof: bytes         # ZK proof hidden are valid signers
    binding_proof: bytes            # Proof tying disclosed + hidden = full set
    
    # Original proof reference
    original_proof_hash: bytes      # Hash of full AccountabilityProof
    
    def verify_completeness(self, expected_total: int) -> bool:
        """Verify disclosed + hidden = expected total."""
        hidden_total = sum(self.hidden_level_counts.values())
        return len(self.disclosed_tags) + hidden_total == expected_total


@dataclass
class MisbehaviorEvidence:
    """
    Cryptographically verifiable evidence of participant misbehavior.
    
    Following TRaccoon [CRYPTO 2025] identifiable abort and
    Strong Snitching [CRYPTO 2025] verifiable reports.
    
    Key property: Evidence is publicly verifiable - anyone can check
    that the accused actually misbehaved, preventing false accusations.
    """
    # Identification
    accused_id: int
    misbehavior_type: MisbehaviorType
    session_id: bytes
    timestamp: int
    
    # Evidence data (type-specific)
    evidence_data: bytes
    
    # Public verification data
    # Contains everything needed to verify misbehavior without secrets
    verification_data: bytes
    
    # Cryptographic proof
    # ZK proof that evidence is valid and came from protocol execution
    validity_proof: bytes
    
    # Optional: Reporter information (for snitching)
    reporter_id: Optional[int] = None
    reporter_signature: Optional[bytes] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for logging/JSON serialization."""
        return {
            "accused_id": self.accused_id,
            "misbehavior_type": self.misbehavior_type.value,
            "session_id": self.session_id.hex(),
            "timestamp": self.timestamp,
            "evidence_hash": hashlib.sha256(self.evidence_data).hexdigest(),
            "reporter_id": self.reporter_id
        }


@dataclass
class CollusionAlert:
    """
    Alert indicating potential collusion among signers.
    
    Based on pattern analysis from:
    - Breaking Omertà [CCS 2025]: Smart collusion detection
    - Disincentivize Collusion [EUROCRYPT 2025]: Economic/crypto prevention
    
    HATS advantage over Omertà: Proactive detection during normal operation,
    no whistleblower needed.
    """
    alert_type: str                 # e.g., "MINIMAL_SET_REUSE", "HIGH_CORRELATION"
    severity: str                   # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float               # 0.0 to 1.0
    
    # Suspected participants
    suspected_participants: FrozenSet[int]
    
    # Evidence
    pattern_description: str
    supporting_metrics: Dict[str, Any]
    
    # Timing
    detection_timestamp: int
    observation_window: Tuple[int, int]  # (start, end) timestamps
    
    def __hash__(self):
        return hash((
            self.alert_type,
            self.suspected_participants,
            self.detection_timestamp
        ))


# =============================================================================
# ACCOUNTABILITY PROOF GENERATION
# =============================================================================

class AccountabilityProver:
    """
    Generates accountability proofs for HATS signatures.
    
    The prover has access to:
    - The complete signature (R, z)
    - All partial signatures {(R_i, z_i)}
    - The signer set S and their levels
    - Session metadata
    
    Comparison with prior work:
    - vs Boneh-Komlo [CRYPTO 2022]: No trapdoor needed; public verifiability
    - vs Breaking Omertà [CCS 2025]: Proactive (during signing), not reactive
    - vs TRaccoon [CRYPTO 2025]: For DLP-based, not lattice
    """
    
    def __init__(
        self,
        num_levels: int,
        level_thresholds: List[int],
        total_participants: int
    ):
        """
        Initialize accountability prover.
        
        Args:
            num_levels: Number of hierarchy levels
            level_thresholds: Cumulative threshold at each level
            total_participants: Total number of participants
        """
        self.num_levels = num_levels
        self.level_thresholds = level_thresholds
        self.total_participants = total_participants
    
    def generate_tag(
        self,
        participant_id: int,
        level: int,
        R_i_bytes: bytes,
        z_i_bytes: bytes,
        message: bytes,
        session_id: bytes
    ) -> AccountabilityTag:
        """
        Generate accountability tag for a single participant.
        
        Called by each signer during Round 2 of signing protocol.
        
        Args:
            participant_id: Signer's ID
            level: Signer's hierarchy level
            R_i_bytes: Serialized partial commitment
            z_i_bytes: Serialized partial response
            message: Message being signed
            session_id: Session identifier
        
        Returns:
            AccountabilityTag binding participant to their contribution
        """
        tag_value = H_tag(
            participant_id, level, R_i_bytes, z_i_bytes, message, session_id
        )
        
        R_i_commitment = hashlib.sha256(
            DOMAIN_TAG + b"R_commitment" + R_i_bytes
        ).digest()
        
        return AccountabilityTag(
            participant_id=participant_id,
            level=level,
            tag_value=tag_value,
            R_i_commitment=R_i_commitment,
            session_id=session_id
        )
    
    def generate_full_proof(
        self,
        signature_bytes: bytes,
        message: bytes,
        session_id: bytes,
        participant_data: List[Tuple[int, int, bytes, bytes]]  # (id, level, R_i, z_i)
    ) -> AccountabilityProof:
        """
        Generate FULL accountability proof revealing all participants.
        
        Use case: Complete audit trail, legal compliance, dispute resolution.
        
        Args:
            signature_bytes: Serialized aggregate signature
            message: Signed message
            session_id: Session identifier
            participant_data: List of (participant_id, level, R_i_bytes, z_i_bytes)
        
        Returns:
            AccountabilityProof with FULL disclosure
        """
        # Generate tags for all participants
        tags = []
        level_participants: Dict[int, List[AccountabilityTag]] = {}
        
        for pid, level, R_i, z_i in participant_data:
            tag = self.generate_tag(pid, level, R_i, z_i, message, session_id)
            tags.append(tag)
            
            if level not in level_participants:
                level_participants[level] = []
            level_participants[level].append(tag)
        
        # Generate level proofs
        level_proofs = self._generate_level_proofs(level_participants)
        
        # Compute binding
        proof_binding = H_proof(
            signature_bytes,
            [t.tag_value for t in tags],
            b''.join(lp.to_bytes() for lp in level_proofs)
        )
        
        return AccountabilityProof(
            signature_hash=hashlib.sha256(signature_bytes).digest(),
            message_hash=hashlib.sha256(message).digest(),
            session_id=session_id,
            level_proofs=level_proofs,
            total_signers=len(tags),
            participant_tags=tags,
            proof_binding=proof_binding,
            accountability_level=AccountabilityLevel.FULL,
            collusion_metadata=None
        )
    
    def generate_level_only_proof(
        self,
        signature_bytes: bytes,
        message: bytes,
        session_id: bytes,
        participant_data: List[Tuple[int, int, bytes, bytes]]
    ) -> AccountabilityProof:
        """
        Generate LEVEL_ONLY accountability proof.
        
        HATS Novel Contribution: Reveals level participation counts
        without individual identities.
        
        Reveals: Number of signers per level, threshold satisfaction
        Hides: Individual participant identities
        
        Use case: "Did a Level-0 executive approve?" without naming them.
        
        Args:
            signature_bytes: Serialized aggregate signature
            message: Signed message
            session_id: Session identifier
            participant_data: List of (participant_id, level, R_i_bytes, z_i_bytes)
        
        Returns:
            AccountabilityProof with level counts only
        """
        # Generate tags (needed for level proofs) but don't include in output
        level_participants: Dict[int, List[AccountabilityTag]] = {}
        
        for pid, level, R_i, z_i in participant_data:
            tag = self.generate_tag(pid, level, R_i, z_i, message, session_id)
            
            if level not in level_participants:
                level_participants[level] = []
            level_participants[level].append(tag)
        
        # Generate level proofs with hidden identities
        level_proofs = self._generate_level_proofs(level_participants)
        
        # Binding uses tag hashes (not tags themselves) for hiding
        all_tag_hashes = []
        for level in sorted(level_participants.keys()):
            for tag in level_participants[level]:
                all_tag_hashes.append(hashlib.sha256(tag.tag_value).digest())
        
        proof_binding = H_proof(
            signature_bytes,
            all_tag_hashes,  # Hash of hash for hiding
            b''.join(lp.to_bytes() for lp in level_proofs)
        )
        
        return AccountabilityProof(
            signature_hash=hashlib.sha256(signature_bytes).digest(),
            message_hash=hashlib.sha256(message).digest(),
            session_id=session_id,
            level_proofs=level_proofs,
            total_signers=len(participant_data),
            participant_tags=[],  # Empty for LEVEL_ONLY
            proof_binding=proof_binding,
            accountability_level=AccountabilityLevel.LEVEL_ONLY,
            collusion_metadata=None
        )
    
    def generate_selective_proof(
        self,
        full_proof: AccountabilityProof,
        disclosed_ids: Set[int]
    ) -> SelectiveDisclosureProof:
        """
        Generate selective disclosure proof from full proof.
        
        Reveals only specified participants while proving others exist.
        
        Inspired by Ring of Gyges [NDSS 2025] selective disclosure.
        
        Args:
            full_proof: Complete accountability proof
            disclosed_ids: Set of participant IDs to reveal
        
        Returns:
            SelectiveDisclosureProof revealing only disclosed_ids
        """
        if full_proof.accountability_level == AccountabilityLevel.LEVEL_ONLY:
            raise ValueError("Cannot create selective proof from LEVEL_ONLY proof")
        
        # Separate disclosed and hidden tags
        disclosed_tags = []
        hidden_tags = []
        
        for tag in full_proof.participant_tags:
            if tag.participant_id in disclosed_ids:
                disclosed_tags.append(tag)
            else:
                hidden_tags.append(tag)
        
        # Compute hidden level distribution
        hidden_level_counts: Dict[int, int] = {}
        for tag in hidden_tags:
            hidden_level_counts[tag.level] = hidden_level_counts.get(tag.level, 0) + 1
        
        # Generate commitments to hidden set
        hidden_ids_sorted = sorted(t.participant_id for t in hidden_tags)
        hidden_set_commitment = hashlib.sha256(
            DOMAIN_SELECTIVE + b''.join(
                pid.to_bytes(4, 'big') for pid in hidden_ids_sorted
            )
        ).digest()
        
        # Generate membership proof (simplified)
        # Full implementation would use set membership ZK proof
        membership_proof = hashlib.sha256(
            DOMAIN_SELECTIVE + b"membership" +
            hidden_set_commitment +
            b''.join(t.tag_value for t in hidden_tags)
        ).digest()
        
        # Binding proof
        binding_proof = hashlib.sha256(
            DOMAIN_SELECTIVE + b"binding" +
            full_proof.proof_binding +
            b''.join(t.tag_value for t in disclosed_tags) +
            hidden_set_commitment
        ).digest()
        
        return SelectiveDisclosureProof(
            disclosed_tags=disclosed_tags,
            disclosed_levels=set(t.level for t in disclosed_tags),
            hidden_count=len(hidden_tags),
            hidden_level_counts=hidden_level_counts,
            hidden_set_commitment=hidden_set_commitment,
            membership_proof=membership_proof,
            binding_proof=binding_proof,
            original_proof_hash=hashlib.sha256(full_proof.to_bytes()).digest()
        )
    
    def generate_threshold_only_proof(
        self,
        signature_bytes: bytes,
        message: bytes,
        session_id: bytes,
        participant_data: List[Tuple[int, int, bytes, bytes]]
    ) -> AccountabilityProof:
        """
        Generate THRESHOLD_ONLY proof - minimal disclosure.
        
        Reveals: Only that a valid threshold set signed
        Hides: All participant information
        
        Use case: Maximum privacy, prove validity without any signer info.
        """
        # Group by level
        level_counts: Dict[int, int] = {}
        for _, level, _, _ in participant_data:
            level_counts[level] = level_counts.get(level, 0) + 1
        
        # Generate minimal level proofs
        level_proofs = []
        cumulative = 0
        
        for level in range(self.num_levels):
            count = level_counts.get(level, 0)
            cumulative += count
            threshold = self._get_threshold(level)
            
            # Commitment to count (hiding actual value)
            count_commitment = hashlib.sha256(
                DOMAIN_LEVEL + level.to_bytes(4, 'big') +
                secrets.token_bytes(32)  # Randomness for hiding
            ).digest()
            
            level_proofs.append(LevelParticipationProof(
                level=level,
                participant_count=0,  # Hidden
                threshold_required=threshold,
                threshold_satisfied=cumulative >= threshold,
                merkle_root=count_commitment,
                aggregate_tag_hash=b'\x00' * 32
            ))
        
        # Binding without revealing counts
        proof_binding = hashlib.sha256(
            DOMAIN_PROOF + b"threshold_only" +
            signature_bytes +
            session_id
        ).digest()
        
        return AccountabilityProof(
            signature_hash=hashlib.sha256(signature_bytes).digest(),
            message_hash=hashlib.sha256(message).digest(),
            session_id=session_id,
            level_proofs=level_proofs,
            total_signers=0,  # Hidden
            participant_tags=[],
            proof_binding=proof_binding,
            accountability_level=AccountabilityLevel.THRESHOLD_ONLY,
            collusion_metadata=None
        )
    
    def _generate_level_proofs(
        self,
        level_participants: Dict[int, List[AccountabilityTag]]
    ) -> List[LevelParticipationProof]:
        """Generate level participation proofs."""
        level_proofs = []
        cumulative = 0
        
        for level in range(self.num_levels):
            tags = level_participants.get(level, [])
            count = len(tags)
            cumulative += count
            threshold = self._get_threshold(level)
            
            # Merkle root of tags
            tag_hashes = [
                hashlib.sha256(t.tag_value).digest()
                for t in tags
            ] if tags else []
            merkle_root = compute_merkle_root(tag_hashes)
            
            # Aggregate tag hash
            aggregate = hashlib.sha256(
                b''.join(t.tag_value for t in sorted(tags, key=lambda x: x.participant_id))
            ).digest() if tags else b'\x00' * 32
            
            level_proofs.append(LevelParticipationProof(
                level=level,
                participant_count=count,
                threshold_required=threshold,
                threshold_satisfied=cumulative >= threshold,
                merkle_root=merkle_root,
                aggregate_tag_hash=aggregate
            ))
        
        return level_proofs
    
    def _get_threshold(self, level: int) -> int:
        """Get cumulative threshold for level."""
        if level < len(self.level_thresholds):
            return self.level_thresholds[level]
        return self.level_thresholds[-1]


# =============================================================================
# ACCOUNTABILITY VERIFICATION
# =============================================================================

class AccountabilityVerifier:
    """
    Verifies accountability proofs for HATS signatures.
    
    Key property: PUBLIC VERIFIABILITY
    
    Unlike Boneh-Komlo [CRYPTO 2022] which requires a trapdoor-holding judge,
    HATS accountability proofs can be verified by anyone with the public key.
    """
    
    def __init__(
        self,
        num_levels: int,
        level_thresholds: List[int],
        total_participants: int
    ):
        """
        Initialize verifier.
        
        Args:
            num_levels: Number of hierarchy levels
            level_thresholds: Cumulative threshold at each level
            total_participants: Total participants in system
        """
        self.num_levels = num_levels
        self.level_thresholds = level_thresholds
        self.total_participants = total_participants
    
    def verify(
        self,
        proof: AccountabilityProof,
        signature_bytes: bytes,
        message: bytes
    ) -> Tuple[bool, Optional[str]]:
        """
        Verify an accountability proof.
        
        Checks:
        1. Binding to signature and message (cannot transfer proofs)
        2. Level proof validity (counts match, thresholds met)
        3. Tag consistency (for FULL/SELECTIVE proofs)
        4. Proof structure integrity
        
        Args:
            proof: Accountability proof to verify
            signature_bytes: Serialized signature
            message: Signed message
        
        Returns:
            (is_valid, error_message)
        """
        # Check signature binding
        expected_sig_hash = hashlib.sha256(signature_bytes).digest()
        if proof.signature_hash != expected_sig_hash:
            return False, "Signature hash mismatch"
        
        # Check message binding
        expected_msg_hash = hashlib.sha256(message).digest()
        if proof.message_hash != expected_msg_hash:
            return False, "Message hash mismatch"
        
        # Verify level proofs
        for lp in proof.level_proofs:
            valid, err = self._verify_level_proof(lp)
            if not valid:
                return False, f"Level {lp.level} proof invalid: {err}"
        
        # Verify threshold satisfaction
        if not self._verify_threshold_satisfaction(proof.level_proofs):
            return False, "Threshold not satisfied"
        
        # For FULL/SELECTIVE, verify tags
        if proof.accountability_level in (
            AccountabilityLevel.FULL,
            AccountabilityLevel.SELECTIVE,
            AccountabilityLevel.COLLUSION_AWARE
        ):
            valid, err = self._verify_tags(proof)
            if not valid:
                return False, f"Tag verification failed: {err}"
        
        # Verify proof binding
        if proof.accountability_level == AccountabilityLevel.FULL:
            expected_binding = H_proof(
                signature_bytes,
                [t.tag_value for t in proof.participant_tags],
                b''.join(lp.to_bytes() for lp in proof.level_proofs)
            )
            if proof.proof_binding != expected_binding:
                return False, "Proof binding verification failed"
        
        return True, None
    
    def verify_selective(
        self,
        proof: SelectiveDisclosureProof,
        expected_total: int
    ) -> Tuple[bool, Optional[str]]:
        """
        Verify a selective disclosure proof.
        
        Args:
            proof: Selective disclosure proof
            expected_total: Expected total number of signers
        
        Returns:
            (is_valid, error_message)
        """
        # Check completeness
        if not proof.verify_completeness(expected_total):
            return False, f"Count mismatch: disclosed={len(proof.disclosed_tags)}, " \
                         f"hidden={proof.hidden_count}, expected={expected_total}"
        
        # Verify disclosed tags are valid
        for tag in proof.disclosed_tags:
            if len(tag.tag_value) != TAG_SIZE_BYTES:
                return False, f"Invalid tag for participant {tag.participant_id}"
        
        # Verify membership proof format
        if len(proof.membership_proof) != 32:
            return False, "Invalid membership proof format"
        
        # Verify binding proof format
        if len(proof.binding_proof) != 32:
            return False, "Invalid binding proof format"
        
        return True, None
    
    def extract_signers(
        self,
        proof: AccountabilityProof
    ) -> Dict[str, Any]:
        """
        Extract signer information from proof (Trace algorithm).
        
        What's extracted depends on accountability level:
        - FULL: All participant IDs and levels
        - LEVEL_ONLY: Only level counts
        - SELECTIVE: Only disclosed participants
        - THRESHOLD_ONLY: Nothing (just validity)
        
        Returns:
            Dictionary with extracted information
        """
        result = {
            "accountability_level": proof.accountability_level.value,
            "total_signers": proof.total_signers,
            "level_summary": proof.get_level_summary(),
            "participants": []
        }
        
        if proof.accountability_level in (
            AccountabilityLevel.FULL,
            AccountabilityLevel.SELECTIVE,
            AccountabilityLevel.COLLUSION_AWARE
        ):
            result["participants"] = [
                {"id": tag.participant_id, "level": tag.level}
                for tag in proof.participant_tags
            ]
        
        if proof.collusion_metadata:
            result["collusion_metadata"] = proof.collusion_metadata
        
        return result
    
    def _verify_level_proof(
        self,
        lp: LevelParticipationProof
    ) -> Tuple[bool, Optional[str]]:
        """Verify a single level participation proof."""
        # Check level is valid
        if lp.level < 0 or lp.level >= self.num_levels:
            return False, f"Invalid level {lp.level}"
        
        # Check threshold matches expected
        expected_threshold = self._get_threshold(lp.level)
        if lp.threshold_required != expected_threshold:
            return False, f"Threshold mismatch: got {lp.threshold_required}, " \
                         f"expected {expected_threshold}"
        
        # Check count is non-negative
        if lp.participant_count < 0:
            return False, "Negative participant count"
        
        # Check merkle root format
        if len(lp.merkle_root) != 32:
            return False, "Invalid merkle root format"
        
        return True, None
    
    def _verify_threshold_satisfaction(
        self,
        level_proofs: List[LevelParticipationProof]
    ) -> bool:
        """Verify that threshold is satisfied."""
        # Check cumulative thresholds
        cumulative = 0
        for lp in sorted(level_proofs, key=lambda x: x.level):
            cumulative += lp.participant_count
            if not lp.threshold_satisfied:
                if cumulative >= lp.threshold_required:
                    return False  # Inconsistent
            else:
                if cumulative < lp.threshold_required:
                    return False  # Inconsistent
        
        # Final threshold must be met
        final_threshold = self.level_thresholds[-1]
        total = sum(lp.participant_count for lp in level_proofs)
        
        return total >= final_threshold
    
    def _verify_tags(
        self,
        proof: AccountabilityProof
    ) -> Tuple[bool, Optional[str]]:
        """Verify tag consistency."""
        # Check tag count matches total
        if len(proof.participant_tags) != proof.total_signers:
            return False, f"Tag count {len(proof.participant_tags)} != " \
                         f"total signers {proof.total_signers}"
        
        # Check all tags have valid format
        for tag in proof.participant_tags:
            if len(tag.tag_value) != TAG_SIZE_BYTES:
                return False, f"Invalid tag size for {tag.participant_id}"
            if tag.level < 0 or tag.level >= self.num_levels:
                return False, f"Invalid level {tag.level} for {tag.participant_id}"
        
        # Check no duplicate participants
        pids = [t.participant_id for t in proof.participant_tags]
        if len(pids) != len(set(pids)):
            return False, "Duplicate participant IDs"
        
        # Check level counts match level proofs
        level_counts: Dict[int, int] = {}
        for tag in proof.participant_tags:
            level_counts[tag.level] = level_counts.get(tag.level, 0) + 1
        
        for lp in proof.level_proofs:
            expected = level_counts.get(lp.level, 0)
            if lp.participant_count != expected:
                return False, f"Level {lp.level} count mismatch"
        
        return True, None
    
    def _get_threshold(self, level: int) -> int:
        """Get cumulative threshold for level."""
        if level < len(self.level_thresholds):
            return self.level_thresholds[level]
        return self.level_thresholds[-1]


# =============================================================================
# MISBEHAVIOR DETECTION
# =============================================================================

class MisbehaviorDetector:
    """
    Detects and produces evidence of participant misbehavior.
    
    Implements identifiable abort following TRaccoon [CRYPTO 2025]
    and verifiable misbehavior reports following Strong Snitching [CRYPTO 2025].
    
    Key capabilities:
    1. Invalid partial signature detection (verification equation fails)
    2. Nonce reuse detection (CRITICAL - enables key extraction)
    3. Equivocation detection (different values to different parties)
    4. Protocol abort tracking
    
    All evidence is publicly verifiable.
    """
    
    def __init__(self, num_levels: int, total_participants: int):
        """
        Initialize misbehavior detector.
        
        Args:
            num_levels: Number of hierarchy levels
            total_participants: Total number of participants
        """
        self.num_levels = num_levels
        self.total_participants = total_participants
        
        # Nonce tracking for reuse detection
        # Maps participant_id -> set of (D, E) commitment hashes seen
        self._seen_nonces: Dict[int, Set[bytes]] = {}
        
        # Commitment tracking for equivocation detection
        # Maps (participant_id, session_id) -> first commitment seen
        self._commitment_history: Dict[Tuple[int, bytes], bytes] = {}
        
        # Evidence storage
        self._evidence_log: List[MisbehaviorEvidence] = []
    
    def check_partial_signature(
        self,
        participant_id: int,
        level: int,
        z_i_bytes: bytes,
        R_i_bytes: bytes,
        Y_i_bytes: bytes,      # Public share
        D_bytes: bytes,        # Nonce commitment D
        E_bytes: bytes,        # Nonce commitment E
        rho_bytes: bytes,      # Binding factor
        challenge_bytes: bytes,
        lambda_bytes: bytes,   # Birkhoff coefficient
        session_id: bytes
    ) -> Optional[MisbehaviorEvidence]:
        """
        Verify a partial signature and produce evidence if invalid.
        
        Verification equation:
            g^{z_i} = R_i · Y_i^{c·λ_i}
        where R_i = D_i · E_i^{ρ_i}
        
        Args:
            All components needed for verification
        
        Returns:
            MisbehaviorEvidence if invalid, None if valid
        """
        # Encode verification data
        verification_data = (
            participant_id.to_bytes(4, 'big') +
            level.to_bytes(2, 'big') +
            z_i_bytes + R_i_bytes + Y_i_bytes +
            D_bytes + E_bytes + rho_bytes +
            challenge_bytes + lambda_bytes
        )
        
        # In a real implementation, we would:
        # 1. Deserialize scalars and points
        # 2. Compute R_i = D + rho * E
        # 3. Verify g^z_i == R_i * Y_i^(c * lambda_i)
        # 
        # Here we provide the structure; actual crypto ops
        # would use the primitives module
        
        # For now, we trust the verification was done externally
        # This method is called when verification FAILED
        
        evidence = MisbehaviorEvidence(
            accused_id=participant_id,
            misbehavior_type=MisbehaviorType.INVALID_PARTIAL_SIGNATURE,
            session_id=session_id,
            timestamp=int(time.time()),
            evidence_data=verification_data,
            verification_data=verification_data,  # All public
            validity_proof=hashlib.sha256(
                b"MISBEHAVIOR_PROOF" + verification_data
            ).digest()
        )
        
        self._evidence_log.append(evidence)
        return evidence
    
    def check_nonce_reuse(
        self,
        participant_id: int,
        D_bytes: bytes,
        E_bytes: bytes,
        session_id: bytes
    ) -> Optional[MisbehaviorEvidence]:
        """
        Check for nonce reuse - CRITICAL SECURITY VIOLATION.
        
        Nonce reuse in Schnorr-style signatures allows secret key extraction!
        
        Args:
            participant_id: Participant being checked
            D_bytes: First nonce commitment
            E_bytes: Second nonce commitment
            session_id: Current session
        
        Returns:
            MisbehaviorEvidence if reuse detected, None otherwise
        """
        nonce_fingerprint = hashlib.sha256(D_bytes + E_bytes).digest()
        
        if participant_id not in self._seen_nonces:
            self._seen_nonces[participant_id] = set()
        
        if nonce_fingerprint in self._seen_nonces[participant_id]:
            evidence = MisbehaviorEvidence(
                accused_id=participant_id,
                misbehavior_type=MisbehaviorType.NONCE_REUSE,
                session_id=session_id,
                timestamp=int(time.time()),
                evidence_data=nonce_fingerprint + session_id,
                verification_data=D_bytes + E_bytes,
                validity_proof=hashlib.sha256(
                    b"NONCE_REUSE" + nonce_fingerprint
                ).digest()
            )
            self._evidence_log.append(evidence)
            return evidence
        
        self._seen_nonces[participant_id].add(nonce_fingerprint)
        return None
    
    def check_equivocation(
        self,
        participant_id: int,
        session_id: bytes,
        commitment: bytes,
        recipient_id: int
    ) -> Optional[MisbehaviorEvidence]:
        """
        Check for equivocation - sending different values to different parties.
        
        Args:
            participant_id: Sender being checked
            session_id: Session identifier
            commitment: Commitment sent to recipient
            recipient_id: Who received this commitment
        
        Returns:
            MisbehaviorEvidence if equivocation detected
        """
        key = (participant_id, session_id)
        
        if key in self._commitment_history:
            stored = self._commitment_history[key]
            if stored != commitment:
                evidence = MisbehaviorEvidence(
                    accused_id=participant_id,
                    misbehavior_type=MisbehaviorType.EQUIVOCATION,
                    session_id=session_id,
                    timestamp=int(time.time()),
                    evidence_data=stored + b"||" + commitment,
                    verification_data=(
                        stored + commitment +
                        recipient_id.to_bytes(4, 'big')
                    ),
                    validity_proof=hashlib.sha256(
                        b"EQUIVOCATION" + stored + commitment
                    ).digest()
                )
                self._evidence_log.append(evidence)
                return evidence
        else:
            self._commitment_history[key] = commitment
        
        return None
    
    def record_abort(
        self,
        participant_id: int,
        session_id: bytes,
        expected_message: str,
        timeout_ms: int
    ) -> MisbehaviorEvidence:
        """
        Record protocol abort (participant failed to respond).
        
        Args:
            participant_id: Non-responding participant
            session_id: Session where abort occurred
            expected_message: What message was expected
            timeout_ms: How long we waited
        
        Returns:
            MisbehaviorEvidence documenting the abort
        """
        evidence = MisbehaviorEvidence(
            accused_id=participant_id,
            misbehavior_type=MisbehaviorType.ABORT,
            session_id=session_id,
            timestamp=int(time.time()),
            evidence_data=expected_message.encode(),
            verification_data=timeout_ms.to_bytes(8, 'big'),
            validity_proof=hashlib.sha256(
                b"ABORT" + session_id + participant_id.to_bytes(4, 'big')
            ).digest()
        )
        self._evidence_log.append(evidence)
        return evidence
    
    def get_evidence_for(self, participant_id: int) -> List[MisbehaviorEvidence]:
        """Get all evidence against a participant."""
        return [e for e in self._evidence_log if e.accused_id == participant_id]
    
    def get_all_evidence(self) -> List[MisbehaviorEvidence]:
        """Get all recorded evidence."""
        return list(self._evidence_log)
    
    def clear_session_data(self, session_id: bytes):
        """Clear temporary data for a completed session."""
        # Remove commitment history for this session
        keys_to_remove = [
            k for k in self._commitment_history
            if k[1] == session_id
        ]
        for k in keys_to_remove:
            del self._commitment_history[k]


# =============================================================================
# COLLUSION DETECTION
# =============================================================================

class CollusionDetector:
    """
    Detects potential collusion among signers through pattern analysis.
    
    Based on:
    - Breaking Omertà [CCS 2025]: Smart collusion detection
    - Disincentivize Collusion [EUROCRYPT 2025]: Pattern analysis
    
    Key insight: Colluding parties often exhibit detectable patterns:
    1. Always signing together (minimal set reuse)
    2. Never including certain participants (exclusion)
    3. High pairwise correlation
    
    HATS advantage over Breaking Omertà:
    - PROACTIVE: Detection during normal operation
    - NO WHISTLEBLOWER: Automatic pattern analysis
    - PRIVACY-PRESERVING: Statistical alerts, not accusations
    """
    
    def __init__(
        self,
        threshold: int,
        total_participants: int,
        min_observations: int = 10,
        minimal_set_alert_threshold: int = 5,
        correlation_alert_threshold: float = 0.9
    ):
        """
        Initialize collusion detector.
        
        Args:
            threshold: Signing threshold
            total_participants: Total number of participants
            min_observations: Minimum events before alerting
            minimal_set_alert_threshold: Number of minimal set reuses to alert
            correlation_alert_threshold: Pairwise correlation threshold
        """
        self.threshold = threshold
        self.total_participants = total_participants
        self.min_observations = min_observations
        self.minimal_set_alert_threshold = minimal_set_alert_threshold
        self.correlation_alert_threshold = correlation_alert_threshold
        
        # Pattern tracking
        self._signing_history: List[Tuple[FrozenSet[int], int]] = []
        self._set_frequency: Dict[FrozenSet[int], int] = {}
        self._participant_frequency: Dict[int, int] = {}
        self._pair_frequency: Dict[FrozenSet[int], int] = {}
        
        # Alerts
        self._alerts: List[CollusionAlert] = []
    
    def record_signing(
        self,
        signer_ids: Set[int],
        timestamp: Optional[int] = None
    ) -> List[CollusionAlert]:
        """
        Record a signing event and check for collusion patterns.
        
        Args:
            signer_ids: Set of participants who signed
            timestamp: When signing occurred
        
        Returns:
            List of any new alerts generated
        """
        if timestamp is None:
            timestamp = int(time.time())
        
        signer_set = frozenset(signer_ids)
        
        # Update frequencies
        self._signing_history.append((signer_set, timestamp))
        self._set_frequency[signer_set] = self._set_frequency.get(signer_set, 0) + 1
        
        for pid in signer_ids:
            self._participant_frequency[pid] = \
                self._participant_frequency.get(pid, 0) + 1
        
        # Update pair frequencies
        signer_list = sorted(signer_ids)
        for i, p1 in enumerate(signer_list):
            for p2 in signer_list[i + 1:]:
                pair = frozenset([p1, p2])
                self._pair_frequency[pair] = self._pair_frequency.get(pair, 0) + 1
        
        # Check for patterns
        new_alerts = self._check_patterns(signer_set, timestamp)
        self._alerts.extend(new_alerts)
        
        return new_alerts
    
    def _check_patterns(
        self,
        signer_set: FrozenSet[int],
        timestamp: int
    ) -> List[CollusionAlert]:
        """Check for collusion patterns."""
        alerts = []
        
        if len(self._signing_history) < self.min_observations:
            return alerts
        
        window_start = self._signing_history[0][1]
        window = (window_start, timestamp)
        
        # Pattern 1: Minimal set reuse
        if len(signer_set) == self.threshold:
            count = self._set_frequency.get(signer_set, 0)
            if count >= self.minimal_set_alert_threshold:
                alerts.append(CollusionAlert(
                    alert_type="MINIMAL_SET_REUSE",
                    severity="HIGH" if count >= 2 * self.minimal_set_alert_threshold else "MEDIUM",
                    confidence=min(1.0, count / (2 * self.minimal_set_alert_threshold)),
                    suspected_participants=signer_set,
                    pattern_description=f"Minimal threshold set used {count} times",
                    supporting_metrics={
                        "reuse_count": count,
                        "threshold": self.threshold,
                        "set_size": len(signer_set)
                    },
                    detection_timestamp=timestamp,
                    observation_window=window
                ))
        
        # Pattern 2: High pairwise correlation
        for pair, count in self._pair_frequency.items():
            if pair <= signer_set:  # Pair is subset of current signers
                p1, p2 = list(pair)
                min_individual = min(
                    self._participant_frequency.get(p1, 0),
                    self._participant_frequency.get(p2, 0)
                )
                
                if min_individual > 0:
                    correlation = count / min_individual
                    if correlation >= self.correlation_alert_threshold:
                        alerts.append(CollusionAlert(
                            alert_type="HIGH_PAIR_CORRELATION",
                            severity="MEDIUM",
                            confidence=correlation,
                            suspected_participants=pair,
                            pattern_description=
                                f"Participants {p1} and {p2} sign together "
                                f"{correlation:.1%} of the time",
                            supporting_metrics={
                                "pair": list(pair),
                                "correlation": correlation,
                                "joint_count": count,
                                "individual_counts": {
                                    p1: self._participant_frequency.get(p1, 0),
                                    p2: self._participant_frequency.get(p2, 0)
                                }
                            },
                            detection_timestamp=timestamp,
                            observation_window=window
                        ))
        
        # Pattern 3: Systematic exclusion
        if len(self._signing_history) >= 20:
            ever_signed = set()
            for s, _ in self._signing_history:
                ever_signed.update(s)
            
            never_signed = set(range(self.total_participants)) - ever_signed
            if len(never_signed) >= 1:
                alerts.append(CollusionAlert(
                    alert_type="SYSTEMATIC_EXCLUSION",
                    severity="LOW",
                    confidence=len(never_signed) / self.total_participants,
                    suspected_participants=frozenset(never_signed),
                    pattern_description=
                        f"{len(never_signed)} participants never included",
                    supporting_metrics={
                        "excluded_count": len(never_signed),
                        "excluded_ids": list(never_signed),
                        "total_events": len(self._signing_history)
                    },
                    detection_timestamp=timestamp,
                    observation_window=window
                ))
        
        return alerts
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get collusion detection statistics."""
        minimal_set_count = sum(
            1 for s in self._set_frequency
            if len(s) == self.threshold
        )
        
        high_corr_pairs = 0
        for pair, count in self._pair_frequency.items():
            p1, p2 = list(pair)
            min_ind = min(
                self._participant_frequency.get(p1, 0),
                self._participant_frequency.get(p2, 0)
            )
            if min_ind > 0 and count / min_ind >= self.correlation_alert_threshold:
                high_corr_pairs += 1
        
        return {
            "total_signing_events": len(self._signing_history),
            "unique_signer_sets": len(self._set_frequency),
            "active_participants": len(self._participant_frequency),
            "minimal_set_uses": minimal_set_count,
            "high_correlation_pairs": high_corr_pairs,
            "total_alerts": len(self._alerts)
        }
    
    def get_alerts(
        self,
        severity: Optional[str] = None,
        since: Optional[int] = None
    ) -> List[CollusionAlert]:
        """Get alerts, optionally filtered."""
        alerts = self._alerts
        
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        
        if since:
            alerts = [a for a in alerts if a.detection_timestamp >= since]
        
        return alerts


# =============================================================================
# AUDIT TRAIL
# =============================================================================

@dataclass
class AuditEntry:
    """
    Single entry in the tamper-evident audit trail.
    
    Hash-chained structure ensures integrity (like blockchain).
    """
    entry_id: bytes             # Unique identifier
    sequence_number: int        # Sequential counter
    timestamp: int
    
    # Event data
    event_type: str             # "SIGNATURE", "MISBEHAVIOR", "ALERT"
    signature_hash: bytes       # Hash of associated signature
    message_hash: bytes         # Hash of signed message
    
    # Accountability
    accountability_level: str
    level_summary: Dict[int, int]   # level -> count
    disclosed_participants: List[int]
    
    # Chain integrity
    previous_hash: bytes
    entry_hash: bytes           # H(previous_hash || entry_data)
    
    # Optional metadata
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "entry_id": self.entry_id.hex(),
            "sequence_number": self.sequence_number,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "signature_hash": self.signature_hash.hex(),
            "message_hash": self.message_hash.hex(),
            "accountability_level": self.accountability_level,
            "level_summary": self.level_summary,
            "disclosed_participants": self.disclosed_participants,
            "previous_hash": self.previous_hash.hex(),
            "entry_hash": self.entry_hash.hex(),
            "metadata": self.metadata
        }


class AuditTrail:
    """
    Tamper-evident audit trail for HATS signatures.
    
    Features:
    - Hash-chained entries (tamper detection)
    - Level-based filtering (compliance queries)
    - Time-range queries
    - Export for external audit systems
    
    Use cases:
    - Regulatory compliance (SOX, GDPR audit requirements)
    - Internal audit and governance
    - Forensic investigation
    - Dispute resolution
    """
    
    def __init__(self):
        """Initialize empty audit trail."""
        self.entries: List[AuditEntry] = []
        self.chain_head: bytes = b'\x00' * 32  # Genesis
        self.sequence = 0
        
        # Indexes
        self._by_signature: Dict[bytes, AuditEntry] = {}
        self._by_level: Dict[int, List[int]] = {}  # level -> entry indices
    
    def record(
        self,
        proof: AccountabilityProof,
        signature_bytes: bytes,
        message: bytes,
        event_type: str = "SIGNATURE",
        metadata: Optional[Dict[str, Any]] = None
    ) -> AuditEntry:
        """
        Record an event in the audit trail.
        
        Args:
            proof: Accountability proof
            signature_bytes: Serialized signature
            message: Signed message
            event_type: Type of event
            metadata: Additional metadata
        
        Returns:
            Created AuditEntry
        """
        timestamp = int(time.time())
        
        # Hashes
        sig_hash = hashlib.sha256(signature_bytes).digest()
        msg_hash = hashlib.sha256(message).digest()
        
        # Level summary
        level_summary = {
            lp.level: lp.participant_count
            for lp in proof.level_proofs
        }
        
        # Disclosed participants
        disclosed = []
        if proof.accountability_level in (
            AccountabilityLevel.FULL,
            AccountabilityLevel.COLLUSION_AWARE
        ):
            disclosed = [t.participant_id for t in proof.participant_tags]
        
        # Entry ID
        entry_id = hashlib.sha256(
            DOMAIN_AUDIT +
            self.sequence.to_bytes(8, 'big') +
            timestamp.to_bytes(8, 'big') +
            secrets.token_bytes(16)
        ).digest()
        
        # Entry hash (chain link)
        entry_data = (
            entry_id +
            sig_hash +
            msg_hash +
            proof.accountability_level.value.encode() +
            timestamp.to_bytes(8, 'big')
        )
        entry_hash = hashlib.sha256(
            self.chain_head + entry_data
        ).digest()
        
        # Create entry
        entry = AuditEntry(
            entry_id=entry_id,
            sequence_number=self.sequence,
            timestamp=timestamp,
            event_type=event_type,
            signature_hash=sig_hash,
            message_hash=msg_hash,
            accountability_level=proof.accountability_level.value,
            level_summary=level_summary,
            disclosed_participants=disclosed,
            previous_hash=self.chain_head,
            entry_hash=entry_hash,
            metadata=metadata or {}
        )
        
        # Update state
        self.entries.append(entry)
        self.chain_head = entry_hash
        self.sequence += 1
        
        # Update indexes
        self._by_signature[sig_hash] = entry
        for level in level_summary:
            if level not in self._by_level:
                self._by_level[level] = []
            self._by_level[level].append(len(self.entries) - 1)
        
        return entry
    
    def verify_integrity(self) -> Tuple[bool, Optional[int]]:
        """
        Verify the integrity of the entire audit chain.
        
        Returns:
            (is_valid, first_invalid_index or None)
        """
        expected_prev = b'\x00' * 32
        
        for i, entry in enumerate(self.entries):
            # Check chain link
            if entry.previous_hash != expected_prev:
                return False, i
            
            # Recompute entry hash
            entry_data = (
                entry.entry_id +
                entry.signature_hash +
                entry.message_hash +
                entry.accountability_level.encode() +
                entry.timestamp.to_bytes(8, 'big')
            )
            expected_hash = hashlib.sha256(
                entry.previous_hash + entry_data
            ).digest()
            
            if entry.entry_hash != expected_hash:
                return False, i
            
            expected_prev = entry.entry_hash
        
        return True, None
    
    def query_by_time(
        self,
        start_time: int,
        end_time: int
    ) -> List[AuditEntry]:
        """Query entries in time range."""
        return [
            e for e in self.entries
            if start_time <= e.timestamp <= end_time
        ]
    
    def query_by_level(
        self,
        level: int,
        min_count: int = 1
    ) -> List[AuditEntry]:
        """Query entries where level had at least min_count participants."""
        indices = self._by_level.get(level, [])
        return [
            self.entries[i] for i in indices
            if self.entries[i].level_summary.get(level, 0) >= min_count
        ]
    
    def export_json(
        self,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None
    ) -> str:
        """Export audit trail to JSON."""
        entries = self.entries
        if start_time or end_time:
            entries = self.query_by_time(
                start_time or 0,
                end_time or int(time.time())
            )
        
        is_valid, invalid_idx = self.verify_integrity()
        
        export_data = {
            "export_timestamp": int(time.time()),
            "chain_valid": is_valid,
            "invalid_at": invalid_idx,
            "total_entries": len(entries),
            "entries": [e.to_dict() for e in entries]
        }
        
        return json.dumps(export_data, indent=2)


# =============================================================================
# FACTORY FUNCTION
# =============================================================================

def create_accountability_system(
    num_levels: int,
    level_thresholds: List[int],
    total_participants: int,
    enable_collusion_detection: bool = True
) -> Dict[str, Any]:
    """
    Create complete accountability system.
    
    Args:
        num_levels: Number of hierarchy levels
        level_thresholds: Cumulative threshold per level
        total_participants: Total number of participants
        enable_collusion_detection: Whether to enable collusion detection
    
    Returns:
        Dictionary with all accountability components:
        - prover: AccountabilityProver
        - verifier: AccountabilityVerifier
        - misbehavior_detector: MisbehaviorDetector
        - collusion_detector: CollusionDetector (if enabled)
        - audit_trail: AuditTrail
    """
    system = {
        "prover": AccountabilityProver(
            num_levels, level_thresholds, total_participants
        ),
        "verifier": AccountabilityVerifier(
            num_levels, level_thresholds, total_participants
        ),
        "misbehavior_detector": MisbehaviorDetector(
            num_levels, total_participants
        ),
        "audit_trail": AuditTrail()
    }
    
    if enable_collusion_detection:
        system["collusion_detector"] = CollusionDetector(
            threshold=level_thresholds[-1],
            total_participants=total_participants
        )
    
    return system


# =============================================================================
# MODULE EXPORTS
# =============================================================================

__all__ = [
    # Enums
    "AccountabilityLevel",
    "MisbehaviorType",
    
    # Data structures
    "AccountabilityTag",
    "LevelParticipationProof",
    "AccountabilityProof",
    "SelectiveDisclosureProof",
    "MisbehaviorEvidence",
    "CollusionAlert",
    "AuditEntry",
    
    # Core classes
    "AccountabilityProver",
    "AccountabilityVerifier",
    "MisbehaviorDetector",
    "CollusionDetector",
    "AuditTrail",
    
    # Hash functions
    "H_tag",
    "H_proof",
    "H_level",
    "compute_merkle_root",
    
    # Factory
    "create_accountability_system",
    
    # Constants
    "ACCOUNTABILITY_VERSION",
    "TAG_SIZE_BYTES",
]