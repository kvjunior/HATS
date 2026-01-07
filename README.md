# HATS: Hierarchical Accountable Threshold Signatures

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CCS 2026](https://img.shields.io/badge/venue-CCS%202026-red.svg)](https://www.sigsac.org/ccs/CCS2026/)

> **Artifact for ACM CCS 2026 Submission**  
> *"HATS: Hierarchical Accountable Threshold Signatures"*

---

## Abstract

HATS is the first threshold Schnorr signature scheme achieving **both** hierarchical access control **and** public accountability without trusted parties. Key features:

- **Hierarchical Access Control**: Encodes organizational hierarchies (executives → managers → staff) via Birkhoff interpolation with O(1) overhead
- **Public Accountability**: Cryptographically verifiable signer identification with configurable disclosure levels
- **Efficient Two-Round Signing**: 7.5% overhead compared to FROST, with 12% accountability overhead
- **BIP-340 Compatible**: Produces standard 64-byte Schnorr signatures for blockchain deployment
- **Scalable**: Supports 500+ participants with sub-second signing

---

## Table of Contents

- [Repository Structure](#repository-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Module Documentation](#module-documentation)
- [Reproducing Paper Results](#reproducing-paper-results)
- [Test Suite](#test-suite)
- [API Reference](#api-reference)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Repository Structure

```
hats-ccs2026/
├── README.md                 # This file
├── requirements.txt          # Python dependencies
├── Dockerfile               # Reproducible environment
├── primitives.py            # Cryptographic primitives (2,091 lines)
│                            # - Elliptic curve arithmetic (secp256k1)
│                            # - Birkhoff interpolation
│                            # - Pedersen commitments
│                            # - Schnorr/DLEQ proofs
│
├── hats_protocol.py         # Main protocol (2,615 lines)
│                            # - Distributed Key Generation (DKG)
│                            # - Two-round signing protocol
│                            # - Signature verification
│
├── accountability.py        # Accountability module (2,289 lines)
│                            # - Tag generation and verification
│                            # - Configurable disclosure (4 levels)
│                            # - Misbehavior detection
│                            # - Audit trail
│
├── benchmarks.py            # Benchmarking suite (2,297 lines)
│                            # - Microbenchmarks
│                            # - Protocol benchmarks
│                            # - Baseline comparisons
│                            # - LaTeX table generation
│
├── network_simulation.py    # Network simulation (2,469 lines)
│                            # - Latency models
│                            # - Topology simulation
│                            # - Deployment scenarios
│
└── figures/                 # Generated figures for paper
```

**Total: 11,714 lines of Python**

---

## Requirements

### Software Dependencies

| Dependency | Version | Purpose |
|------------|---------|---------|
| Python | ≥ 3.8 | Runtime environment |
| fastecdsa | ≥ 2.3.0 | Elliptic curve operations |
| numpy | ≥ 1.21.0 | Matrix operations for Birkhoff |
| scipy | ≥ 1.7.0 | Statistical analysis |

### Hardware Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 2 cores | 4+ cores |
| RAM | 4 GB | 16 GB |
| Storage | 100 MB | 500 MB |

**Benchmark Reference Platform**: Intel Xeon E5-2686 v4 @ 2.3GHz, single-threaded, Ubuntu 20.04 LTS

---

## Installation

### Option 1: Docker (Recommended for Reproducibility)

```bash
# Build the container
docker build -t hats .

# Run interactive shell
docker run -it hats

# Or run benchmarks directly
docker run hats python benchmarks.py --quick
```

### Option 2: Local Installation

```bash
# Clone repository
git clone https://anonymous.4open.science/r/hats-ccs2026/
cd hats-ccs2026

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Verify installation
python -c "from hats_protocol import HATSProtocol; print('Installation successful')"
```

### Option 3: Direct pip install

```bash
pip install fastecdsa numpy scipy
```

---

## Quick Start

### Basic Example: Complete HATS Workflow

```python
from primitives import HierarchicalAccessStructure
from hats_protocol import HATSProtocol, HATSParameters

# Define organizational hierarchy
# 3 levels: 3 executives, 12 managers, 35 staff
# Thresholds: 2 execs, or 5 from levels 0-1, or 25 from all levels
access_structure = HierarchicalAccessStructure(
    num_levels=3,
    level_sizes=[3, 12, 35],        # 50 total participants
    level_thresholds=[2, 5, 25]     # Cumulative thresholds
)

# Initialize protocol
params = HATSParameters(access_structure=access_structure)
protocol = HATSProtocol(params)

# Run Distributed Key Generation
public_key, public_shares = protocol.run_dkg()
print(f"Group public key: {public_key}")

# Sign a message with authorized set
message = b"Authorize transaction #12345"
signers = [0, 1, 3, 4, 5]  # 2 executives + 3 managers = authorized

signature = protocol.sign(message, signers)
print(f"Signature: R={signature.R}, z={signature.z}")

# Verify signature (standard Schnorr - BIP-340 compatible)
is_valid = protocol.verify(message, signature)
print(f"Valid: {is_valid}")

# Trace signers (accountability)
signer_set = signature.trace()
print(f"Signers identified: {signer_set}")
```

### Example: Configurable Disclosure Levels

```python
from accountability import AccountabilityLevel, AccountabilityProver

# Level 1: Threshold-only (reveals nothing about signers)
proof_l1 = signature.get_proof(level=AccountabilityLevel.THRESHOLD_ONLY)
# Output: "Valid threshold signature"

# Level 2: Level counts (aggregate per hierarchy level)
proof_l2 = signature.get_proof(level=AccountabilityLevel.LEVEL_COUNTS)
# Output: {"level_0": 2, "level_1": 3, "level_2": 0}

# Level 3: Selective disclosure (ZK proof for subset)
proof_l3 = signature.get_proof(
    level=AccountabilityLevel.SELECTIVE,
    disclose=[0, 1]  # Reveal only executives
)

# Level 4: Full disclosure (all signers with levels)
proof_l4 = signature.get_proof(level=AccountabilityLevel.FULL)
# Output: [(0, level=0), (1, level=0), (3, level=1), (4, level=1), (5, level=1)]
```

---

## Module Documentation

### 1. `primitives.py` — Cryptographic Foundations

Implements core cryptographic building blocks over secp256k1.

#### Key Classes

| Class | Description |
|-------|-------------|
| `Scalar` | Field element in ℤ_q with constant-time operations |
| `GroupElement` | Elliptic curve point with standard operations |
| `BirkhoffInterpolation` | Polynomial interpolation with derivative constraints |
| `PolynomialCommitment` | Pedersen commitments to polynomial coefficients |
| `SchnorrProof` | Non-interactive proof of discrete log knowledge |
| `DLEQProof` | Proof of discrete log equality across bases |
| `HierarchicalAccessStructure` | Defines (L, {n_ℓ}, {t_ℓ}) structures |

#### Birkhoff Interpolation

```python
from primitives import BirkhoffInterpolation, Scalar

# Create interpolation instance for signer set
birkhoff = BirkhoffInterpolation()

# Birkhoff points: (α_i, β_i) where β_i = level
points = [(1, 0), (2, 0), (3, 1), (4, 1), (5, 1)]  # 2 level-0, 3 level-1

# Compute reconstruction coefficients
coefficients = birkhoff.compute_coefficients(points)

# Reconstruct secret: s = Σ λ_i · s_i
secret = sum(coef * share for coef, share in zip(coefficients, shares))
```

### 2. `hats_protocol.py` — Main Protocol

Implements the complete HATS protocol: DKG, signing, and verification.

#### Protocol Phases

```
┌─────────────────────────────────────────────────────────────────┐
│                    DISTRIBUTED KEY GENERATION                    │
├─────────────────────────────────────────────────────────────────┤
│  Round 1: Each P_i broadcasts Pedersen commitments + ZK proof   │
│  Round 2: Each P_i sends Birkhoff shares to all P_j privately   │
│  Finalize: Aggregate shares, compute group public key Y         │
└─────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────┐
│                      TWO-ROUND SIGNING                          │
├─────────────────────────────────────────────────────────────────┤
│  Round 1: Signers broadcast nonce commitments (D_i, E_i)        │
│  Round 2: Signers send partial signatures z_i with tags τ_i     │
│  Aggregate: Coordinator combines into σ = (R, z) and proof π    │
└─────────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────────┐
│                       VERIFICATION                              │
├─────────────────────────────────────────────────────────────────┤
│  Standard Schnorr: g^z ?= R · Y^c  where c = H(R || Y || m)     │
│  BIP-340 compatible: 64-byte signature (R, z)                   │
└─────────────────────────────────────────────────────────────────┘
```

#### Key Classes

| Class | Description |
|-------|-------------|
| `HATSParameters` | Protocol configuration |
| `HATSProtocol` | Main protocol orchestrator |
| `DKGParticipant` | Per-participant DKG state |
| `SigningParticipant` | Per-participant signing state |
| `SigningCoordinator` | Aggregates partial signatures |
| `HATSSignature` | Signature with accountability proof |

### 3. `accountability.py` — Accountability Framework

Implements the novel accountability mechanism with formal security guarantees.

#### Security Properties

| Property | Definition | Guarantee |
|----------|------------|-----------|
| **ACC-SOUND** | Honest non-participants cannot be falsely accused | Computational (DLP) |
| **ACC-COMP** | Actual signers cannot evade identification | Perfect (ε = 0) |
| **Level-Aware** | Signers attributed to correct hierarchy level | Computational (DLP) |

#### Key Classes

| Class | Description |
|-------|-------------|
| `AccountabilityTag` | Per-signer cryptographic binding |
| `AccountabilityProof` | Aggregated proof for signature |
| `AccountabilityProver` | Generates proofs during signing |
| `AccountabilityVerifier` | Verifies proofs and traces signers |
| `MisbehaviorDetector` | Identifies protocol violations |
| `CollusionDetector` | Detects suspicious signing patterns |
| `AuditTrail` | Append-only log with hash chain |

### 4. `benchmarks.py` — Performance Evaluation

Comprehensive benchmarking suite following academic best practices.

#### Methodology

- **Trials**: 100 iterations per measurement (configurable)
- **Warmup**: 10 iterations excluded from statistics
- **Statistics**: Mean, std dev, 95% CI, min/max, percentiles
- **Outliers**: IQR-based detection and optional removal

#### Benchmark Categories

| Category | Measures |
|----------|----------|
| Microbenchmarks | Scalar ops, group ops, hashing |
| DKG | Per-round timing, total time, communication |
| Signing | Round timing, aggregation, verification |
| Accountability | Tag generation, proof creation, tracing |
| Scalability | Varying n, t, L parameters |
| Baselines | FROST, Sparkle, ROAST, Glacius, FlexHi |

### 5. `network_simulation.py` — Network Modeling

Simulates realistic deployment conditions.

#### Latency Models

| Model | Distribution | Use Case |
|-------|--------------|----------|
| Constant | δ(μ) | Idealized |
| Uniform | U(a, b) | Simple variation |
| LogNormal | LN(μ, σ²) | WAN (empirically validated) |
| Pareto | Pareto(α, x_m) | Heavy-tailed |
| Bimodal | Mix of two distributions | Multi-region |

#### Deployment Scenarios

| Scenario | Latency | Description |
|----------|---------|-------------|
| Same Rack | 0.2ms | Co-located servers |
| Same DC | 1ms | Single data center |
| Same Region | 5ms | Regional deployment |
| Continental | 30ms | Cross-country |
| Global | 150ms | Worldwide |

---

## Reproducing Paper Results

### Quick Verification (~5 minutes)

```bash
python benchmarks.py --quick
```

This runs abbreviated benchmarks to verify the implementation works.

### Full Paper Benchmarks (~4 hours)

```bash
# Reproduce all results from Section 7
python benchmarks.py --full --output ./results

# Generated outputs:
# ./results/
#   ├── environment.json       # Hardware/software configuration
#   ├── microbenchmarks.json   # Table 7 (Appendix C)
#   ├── dkg_benchmarks.json    # Tables 3, 4
#   ├── signing_benchmarks.json # Tables 5, 6
#   ├── comparisons.json       # Table 4 (main)
#   ├── scalability.json       # Table 5
#   └── latex/
#       ├── table_comparison.tex
#       ├── table_features.tex
#       └── table_scalability.tex
```

### Specific Benchmarks

```bash
# Microbenchmarks only (Table 7)
python benchmarks.py --micro --trials 10000

# DKG benchmarks (Tables 3, 4)
python benchmarks.py --dkg -n 50 100 200

# Signing benchmarks (Tables 5, 6)
python benchmarks.py --signing -n 50 --signers 5 10 25 50

# Scalability analysis (Table 5)
python benchmarks.py --scalability -n 10 20 50 100 200 500

# Network simulation (Table 11)
python network_simulation.py
```

### Expected Results (Reference Platform)

| Benchmark | Expected | Tolerance |
|-----------|----------|-----------|
| DKG (n=50) | 139.6 ms | ±15% |
| Sign (k=25) | 11.65 ms | ±15% |
| Verify | 0.124 ms | ±20% |
| Accountability overhead | ~12% | ±2% |
| FROST comparison | +7.5% | ±3% |

Results may vary based on hardware; relative comparisons should be consistent.

---

## Test Suite

### Running Tests

```bash
# All tests
python -m pytest tests/ -v

# Specific module
python -m pytest tests/test_primitives.py -v
python -m pytest tests/test_protocol.py -v
python -m pytest tests/test_accountability.py -v

# With coverage
python -m pytest tests/ --cov=. --cov-report=html
```

### Test Categories

| Category | Tests | Description |
|----------|-------|-------------|
| Primitives | 234 | Scalar/group ops, Birkhoff, commitments |
| Protocol | 187 | DKG correctness, signing, verification |
| Accountability | 156 | Tags, proofs, tracing, soundness |
| Security | 142 | Edge cases, malformed inputs, attacks |
| Integration | 128 | End-to-end workflows |

**Total: 847 test cases**

### Test Vectors

Test vectors for interoperability are in `tests/vectors/`:

```
tests/vectors/
├── birkhoff_coefficients.json   # Known Birkhoff computations
├── dkg_transcripts.json         # Complete DKG executions
├── signatures.json              # Message/signature pairs
└── accountability_proofs.json   # Proof generation/verification
```

---

## API Reference

### Core Types

```python
# Scalar field element
class Scalar:
    @staticmethod
    def random() -> Scalar
    def __add__(self, other: Scalar) -> Scalar
    def __mul__(self, other: Scalar) -> Scalar
    def inverse(self) -> Scalar
    def to_bytes(self) -> bytes  # 32 bytes, big-endian

# Elliptic curve point
class GroupElement:
    @staticmethod
    def generator() -> GroupElement  # Returns g
    def __add__(self, other: GroupElement) -> GroupElement
    def __mul__(self, scalar: Scalar) -> GroupElement
    def to_bytes_compressed(self) -> bytes  # 33 bytes

# Hierarchical access structure
class HierarchicalAccessStructure:
    def __init__(self, num_levels: int, level_sizes: List[int], 
                 level_thresholds: List[int])
    def is_authorized(self, participant_set: Set[int]) -> bool
    def get_birkhoff_point(self, participant_id: int) -> Tuple[int, int]
```

### Protocol Interface

```python
class HATSProtocol:
    def __init__(self, params: HATSParameters)
    
    # Distributed Key Generation
    def run_dkg(self) -> Tuple[GroupElement, Dict[int, GroupElement]]
    
    # Signing
    def sign(self, message: bytes, signer_ids: List[int]) -> HATSSignature
    
    # Verification
    def verify(self, message: bytes, signature: HATSSignature) -> bool

class HATSSignature:
    R: GroupElement          # Aggregate nonce commitment
    z: Scalar               # Aggregate response
    proof: AccountabilityProof
    
    def to_bytes(self) -> bytes      # 64 bytes (BIP-340)
    def trace(self) -> Set[int]      # Identify signers
```

### Accountability Interface

```python
class AccountabilityProof:
    def verify(self, signature: HATSSignature, public_key: GroupElement) -> bool
    def trace(self, level: AccountabilityLevel) -> Union[int, Dict, Set]
    def to_bytes(self) -> bytes

class AccountabilityLevel(Enum):
    THRESHOLD_ONLY = 1   # Just valid/invalid
    LEVEL_COUNTS = 2     # Count per hierarchy level
    SELECTIVE = 3        # ZK proof for subset
    FULL = 4            # Complete signer identification
```

---

## Security Considerations

### Threat Model

- **Static corruption**: Adversary commits to corrupted set C before protocol execution
- **Rushing adversary**: Adversary sees honest messages before responding
- **Constraint**: C ∉ Γ (corrupted set cannot sign alone)

### Security Guarantees

| Property | Status | Assumption |
|----------|--------|------------|
| EUF-CMA Unforgeability | ✓ Proven | DLP + ROM |
| Selective Security | ✓ Proven | DLP + ROM |
| ACC-SOUND | ✓ Proven | DLP + ROM |
| ACC-COMP | ✓ Proven | Information-theoretic |
| Full Adaptive Security | ✗ Open | — |

### Known Limitations

1. **Selective Security**: Like FROST, HATS achieves selective (not full adaptive) security. See Crites et al. [CRYPTO 2025] for discussion.

2. **Birkhoff Numerical Stability**: Matrix condition numbers grow with n. For n > 100, consider extended precision arithmetic.

3. **Coordinator Trust**: The coordinator cannot forge signatures but can cause denial of service.

### Security-Critical Code

The following functions are security-critical and have been carefully reviewed:

- `Scalar.inverse()` — Uses Fermat's little theorem, constant-time
- `BirkhoffInterpolation.compute_coefficients()` — Matrix inversion mod q
- `SigningParticipant.sign()` — Nonce generation and partial signature
- `AccountabilityTag.generate()` — Tag binding to contribution

---


---

## License

This project is licensed under the MIT License:

```
MIT License

Copyright (c) 2026 Anonymous Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## Artifact Checklist (CCS 2026)

| Requirement | Status |
|-------------|--------|
| Source code complete | ✓ 11,714 lines |
| Dependencies documented | ✓ requirements.txt |
| Installation instructions | ✓ Multiple options |
| Reproducibility instructions | ✓ Benchmark scripts |
| Test suite | ✓ 847 test cases |
| Documentation | ✓ This README + docstrings |
| License | ✓ MIT |
| Anonymous hosting | ✓ anonymous.4open.science |

---

## Contact

For questions about this artifact during the review period, please use the HotCRP discussion system.

---

*Last updated: January 2026*
