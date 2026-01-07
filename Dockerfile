# =============================================================================
# HATS: Hierarchical Accountable Threshold Signatures
# Docker Configuration for Reproducible Benchmarks
# CCS 2026 Artifact
# =============================================================================

FROM python:3.10-slim-bullseye

LABEL maintainer="Anonymous (CCS 2026 Submission)"
LABEL description="HATS: Hierarchical Accountable Threshold Signatures"
LABEL version="1.0.0"

# =============================================================================
# SYSTEM DEPENDENCIES
# =============================================================================

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgmp-dev \
    libssl-dev \
    git \
    && rm -rf /var/lib/apt/lists/*

# =============================================================================
# PYTHON ENVIRONMENT
# =============================================================================

WORKDIR /hats

# Copy requirements first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# =============================================================================
# APPLICATION CODE
# =============================================================================

# Copy source files
COPY primitives.py .
COPY hats_protocol.py .
COPY accountability.py .
COPY benchmarks.py .
COPY network_simulation.py .
COPY README.md .

# Copy figures directory if exists
COPY figures/ ./figures/ 2>/dev/null || true

# =============================================================================
# ENVIRONMENT CONFIGURATION
# =============================================================================

# Ensure reproducible benchmarks (single-threaded)
ENV OMP_NUM_THREADS=1
ENV MKL_NUM_THREADS=1
ENV OPENBLAS_NUM_THREADS=1
ENV NUMEXPR_NUM_THREADS=1

# Python optimizations
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# =============================================================================
# VERIFICATION
# =============================================================================

# Verify installation
RUN python -c "from hats_protocol import HATSProtocol; print('HATS installed successfully')"
RUN python -c "from primitives import Scalar, GroupElement, GENERATOR; print('Primitives OK')"
RUN python -c "from accountability import AccountabilityProver; print('Accountability OK')"

# =============================================================================
# DEFAULT COMMAND
# =============================================================================

# Default: run quick benchmark verification
CMD ["python", "benchmarks.py", "--quick"]

# =============================================================================
# USAGE EXAMPLES
# =============================================================================
#
# Build:
#   docker build -t hats .
#
# Interactive shell:
#   docker run -it hats /bin/bash
#
# Quick benchmark:
#   docker run hats
#
# Full benchmark (output to host):
#   docker run -v $(pwd)/results:/hats/results hats python benchmarks.py --full --output /hats/results
#
# Network simulation:
#   docker run hats python network_simulation.py
#
# =============================================================================
