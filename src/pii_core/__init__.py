"""Indian PII detection: Aadhaar (Verhoeff), PAN, mobile, IFSC."""

from .detectors import (
    AADHAAR,
    DEFAULT_TRIGGER_KINDS,
    IFSC,
    KINDS,
    MOBILE,
    PAN,
    Finding,
    ScanResult,
    decode,
    detect_format,
    fingerprint,
    redact,
    scan_bytes,
    scan_text,
)

__version__ = "0.2.0"

__all__ = [
    "AADHAAR",
    "DEFAULT_TRIGGER_KINDS",
    "IFSC",
    "KINDS",
    "MOBILE",
    "PAN",
    "Finding",
    "ScanResult",
    "decode",
    "detect_format",
    "fingerprint",
    "redact",
    "scan_bytes",
    "scan_text",
]
