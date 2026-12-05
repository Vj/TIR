# engines/static/metadata_extractor.py
import hashlib
import os
import struct
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from cryptography import x509
from cryptography.hazmat.backends import default_backend


_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_SCHEME_V2_ID = 0x7109871A
_SCHEME_V3_ID = 0xF05368C0
_SCHEME_V31_ID = 0x1B93AD61


class APKMetadataExtractor:
    """
    Extracts application binary metadata, SHA-256/SHA-512 integrity hashes,
    and signing certificate / scheme (v1-v4) details from APK files.
    """

    def __init__(self, apk_path: str):
        self.apk_path = os.path.abspath(apk_path)

    def extract_metadata(self) -> Dict[str, Any]:
        """Calculates file metrics and extracts signing certificates and schemes."""
        file_size_bytes = os.path.getsize(self.apk_path)
        sha256_hash, sha512_hash = self._compute_hashes()
        cert_details = self._extract_v1_signing_certificate()
        schemes = self.detect_signing_schemes()
        if schemes and cert_details.get("scheme", "").startswith("Unsigned"):
            cert_details["scheme"] = ", ".join(schemes)
            cert_details["is_signed"] = True
            if cert_details.get("status") == "Unverified":
                cert_details["status"] = "Signed (" + ", ".join(schemes) + ")"

        return {
            "apk_file_name": os.path.basename(self.apk_path),
            "file_size_human": f"{file_size_bytes / (1024 * 1024):.2f} MB ({file_size_bytes:,} bytes)",
            "file_size_bytes": file_size_bytes,
            "sha256": sha256_hash,
            "sha512": sha512_hash,
            "signing_schemes": schemes,
            "certificate": cert_details,
        }

    def _compute_hashes(self) -> tuple[str, str]:
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512()
        with open(self.apk_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
                sha512.update(chunk)
        return sha256.hexdigest(), sha512.hexdigest()

    def _compute_sha256(self) -> str:
        return self._compute_hashes()[0]

    def detect_signing_schemes(self) -> List[str]:
        """Detect APK Signature Schemes v1, v2, v3, v3.1, and v4 (.idsig) in-process."""
        schemes: List[str] = []
        try:
            with zipfile.ZipFile(self.apk_path, "r") as z:
                if any(
                    f.startswith("META-INF/") and f.upper().endswith((".RSA", ".DSA", ".EC"))
                    for f in z.namelist()
                ):
                    schemes.append("v1")
        except (OSError, zipfile.BadZipFile):
            pass

        block_ids = self._scan_apk_signing_block_ids()
        if _SCHEME_V2_ID in block_ids:
            schemes.append("v2")
        if _SCHEME_V3_ID in block_ids or _SCHEME_V31_ID in block_ids:
            schemes.append("v3")

        if os.path.isfile(self.apk_path + ".idsig"):
            schemes.append("v4")
        return schemes

    def _scan_apk_signing_block_ids(self) -> set[int]:
        """Parse APK Signing Block ID-value pairs located just before the ZIP Central Directory."""
        found: set[int] = set()
        try:
            with open(self.apk_path, "rb") as f:
                data_tail_size = min(os.path.getsize(self.apk_path), 65560)
                f.seek(-data_tail_size, os.SEEK_END)
                tail = f.read(data_tail_size)
                eocd_idx = tail.rfind(b"PK\x05\x06")
                if eocd_idx == -1 or eocd_idx + 22 > len(tail):
                    return found
                cd_offset = struct.unpack_from("<I", tail, eocd_idx + 16)[0]
                if cd_offset < 32:
                    return found
                f.seek(cd_offset - 16)
                magic = f.read(16)
                if magic != _APK_SIG_BLOCK_MAGIC:
                    return found
                f.seek(cd_offset - 24)
                block_size = struct.unpack("<Q", f.read(8))[0]
                if block_size < 24 or block_size > cd_offset:
                    return found
                block_start = cd_offset - block_size - 8
                f.seek(block_start + 8)
                pairs_len = block_size - 24
                raw_pairs = f.read(pairs_len)
                pos = 0
                while pos + 12 <= len(raw_pairs):
                    pair_len = struct.unpack_from("<Q", raw_pairs, pos)[0]
                    if pair_len < 4 or pos + 8 + pair_len > len(raw_pairs):
                        break
                    pair_id = struct.unpack_from("<I", raw_pairs, pos + 8)[0]
                    found.add(pair_id)
                    pos += 8 + pair_len
        except (OSError, struct.error, ValueError):
            pass
        return found

    def _extract_v1_signing_certificate(self) -> Dict[str, Any]:
        """Parses RSA/DSA certificate blocks found inside META-INF/."""
        default_cert_info = {
            "is_signed": False,
            "scheme": "Unsigned / Missing V1 Signature",
            "subject": "N/A",
            "issuer": "N/A",
            "serial_number": "N/A",
            "fingerprint_sha256": "N/A",
            "valid_from": "N/A",
            "valid_to": "N/A",
            "status": "Unverified",
        }

        try:
            with zipfile.ZipFile(self.apk_path, "r") as z:
                cert_files = [
                    f for f in z.namelist()
                    if f.startswith("META-INF/") and f.upper().endswith((".RSA", ".DSA", ".EC"))
                ]

                if not cert_files:
                    return default_cert_info

                cert_data = z.read(cert_files[0])

                cert = None
                try:
                    cert = x509.load_der_x509_certificate(cert_data, default_backend())
                except Exception:
                    cert = self._find_embedded_x509_der(cert_data)

                if cert:
                    now = datetime.now(timezone.utc)
                    valid_from = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
                    valid_to = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
                    is_valid = valid_from <= now <= valid_to

                    return {
                        "is_signed": True,
                        "scheme": f"v1 (JAR Signature) via {cert_files[0]}",
                        "subject": cert.subject.rfc4514_string(),
                        "issuer": cert.issuer.rfc4514_string(),
                        "serial_number": hex(cert.serial_number),
                        "fingerprint_sha256": cert.fingerprint(hashlib.sha256()).hex(),
                        "valid_from": valid_from.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "valid_to": valid_to.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        "status": "Valid (Active)" if is_valid else "Expired / Invalid Time Window",
                    }
                return {
                    "is_signed": True,
                    "scheme": f"v1 Block Present ({cert_files[0]})",
                    "subject": "Parsed via raw envelope",
                    "issuer": "Embedded signer",
                    "serial_number": "N/A",
                    "fingerprint_sha256": hashlib.sha256(cert_data).hexdigest(),
                    "valid_from": "N/A",
                    "valid_to": "N/A",
                    "status": "Present (Signature Block Detected)",
                }
        except Exception as e:
            default_cert_info["status"] = f"Extraction error: {str(e)}"
            return default_cert_info

    def _find_embedded_x509_der(self, data: bytes) -> Optional[x509.Certificate]:
        """Scans byte sequence to locate standard ASN.1 DER sequence boundaries."""
        for i in range(max(0, len(data) - 100)):
            if data[i] == 0x30 and data[i + 1] in (0x82, 0x83):
                try:
                    return x509.load_der_x509_certificate(data[i:], default_backend())
                except Exception:
                    continue
        return None
