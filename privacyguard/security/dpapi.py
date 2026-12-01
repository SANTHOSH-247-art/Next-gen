"""Windows DPAPI key sealing, AES-256-GCM quarantine encryption, and Windows ACL hardening."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _bytes_to_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), buf)
    return blob, buf


def dpapi_protect(plaintext: bytes, entropy: bytes = b"PrivacyGuardAI-LocalVault-v1") -> bytes:
    """Encrypt bytes using Windows Data Protection API (DPAPI) bound to the current user."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only supported on Windows.")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_blob, _in_buf = _bytes_to_blob(plaintext)
    ent_blob, _ent_buf = _bytes_to_blob(entropy)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "PrivacyGuardAI Vault Key",
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = kernel32.GetLastError()
        raise OSError(f"CryptProtectData failed with WinError {err}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, entropy: bytes = b"PrivacyGuardAI-LocalVault-v1") -> bytes:
    """Decrypt bytes previously sealed with Windows DPAPI for the current user."""
    if sys.platform != "win32":
        raise RuntimeError("Windows DPAPI is only supported on Windows.")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_blob, _in_buf = _bytes_to_blob(ciphertext)
    ent_blob, _ent_buf = _bytes_to_blob(entropy)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = kernel32.GetLastError()
        raise OSError(f"CryptUnprotectData failed with WinError {err}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def restrict_path_to_current_user(target_path: Path) -> bool:
    """Apply restrictive Windows ACLs so only the current Windows user and SYSTEM have access."""
    if sys.platform != "win32" or not target_path.exists():
        return False
    username = os.environ.get("USERNAME")
    userdomain = os.environ.get("USERDOMAIN")
    if not username:
        return False
    principal = f"{userdomain}\\{username}" if userdomain else username
    grant_spec = f"{principal}:(OI)(CI)F" if target_path.is_dir() else f"{principal}:F"
    sys_spec = "SYSTEM:(OI)(CI)F" if target_path.is_dir() else "SYSTEM:F"
    try:
        proc = subprocess.run(
            [
                "icacls",
                str(target_path),
                "/inheritance:r",
                "/grant:r",
                grant_spec,
                "/grant:r",
                sys_spec,
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


class LocalVaultCrypto:
    """Manages an AES-256-GCM master key sealed on disk via Windows DPAPI."""

    MAGIC_HEADER = b"PGVAULT1"

    def __init__(self, key_file: Path, quarantine_dir: Optional[Path] = None) -> None:
        self.key_file = Path(key_file)
        self.quarantine_dir = Path(quarantine_dir) if quarantine_dir else None
        self._raw_key = self._load_or_init_key()
        self._aesgcm = AESGCM(self._raw_key)
        if self.quarantine_dir and self.quarantine_dir.exists():
            restrict_path_to_current_user(self.quarantine_dir)

    def _load_or_init_key(self) -> bytes:
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if self.key_file.exists():
            sealed = self.key_file.read_bytes()
            key = dpapi_unprotect(sealed)
            if len(key) == 32:
                return key
        key = AESGCM.generate_key(bit_length=256)
        sealed = dpapi_protect(key)
        self.key_file.write_bytes(sealed)
        restrict_path_to_current_user(self.key_file)
        return key

    def encrypt_bytes(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, associated_data or None)
        return self.MAGIC_HEADER + nonce + ciphertext

    def decrypt_bytes(self, blob: bytes, associated_data: bytes = b"") -> bytes:
        if len(blob) < len(self.MAGIC_HEADER) + 12 + 16:
            raise ValueError("Invalid encrypted vault blob (truncated).")
        if not blob.startswith(self.MAGIC_HEADER):
            raise ValueError("Invalid encrypted vault magic header.")
        offset = len(self.MAGIC_HEADER)
        nonce = blob[offset : offset + 12]
        ciphertext = blob[offset + 12 :]
        return self._aesgcm.decrypt(nonce, ciphertext, associated_data or None)

    def encrypt_text_b64(self, text: str) -> str:
        encrypted = self.encrypt_bytes(text.encode("utf-8"), b"pg-rule-v1")
        return base64.b64encode(encrypted).decode("ascii")

    def decrypt_text_b64(self, b64_blob: str) -> str:
        raw = base64.b64decode(b64_blob.encode("ascii"))
        return self.decrypt_bytes(raw, b"pg-rule-v1").decode("utf-8")

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
