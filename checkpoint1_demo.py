"""Checkpoint 1 Tugas 3: demonstrasi tanda tangan digital Ed25519.

Menggunakan fungsi generate_signing_keypair, sign_data, dan verify_data
yang sudah ada pada app/crypto.py. Kunci disimpan di luar repository.
"""
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.crypto import generate_signing_keypair, sign_data, verify_data

APP_DATA = os.environ.get("LOCALAPPDATA")
if APP_DATA:
    KEY_DIR = Path(APP_DATA) / "SecureNotes" / "signing"
else:
    KEY_DIR = Path.home() / ".local" / "share" / "secure-notes" / "signing"

PRIVATE_KEY_PATH = KEY_DIR / "ed25519_private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "ed25519_public.pem"


def create_key_pair():
    """Buat dan simpan pasangan Ed25519; jangan menimpa kunci yang ada."""
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        raise FileExistsError(
            "File kunci sudah ada atau tidak lengkap. Periksa folder kunci; "
            "jangan menimpa kunci lama."
        )

    private_key, public_key = generate_signing_keypair()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_PATH.write_bytes(private_bytes)
    try:
        PUBLIC_KEY_PATH.write_bytes(public_bytes)
    except OSError:
        PRIVATE_KEY_PATH.unlink(missing_ok=True)
        raise

    # Restrict POSIX private-key file permissions where supported.
    if os.name != "nt":
        PRIVATE_KEY_PATH.chmod(0o600)


def load_keys():
    """Muat pasangan kunci dan validasi tipe kunci."""
    if not PRIVATE_KEY_PATH.is_file() or not PUBLIC_KEY_PATH.is_file():
        raise FileNotFoundError(
            "Pasangan kunci tidak lengkap. Periksa lokasi penyimpanan kunci."
        )

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_PATH.read_bytes(), password=None
    )
    public_key = serialization.load_pem_public_key(
        PUBLIC_KEY_PATH.read_bytes()
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("File privat bukan kunci Ed25519.")
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("File publik bukan kunci Ed25519.")
    if private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) != public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ):
        raise ValueError("Kunci publik dan privat bukan pasangan yang cocok.")
    return private_key, public_key


def main():
    if not PRIVATE_KEY_PATH.exists() and not PUBLIC_KEY_PATH.exists():
        create_key_pair()

    private_key, public_key = load_keys()
    message = b"Catatan demo sintetis Secure Notes"
    signature = sign_data(private_key, message)

    print("Demo tanda tangan digital Ed25519 — Secure Notes")
    print(f"Lokasi kunci di luar repository: {KEY_DIR}")
    print("Pesan asli valid:", verify_data(public_key, signature, message))
    print(
        "Pesan yang diubah valid:",
        verify_data(public_key, signature, b"Catatan yang telah diubah"),
    )
    print("Kunci privat: untuk menandatangani, wajib dirahasiakan.")
    print("Kunci publik: untuk verifikasi, boleh dibagikan melalui kanal tepercaya.")


if __name__ == "__main__":
    main()
