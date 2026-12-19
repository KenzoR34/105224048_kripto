"""Alur utama terintegrasi Secure Notes (Checkpoint 2 Tugas 3).

Pola hybrid sign-then-encrypt:
  CREATE : teks -> tanda tangan Ed25519 (plaintext) -> {msg, sig}
           -> enkripsi AES-256-GCM (kunci aktif KeyManager, nonce 12 byte)
           -> envelope JSON
  OPEN   : envelope -> ambil kunci sesuai key_version (gagal tertutup)
           -> dekripsi AES-GCM -> verifikasi tanda tangan Ed25519
           -> teks asli hanya jika keduanya sukses.

Fungsi kriptografi diambil dari app/crypto.py (Bagian A & B) dan
app/key_manager.py; tidak menulis ulang kripto dan tidak mengubah
perilaku fungsi yang sudah ada. Kunci tanda tangan disimpan di luar
repository: %LOCALAPPDATA%\\SecureNotes\\signing\\ (fallback POSIX).
"""
import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.crypto import DataEncryptor, sign_data, verify_data

ENVELOPE_VERSION = 1
SCHEME = "ed25519+aes-256-gcm"


class SecureFlowError(ValueError):
    """Dibangkitkan saat alur create/open menolak masukan. Gagal tertutup."""


def signing_key_dir() -> Path:
    """Folder kunci tanda tangan di luar repository."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "SecureNotes" / "signing"
    return Path.home() / ".local" / "share" / "secure-notes" / "signing"


def private_key_path() -> Path:
    return signing_key_dir() / "ed25519_private.pem"


def public_key_path() -> Path:
    return signing_key_dir() / "ed25519_public.pem"


def load_private_key(path: Path | None = None) -> Ed25519PrivateKey:
    """Memuat kunci privat Ed25519 penanda tangan dari lokasi kunci."""
    path = Path(path) if path else private_key_path()
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError as exc:
        raise SecureFlowError(
            f"Kunci privat tidak ditemukan: {path}"
        ) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise SecureFlowError("Kunci privat tidak dapat dibaca atau tidak valid.") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SecureFlowError("File kunci privat bukan kunci Ed25519.")
    return key


def load_public_key(path: Path | None = None):
    """Memuat kunci publik Ed25519 pemeriksa dari lokasi kunci."""
    path = Path(path) if path else public_key_path()
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except FileNotFoundError as exc:
        raise SecureFlowError(
            f"Kunci publik tidak ditemukan: {path}"
        ) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise SecureFlowError("Kunci publik tidak dapat dibaca atau tidak valid.") from exc
    return key


def create_note(text: str, key_manager, private_key: Ed25519PrivateKey) -> dict:
    """Membuat catatan: tanda tangani plaintext, lalu enkripsi {msg, sig}.

    Keluaran: envelope dict {version, scheme, key_version, nonce, ciphertext}.
    """
    if not isinstance(text, str) or not text:
        raise SecureFlowError("Catatan harus berupa teks yang tidak kosong.")
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SecureFlowError("Kunci privat penanda tangan tidak valid.")

    # 1) Tanda tangani plaintext (Ed25519). Tanda tangan ikut terenkripsi.
    signature = sign_data(private_key, text.encode("utf-8"))

    # 2) Gabungkan {pesan, tanda tangan} sebagai payload dalam (Base64).
    payload = json.dumps(
        {
            "msg": base64.b64encode(text.encode("utf-8")).decode("ascii"),
            "sig": base64.b64encode(signature).decode("ascii"),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    # 3) Enkripsi AES-256-GCM dengan kunci aktif KeyManager (nonce 12 byte baru).
    encryptor = DataEncryptor(key_manager)
    encrypted = encryptor.encrypt_payload(payload)

    # 4) Envelope keluaran; konvensi biner mengikuti DataEncryptor (hex).
    return {
        "version": ENVELOPE_VERSION,
        "scheme": SCHEME,
        "key_version": encrypted["key_version"],
        "nonce": encrypted["nonce"],
        "ciphertext": encrypted["ciphertext"],
    }


def open_note(envelope: dict, key_manager, public_key) -> str:
    """Membuka catatan: dekripsi AES-GCM lalu verifikasi tanda tangan.

    Gagal tertutup: kunci dicabut/tidak ada, tag tidak valid, payload rusak,
    tanda tangan tidak cocok, atau format tidak valid -> SecureFlowError;
    plaintext tidak pernah dikembalikan sebagian.
    """
    if not isinstance(envelope, dict):
        raise SecureFlowError("Envelope harus berupa objek JSON.")

    if envelope.get("version") != ENVELOPE_VERSION or envelope.get("scheme") != SCHEME:
        raise SecureFlowError("Versi atau skema envelope tidak valid.")
    for field in ("key_version", "nonce", "ciphertext"):
        if field not in envelope:
            raise SecureFlowError(f"Field envelope hilang: {field}")

    # 1) Ambil kunci simetris sesuai key_version (gagal tertutup jika dicabut).
    version = envelope["key_version"]
    if not isinstance(version, int):
        raise SecureFlowError("key_version tidak valid.")
    if key_manager.get_key_by_version(version) is None:
        raise SecureFlowError(f"Kunci versi {version} telah dicabut atau tidak ditemukan.")

    # 2) Dekripsi AES-256-GCM (tag divalidasi; gagal -> tolak).
    try:
        payload = DataEncryptor(key_manager).decrypt_payload(
            {
                "key_version": version,
                "nonce": envelope["nonce"],
                "ciphertext": envelope["ciphertext"],
            }
        )
    except (InvalidTag, ValueError) as exc:
        raise SecureFlowError("Dekripsi gagal: data rusak atau kunci tidak valid.") from exc

    # 3) Parse payload dalam dan ambil {msg, sig}.
    try:
        inner = json.loads(payload.decode("utf-8"))
        msg = base64.b64decode(inner["msg"], validate=True)
        signature = base64.b64decode(inner["sig"], validate=True)
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise SecureFlowError("Payload dalam tidak valid.") from exc

    # 4) Verifikasi tanda tangan Ed25519 dengan kunci publik penanda tangan.
    if not verify_data(public_key, signature, msg):
        raise SecureFlowError("Verifikasi tanda tangan gagal.")

    # 5) Keluaran teks asli hanya jika kedua langkah sukses.
    try:
        return msg.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecureFlowError("Isi catatan bukan teks UTF-8 yang valid.") from exc
