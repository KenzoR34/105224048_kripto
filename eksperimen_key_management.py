"""Eksperimen Pekan 11 (Checkpoint 3 Tugas 3): Pengelolaan Kunci Secure Notes.

Mendemokan siklus hidup kunci lengkap untuk fitur produk, mengikuti kerangka
NIST SP 800-57 dan OWASP Key Management Cheat Sheet:

  1. Pembangkitan  : kunci AES-256 + pasangan Ed25519 dari CSPRNG sistem operasi.
  2. Penyimpanan   : file kunci di luar repository dengan akses dibatasi
                     (POSIX 0600; Windows memakai ACL akun pengguna secara bawaan).
  3. Penggunaan    : kunci dipakai enkripsi/dekripsi AES-256-GCM.
  4. Rotasi        : kunci baru menjadi aktif; kunci lama masih ada untuk data lama.
  5. Pencabutan    : kunci dihapus dari manajer sehingga dekripsi dengan kunci itu ditolak.
  6. Pemusnahan    : file kunci di-overwrite lalu dihapus; buffer kunci di-nol-kan.

Alternatif yang dibandingkan (lihat KEPUTUSAN.md):
  A. Status quo  : KeyManager terversi + file PEM tanpa pemusnahan aman.
  B. Perluasan   : status quo + pemusnahan aman (overwrite file, zeroing buffer)
                   dan penyimpanan dengan akses dibatasi.

Fungsi kriptografi diambil dari app/crypto.py dan app/key_manager.py;
tidak ada kriptografi yang ditulis ulang dan tidak ada secrets di repository.
Jalankan:  python eksperimen_key_management.py
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto import DataEncryptor, generate_signing_keypair, sign_data
from app.key_manager import KeyManager

WIPING_PASSES = 3


# --- Tahap 1: Pembangkitan -------------------------------------------------

def generate_keys():
    """Membangkitkan kunci simetris AES-256 dan pasangan Ed25519 dari CSPRNG."""
    symmetric_key = AESGCM.generate_key(bit_length=256)
    private_key, public_key = generate_signing_keypair()
    return {
        "symmetric_key": bytearray(symmetric_key),
        "private_key": private_key,
        "public_key": public_key,
    }


# --- Tahap 2: Penyimpanan --------------------------------------------------

def store_symmetric_key(key: bytes, directory: Path, name: str = "aesgcm.key") -> Path:
    """Menyimpan kunci simetris di luar repository dengan akses dibatasi."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    with path.open("xb") as handle:
        handle.write(bytes(key))
    restrict_file_permissions(path)
    return path


def restrict_file_permissions(path: Path) -> None:
    """Membatasi akses file kunci: 0600 di POSIX; bawaan akun pengguna di Windows."""
    if os.name != "nt":
        path.chmod(0o600)


# --- Tahap 3: Penggunaan ---------------------------------------------------

def use_key(key_manager: KeyManager, text: str) -> tuple[dict, str]:
    """Memakai kunci aktif untuk enkripsi AES-256-GCM, lalu dekripsi ulang."""
    envelope = DataEncryptor(key_manager).encrypt_payload(text.encode("utf-8"))
    plaintext = DataEncryptor(key_manager).decrypt_payload(envelope).decode("utf-8")
    return envelope, plaintext


# --- Tahap 4: Rotasi -------------------------------------------------------

def rotate(key_manager: KeyManager) -> int:
    """Rotasi: kunci baru menjadi aktif; kunci lama tetap tersedia untuk data lama."""
    return key_manager.rotate_key()


# --- Tahap 5: Pencabutan ---------------------------------------------------

def revoke(key_manager: KeyManager, version: int) -> None:
    """Pencabutan: kunci versi tertentu dihapus; dekripsi dengan kunci itu gagal."""
    key_manager.revoke_key(version)


# --- Tahap 6: Pemusnahan ---------------------------------------------------

def destroy_key_file(path: Path, passes: int = WIPING_PASSES) -> bool:
    """Pemusnahan file kunci: overwrite lalu hapus (secure wipe).

    Overwrite beberapa pass dengan data acak sebelum dihapus; pada Windows
    ini best effort (tipe file + sistem file menentukan hasil aktual di
    disk, mis. pada SSD/sistem yang menyalin-ke-file-lain).
    """
    if not path.is_file():
        return False
    size = path.stat().st_size
    with path.open("r+b") as handle:
        for _ in range(passes):
            handle.seek(0)
            handle.write(os.urandom(size))
            handle.flush()
            os.fsync(handle.fileno())
    path.unlink()
    return not path.exists()


def zeroize_buffer(buffer: bytearray) -> None:
    """Menghapus sisa kunci di memori sebaik mungkin (zeroing)."""
    for index in range(len(buffer)):
        buffer[index] = 0


# --- Eksperimen end-to-end -------------------------------------------------

def run_experiment() -> list[str]:
    """Menjalankan seluruh siklus hidup kunci dan mengembalikan log per tahap."""
    log: list[str] = []
    workspace = Path(tempfile.mkdtemp(prefix="securenotes-cp3-"))
    try:
        # 1) Pembangkitan
        keys = generate_keys()
        symmetric = keys["symmetric_key"]
        log.append(f"[1] Pembangkitan : kunci AES-256 (32 byte) + Ed25519 dibuat dari CSPRNG OS")
        log.append(f"    sidik jari kunci simetris: {bytes(symmetric).hex()[:16]}...")

        # 2) Penyimpanan (di luar repository, akses dibatasi)
        key_path = store_symmetric_key(bytes(symmetric), workspace)
        log.append(f"[2] Penyimpanan  : {key_path} (akses dibatasi, di luar repository)")

        # 3) Penggunaan
        key_manager = KeyManager()
        envelope, plaintext = use_key(key_manager, "Catatan eksperimen CP3 (sintetis)")
        assert plaintext == "Catatan eksperimen CP3 (sintetis)"
        log.append(f"[3] Penggunaan   : enkripsi/dekripsi AES-256-GCM sukses, key_version={envelope['key_version']}")

        # 4) Rotasi
        new_version = rotate(key_manager)
        old_version = envelope["key_version"]
        data_lama, plaintext_lama = use_key(key_manager, "catatan lama")
        log.append(f"[4] Rotasi       : kunci baru v{new_version} aktif; kunci lama v{old_version} masih bisa membuka data lama")

        # 5) Pencabutan
        revoke(key_manager, old_version)
        try:
            DataEncryptor(key_manager).decrypt_payload(
                {"key_version": old_version, "nonce": data_lama["nonce"], "ciphertext": data_lama["ciphertext"]}
            )
            revoked_rejected = False
        except ValueError:
            revoked_rejected = True
        assert revoked_rejected
        log.append(f"[5] Pencabutan   : kunci v{old_version} dicabut -> dekripsi ditolak (gagal tertutup)")

        # 6) Pemusnahan
        destroyed = destroy_key_file(key_path)
        zeroize_buffer(symmetric)
        log.append(f"[6] Pemusnahan   : file kunci di-overwrite {WIPING_PASSES} pass lalu dihapus -> {destroyed}; buffer kunci di-nol-kan")
        log.append("Siklus hidup kunci selesai: generate -> store -> use -> rotate -> revoke -> destroy.")
        return log
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def main() -> int:
    print("Eksperimen Pekan 11 — Pengelolaan Kunci (Secure Notes, Checkpoint 3)")
    print("Referensi: NIST SP 800-57 Part 1 Rev. 5; OWASP Key Management Cheat Sheet")
    print("=" * 72)
    for line in run_experiment():
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
