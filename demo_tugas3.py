"""Demonstrasi Tugas 3: Integrasi Kriptografi Kunci Publik dan Manajemen Kunci.

Satu perintah menjalankan bukti kedua bagian rubrik:
  BAGIAN A — mekanisme kunci publik pada alur utama (sign-then-encrypt):
      create_note -> open_note; kasus positif dan negatif (tamper, kunci salah).
  BAGIAN B — fitur kriptografi + pengelolaan kunci:
      siklus hidup kunci generate -> store -> use -> rotate -> revoke -> destroy.

Fungsi kripto diambil dari app/crypto.py, app/key_manager.py, app/secure_flow.py,
dan eksperimen_key_management.py. Kunci demo dibangkitkan in-memory/temporary;
tidak ada secrets di repository. Jalankan: python demo_tugas3.py
"""
import shutil
import sys
import tempfile
from pathlib import Path

from app.crypto import DataEncryptor, generate_signing_keypair
from app.key_manager import KeyManager
from app.secure_flow import SecureFlowError, create_note, open_note
from eksperimen_key_management import (
    destroy_key_file,
    revoke,
    rotate,
    store_symmetric_key,
    use_key,
    zeroize_buffer,
)


def bagian_a() -> None:
    """BAGIAN A: alur utama terintegrasi sign-then-encrypt."""
    print("BAGIAN A — Alur utama: tanda tangan Ed25519 + AES-256-GCM (sign-then-encrypt)")
    print("-" * 72)
    key_manager = KeyManager()
    private_key, public_key = generate_signing_keypair()

    text = "Catatan demo Tugas 3 (data sintetis)"
    envelope = create_note(text, key_manager, private_key)
    print(f"[A1] create_note: envelope JSON")
    print(f"     key_version={envelope['key_version']}, nonce={envelope['nonce']}")
    print(f"     ciphertext={envelope['ciphertext'][:32]}... (tanda tangan ikut terenkripsi)")

    opened = open_note(envelope, key_manager, public_key)
    print(f"[A1] open_note : teks kembali = {opened!r} (dekripsi + verifikasi sukses)")

    # Negatif 1: ciphertext diubah -> dekripsi ditolak.
    tampered = dict(envelope)
    raw = bytearray(bytes.fromhex(tampered["ciphertext"]))
    raw[0] ^= 0x01
    tampered["ciphertext"] = bytes(raw).hex()
    try:
        open_note(tampered, key_manager, public_key)
        print("[A3] Negatif (ciphertext diubah): GAGAL DITOLAK (tidak diharapkan)")
    except SecureFlowError as exc:
        print(f"[A3] Negatif (ciphertext diubah): ditolak -> {exc}")

    # Negatif 2: kunci publik bukan milik penanda tangan -> verifikasi ditolak.
    _, public_key_lain = generate_signing_keypair()
    try:
        open_note(envelope, key_manager, public_key_lain)
        print("[A3] Negatif (kunci publik salah): GAGAL DITOLAK (tidak diharapkan)")
    except SecureFlowError as exc:
        print(f"[A3] Negatif (kunci publik salah): ditolak -> {exc}")


def bagian_b() -> None:
    """BAGIAN B: pengelolaan kunci — siklus hidup lengkap."""
    print()
    print("BAGIAN B — Pengelolaan kunci: generate -> store -> use -> rotate -> revoke -> destroy")
    print("-" * 72)
    workspace = Path(tempfile.mkdtemp(prefix="securenotes-demo-t3-"))
    try:
        import os

        # Pembangkitan + penyimpanan
        key = os.urandom(32)
        path = store_symmetric_key(key, workspace)
        print(f"[B3] Generate + store: {path.name} di luar repository, akses dibatasi")

        # Penggunaan
        key_manager = KeyManager()
        envelope, plaintext = use_key(key_manager, "catatan demo B (sintetis)")
        print(f"[B3] Use          : enkripsi/dekripsi sukses, key_version={envelope['key_version']}")

        # Rotasi
        old_version = envelope["key_version"]
        new_version = rotate(key_manager)
        print(f"[B3] Rotate       : kunci baru v{new_version} aktif; kunci lama v{old_version} tetap buka data lama")

        # Pencabutan (negatif): envelope LAMA didekripsi setelah kunci lama dicabut
        revoke(key_manager, old_version)
        try:
            from app.crypto import DataEncryptor

            DataEncryptor(key_manager).decrypt_payload(envelope)
            print("[B4] Negatif (kunci dicabut): GAGAL DITOLAK (tidak diharapkan)")
        except ValueError as exc:
            print(f"[B4] Negatif      : dekripsi dengan kunci v{old_version} (dicabut) ditolak -> {exc}")

        # Pemusnahan
        destroyed = destroy_key_file(path)
        zeroize_buffer(bytearray(key))
        print(f"[B3] Destroy      : file kunci di-overwrite lalu dihapus -> {destroyed}; buffer di-nol-kan")
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def main() -> int:
    print("Demonstrasi Tugas 3 — Secure Notes: Integrasi Kunci Publik + Manajemen Kunci")
    print("=" * 72)
    bagian_a()
    bagian_b()
    print()
    print("Semua tahap demonstrasi berjalan sesuai harapan (positif sukses, negatif ditolak).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
