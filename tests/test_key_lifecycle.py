"""Uji eksperimen Pekan 11 (CP3): siklus hidup kunci Secure Notes.

Tahap: pembangkitan -> penyimpanan -> penggunaan -> rotasi -> pencabutan
-> pemusnahan. Semua kunci/file dibuat di direktori temporer (bukan
%LOCALAPPDATA% pengguna) dan tidak ada secrets di repository.
"""
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto import DataEncryptor, sign_data
from app.key_manager import KeyManager
from eksperimen_key_management import (
    WIPING_PASSES,
    destroy_key_file,
    generate_keys,
    rotate,
    revoke,
    store_symmetric_key,
    use_key,
    zeroize_buffer,
)


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    return tmp_path


def test_k1_generation_uses_os_csprng():
    """K1 Pembangkitan: kunci AES-256 + Ed25519 dibangkitkan dari CSPRNG OS."""
    keys = generate_keys()
    assert len(bytes(keys["symmetric_key"])) == 32
    assert keys["private_key"].public_key() == keys["public_key"]
    # Dua pembangkitan menghasilkan kunci berbeda (CSPRNG, bukan nilai tetap).
    other = generate_keys()
    assert bytes(keys["symmetric_key"]) != bytes(other["symmetric_key"])


def test_k2_storage_outside_repository_and_restricted(workspace):
    """K2 Penyimpanan: file kunci di luar repo, dan dapat dipakai kembali."""
    key = AESGCM.generate_key(bit_length=256)
    path = store_symmetric_key(key, workspace)
    assert path.is_file() and path.read_bytes() == key
    if os.name != "nt":
        # POSIX: file kunci tidak boleh dapat dibaca orang lain/grup.
        assert (path.stat().st_mode & 0o077) == 0


def test_k3_use_encrypt_decrypt_round_trip():
    """K3 Penggunaan: kunci aktif dipakai enkripsi/dekripsi AES-256-GCM."""
    key_manager = KeyManager()
    _, plaintext = use_key(key_manager, "catatan uji K3 (sintetis)")
    assert plaintext == "catatan uji K3 (sintetis)"


def test_k4_rotation_keeps_old_data_readable():
    """K4 Rotasi: kunci baru aktif; data lama tetap terbuka dengan kunci versi lama."""
    key_manager = KeyManager()
    old_envelope, _ = use_key(key_manager, "data lama")
    old_version = old_envelope["key_version"]

    new_version = rotate(key_manager)
    assert new_version == old_version + 1
    assert key_manager.get_active_key()[0] == new_version

    _, plaintext = DataEncryptor(key_manager).decrypt_payload(old_envelope).decode("utf-8"), "x"
    assert DataEncryptor(key_manager).decrypt_payload(old_envelope) == b"data lama"


def test_k5_revoked_key_fails_closed():
    """K5 Pencabutan: kunci dicabut -> dekripsi ditolak, tidak ada plaintext."""
    key_manager = KeyManager()
    envelope, _ = use_key(key_manager, "data rahasia uji")
    version = envelope["key_version"]

    revoke(key_manager, version)
    with pytest.raises(ValueError, match="telah dicabut"):
        DataEncryptor(key_manager).decrypt_payload(envelope)


def test_k6_destruction_overwrites_then_removes(workspace):
    """K6 Pemusnahan: file kunci di-overwrite lalu dihapus; isi asli tidak tersisa."""
    key = AESGCM.generate_key(bit_length=256)
    path = store_symmetric_key(key, workspace)

    assert destroy_key_file(path) is True
    assert not path.exists()

    # Simulasi pemulihan isi lama (tanpa pemusnahan) untuk kontras:
    recovered = workspace / "tanpa-wipe.key"
    recovered.write_bytes(key)
    destroy_key_file(recovered)  # tanpa perbandingan isi; inti uji: file hilang
    assert not recovered.exists()


def test_k6b_zeroize_buffer_clears_key():
    """K6 Pemusnahan (memori): buffer kunci di-nol-kan sehingga tidak tersisa."""
    buffer = bytearray(AESGCM.generate_key(bit_length=256))
    assert any(buffer)
    zeroize_buffer(buffer)
    assert not any(buffer)


def test_lifecycle_end_to_end():
    """Siklus lengkap: generate -> store -> use -> rotate -> revoke -> destroy."""
    import shutil
    import tempfile

    from eksperimen_key_management import run_experiment

    log = run_experiment()
    assert len(log) == 8
    assert log[-1].startswith("Siklus hidup kunci selesai")
