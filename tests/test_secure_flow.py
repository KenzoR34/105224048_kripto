"""Skenario uji terintegrasi Checkpoint 2 Tugas 3 (alur sign-then-encrypt).

Semua kunci dibuat in-memory per uji; tidak menyentuh kunci nyata di
%LOCALAPPDATA% dan tidak menyimpan secrets di repository. Data sintetis.
"""
import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto import generate_signing_keypair, verify_data
from app.key_manager import KeyManager
from app.secure_flow import SecureFlowError, create_note, open_note


@pytest.fixture()
def setup():
    """KeyManager baru + pasangan kunci Ed25519 pemilik catatan."""
    km = KeyManager()
    private_key, public_key = generate_signing_keypair()
    return km, private_key, public_key


def flip_hex_byte(hex_string: str, index: int = 0) -> str:
    raw = bytearray(bytes.fromhex(hex_string))
    raw[index] ^= 0x01
    return raw.hex()


def test_i1_positive_create_then_open_round_trip(setup):
    """I1 Positif: create lalu open catatan normal -> teks sama, tanda tangan valid."""
    km, private_key, public_key = setup
    text = "Catatan uji terintegrasi I1 (sintetis)"

    envelope = create_note(text, km, private_key)
    # Envelope berisi metadata kunci; tanda tangan tidak terlihat di luar ciphertext.
    assert envelope["version"] == 1
    assert envelope["scheme"] == "ed25519+aes-256-gcm"
    assert isinstance(envelope["key_version"], int)
    assert "msg" not in envelope and "sig" not in envelope

    assert open_note(envelope, km, public_key) == text


def test_i2_tampered_ciphertext_rejected(setup):
    """I2 Negatif: ciphertext diubah satu byte -> open ditolak (GCM gagal)."""
    km, private_key, public_key = setup
    envelope = create_note("catatan I2", km, private_key)

    tampered = copy.deepcopy(envelope)
    tampered["ciphertext"] = flip_hex_byte(tampered["ciphertext"])
    with pytest.raises(SecureFlowError, match="Dekripsi gagal"):
        open_note(tampered, km, public_key)


def test_i3_tampered_signature_decrypt_ok_but_verify_fails(setup):
    """I3 Negatif: tanda tangan diubah -> dekripsi sukses, verifikasi gagal -> ditolak."""
    km, private_key, public_key = setup
    text = "catatan I3"
    envelope = create_note(text, km, private_key)

    # Dekripsi manual payload dalam (bagian simetris masih sah),
    # lalu ubah tanda tangan sebelum verifikasi ulang via open_note.
    payload = json.loads(
        DataEncryptor_decrypt(km, envelope).decode("utf-8")
    )
    sig = bytearray(base64.b64decode(payload["sig"]))
    sig[0] ^= 0x01
    payload["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
    re_encrypted = re_encrypt(km, json.dumps(payload, separators=(",", ":"), sort_keys=True))

    with pytest.raises(SecureFlowError, match="Verifikasi tanda tangan gagal"):
        open_note(re_encrypted, km, public_key)

    # Sanity check: pesan utuh diverifikasi False setelah tanda tangan diubah.
    assert verify_data(public_key, bytes(sig), text.encode("utf-8")) is False


def test_i4_revoked_key_version_rejected(setup):
    """I4 Negatif: key_version sudah dicabut (revoke_key) -> open ditolak."""
    km, private_key, public_key = setup
    envelope = create_note("catatan I4", km, private_key)

    km.revoke_key(envelope["key_version"])
    with pytest.raises(SecureFlowError, match="telah dicabut"):
        open_note(envelope, km, public_key)


def test_i5_wrong_public_key_rejected(setup):
    """I5 Negatif: kunci publik verifikasi bukan milik penanda tangan -> ditolak."""
    km, private_key, _ = setup
    _, other_public = generate_signing_keypair()  # kunci publik pihak lain
    envelope = create_note("catatan I5", km, private_key)

    with pytest.raises(SecureFlowError, match="Verifikasi tanda tangan gagal"):
        open_note(envelope, km, other_public)


def test_i6_broken_envelope_rejected(setup):
    """I6 Negatif: envelope rusak / field hilang -> ditolak dengan pesan kesalahan."""
    km, private_key, public_key = setup
    envelope = create_note("catatan I6", km, private_key)

    missing_cipher = copy.deepcopy(envelope)
    missing_cipher.pop("ciphertext")
    with pytest.raises(SecureFlowError, match="Field envelope hilang"):
        open_note(missing_cipher, km, public_key)

    bad_version = copy.deepcopy(envelope)
    bad_version["version"] = 99
    with pytest.raises(SecureFlowError, match="Versi atau skema"):
        open_note(bad_version, km, public_key)

    with pytest.raises(SecureFlowError):
        open_note("bukan-dict", km, public_key)


# --- helpers (hanya untuk menyusun kasus uji negatif I3) ---


def DataEncryptor_decrypt(km, envelope):
    """Dekripsi helper memakai DataEncryptor yang sudah ada."""
    from app.crypto import DataEncryptor

    return DataEncryptor(km).decrypt_payload(
        {
            "key_version": envelope["key_version"],
            "nonce": envelope["nonce"],
            "ciphertext": envelope["ciphertext"],
        }
    )


def re_encrypt(km, payload_text: str) -> dict:
    """Enkripsi ulang payload dalam dengan kunci versi yang masih ada."""
    from app.crypto import DataEncryptor

    encrypted = DataEncryptor(km).encrypt_payload(payload_text.encode("utf-8"))
    return {
        "version": 1,
        "scheme": "ed25519+aes-256-gcm",
        "key_version": encrypted["key_version"],
        "nonce": encrypted["nonce"],
        "ciphertext": encrypted["ciphertext"],
    }
