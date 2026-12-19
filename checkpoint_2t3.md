# Checkpoint 2 Tugas 3 — Integrasi Alur Utama (Secure Notes)

Repository: https://github.com/KenzoR34/105224048_kripto (cabang `cp`)
Commit yang diperiksa: https://github.com/KenzoR34/105224048_kripto/commit/76aa6f05e8f91d3f7b1caf9cb33e03e62a6cf74f

## 1. Alur data terintegrasi (masukan → proses → keluaran)

Mekanisme: **hybrid sign-then-encrypt** — tanda tangan Ed25519 dibuat di atas plaintext, kemudian `{pesan, tanda tangan}` dienkripsi AES-256-GCM sehingga tanda tangan ikut terenkripsi.

### Alur CREATE (buat catatan)

```
Masukan: teks catatan (string non-kosong)
  → 1. Validasi masukan (teks non-kosong; kunci privat Ed25519 valid)
  → 2. Tanda tangani plaintext: sign_data(private_key, text.encode("utf-8"))  [Bagian A, Ed25519]
  → 3. Gabungkan payload dalam {msg: base64(plaintext), sig: base64(signature)} sebagai JSON bytes
  → 4. Enkripsi AES-256-GCM dengan kunci AKTIF dari KeyManager [Bagian B]:
       nonce 12 byte baru via os.urandom, key_version disimpan
  → 5. Bungkus envelope
Keluaran: envelope JSON
  {version, scheme, key_version, nonce, ciphertext}   (biner = hex, konvensi DataEncryptor)
```

### Alur OPEN (buka catatan)

```
Masukan: envelope JSON
  → 1. Validasi struktur envelope (version, scheme, field lengkap)
  → 2. Ambil kunci sesuai key_version: get_key_by_version
       → jika dicabut/tidak ada: TOLAK (gagal tertutup)
  → 3. Dekripsi AES-GCM (tag divalidasi)
       → jika ciphertext/nonce/tag tidak valid: TOLAK, tidak ada plaintext
  → 4. Parse payload dalam; verifikasi tanda tangan:
       verify_data(public_key, sig, msg)  [Bagian A]
       → jika False (tanda tangan diubah / kunci publik salah): TOLAK
  → 5. Dekode teks UTF-8
Keluaran: teks asli HANYA jika dekripsi DAN verifikasi sukses;
kegagalan apa pun menghasilkan pesan kesalahan (SecureFlowError), bukan teks.
```

### Alasan pemilihan mekanisme dan urutan

- **Ed25519 (Bagian A)** memberi integritas + autentikasi asal: hanya pemegang kunci privat yang dapat membuat tanda tangan yang valid, tetapi tanda tangan **tidak menyembunyikan isi**.
- **AES-256-GCM (Bagian B)** memberi kerahasiaan + autentikasi/integritas ciphertext; nonce 12 byte baru per enkripsi mencegah penggunaan ulang nonce dengan kunci sama.
- **Urutan sign-then-encrypt** (bukan encrypt-then-sign) dipilih agar:
  1. tanda tangan **tidak terlihat pihak luar** (ikut terenkripsi, tidak membocorkan metadata identitas);
  2. penerima memverifikasi keaslian catatan **sebelum membaca isi** — kegagalan apa pun menghentikan alur dan plaintext tidak pernah diberikan;
  3. komposisi aman: AEAD mendeteksi ubahan ciphertext/tag, Ed25519 mengikat isi ke pemegang kunci privat.
- Keduanya memakai fungsi yang sudah ada (`app/crypto.py`, `app/key_manager.py`); tidak ada kriptografi yang ditulis ulang. Modul alur: `app/secure_flow.py` (`create_note`, `open_note`); uji: `tests/test_secure_flow.py`.

## 2. Tabel peran kunci

| Kunci | Peran | Pemilik | Tempat simpan |
|---|---|---|---|
| Kunci privat Ed25519 | Menandatangani catatan (membuat tanda tangan atas plaintext); tidak boleh dibagikan | Pemilik perangkat/pemilik catatan | `%LOCALAPPDATA%\SecureNotes\signing\ed25519_private.pem` (di luar repository) |
| Kunci publik Ed25519 | Memverifikasi tanda tangan saat open (pemeriksa memastikan catatan utuh dan berasal dari pemegang kunci privat) | Pasangan dari kunci privat penanda tangan | Folder `signing` yang sama (`ed25519_public.pem`); didistribusikan lewat kanal tepercaya |
| Kunci simetris AES-256 (KeyManager) | Enkripsi/dekripsi isi catatan ({msg, sig}) dengan AES-256-GCM | Aplikasi (KeyManager) | Manajemen terversi di memori/lokasi kunci di luar repository; rotasi (`rotate_key`) + pencabutan (`revoke_key`); versi dirujuk tiap envelope lewat `key_version` |

Tidak ada secrets di repository; semua kunci dan data uji bersifat sintetis/in-memory.

## 3. Hasil sementara skenario uji

Target minimal 5 skenario, minimal 4 berhasil — hasil: **6/6 PASSED**.

| ID | Deskripsi | Hasil aktual |
|---|---|---|
| I1 | Positif: create lalu open catatan normal | PASSED — teks kembali sama; envelope tidak memuat tanda tangan polos; verifikasi valid |
| I2 | Negatif: ciphertext diubah satu byte → open ditolak | PASSED — autentikasi GCM gagal, ditolak ("Dekripsi gagal"), tanpa plaintext |
| I3 | Negatif: tanda tangan diubah → dekripsi sukses tapi verifikasi gagal | PASSED — ditolak ("Verifikasi tanda tangan gagal") |
| I4 | Negatif: key_version sudah dicabut (revoke_key) | PASSED — ditolak ("telah dicabut atau tidak ditemukan") |
| I5 | Negatif: kunci publik verifikasi bukan milik penanda tangan | PASSED — ditolak ("Verifikasi tanda tangan gagal") |
| I6 | Negatif: envelope rusak / field hilang | PASSED — ditolak dengan pesan kesalahan jelas |

Semua kegagalan bersifat **gagal tertutup**: tidak ada plaintext (sebagian atau seluruhnya) yang bocor saat langkah manapun gagal.

Output pytest lengkap (`python -m pytest -v`, 19 passed — 13 uji CP1 + 6 skenario I1–I6):

```
============================= test session starts =============================
platform win32 -- Python 3.15.1, pytest-9.2.0, pluggy-1.7.0
rootdir: ...\secure-notes-kriptografi
collected 19 items

test_secure.py::SecureNotesTests::test_empty_input_rejected PASSED       [  5%]
test_secure.py::SecureNotesTests::test_encrypt_decrypt_round_trip PASSED [ 10%]
test_secure.py::SecureNotesTests::test_invalid_key_length_rejected PASSED [ 15%]
test_secure.py::SecureNotesTests::test_modified_aad_rejected PASSED      [ 21%]
test_secure.py::SecureNotesTests::test_modified_ciphertext_rejected PASSED [ 26%]
test_secure.py::SecureNotesTests::test_wrong_key_rejected PASSED         [ 31%]
tests/test_bagian_a.py::test_a1_valid_signature PASSED                   [ 36%]
tests/test_bagian_a.py::test_a2_tampered_payload_negative PASSED         [ 42%]
tests/test_bagian_a.py::test_a3_wrong_public_key PASSED                  [ 47%]
tests/test_bagian_a.py::test_a4_tampered_signature PASSED                [ 52%]
tests/test_bagian_a.py::test_a5_empty_payload PASSED                     [ 57%]
tests/test_bagian_b.py::test_b1_encrypt_decrypt_with_rotation PASSED     [ 63%]
tests/test_bagian_b.py::test_b2_revoked_key_decryption_negative PASSED   [ 68%]
tests/test_secure_flow.py::test_i1_positive_create_then_open_round_trip PASSED [ 73%]
tests/test_secure_flow.py::test_i2_tampered_ciphertext_rejected PASSED   [ 78%]
tests/test_secure_flow.py::test_i3_tampered_signature_decrypt_ok_but_verify_fails PASSED [ 84%]
tests/test_secure_flow.py::test_i4_revoked_key_version_rejected PASSED   [ 89%]
tests/test_secure_flow.py::test_i5_wrong_public_key_rejected PASSED      [ 94%]
tests/test_secure_flow.py::test_i6_broken_envelope_rejected PASSED       [100%]

============================= 19 passed in 0.16s ==============================
```

## 4. Catatan

- Tidak dibuat tag `v0.3` (dibuat saat pengumpulan Tugas 3 pekan 13).
- Perubahan file: tambah `app/secure_flow.py`, `tests/test_secure_flow.py`, `checkpoint_2t3.md`; tidak mengubah `secure_notes.py`, `README.md`, `KEPUTUSAN.md`, atau perilaku fungsi kripto yang sudah ada.
