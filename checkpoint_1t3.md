# Checkpoint 1 Tugas 3 — Integrasi Kunci Publik (Secure Notes)

## Produk dan kebutuhan

Secure Notes adalah prototipe CLI untuk mengenkripsi catatan teks. Checkpoint ini menambahkan alur tanda tangan digital agar aplikasi dapat memeriksa integritas pesan dan memastikan tanda tangan dibuat oleh pemegang kunci privat yang cocok dengan kunci publik pemeriksa.

## Mekanisme yang dipilih

Dipilih **Ed25519** melalui pustaka `cryptography`, dengan memanfaatkan fungsi yang sudah ada di `app/crypto.py`:
- `generate_signing_keypair()` membangkitkan pasangan kunci.
- `sign_data(private_key, data)` membuat tanda tangan menggunakan kunci privat.
- `verify_data(public_key, signature, data)` memeriksa tanda tangan menggunakan kunci publik.

Alur demonstrasi terdapat pada `checkpoint1_demo.py`. Program menandatangani pesan sintetis, memverifikasi pesan asli, lalu mencoba memverifikasi pesan yang sudah diubah.

Tanda tangan digital memberi bukti integritas dan penguasaan kunci privat; tanda tangan **tidak mengenkripsi atau menyembunyikan isi pesan**. Identitas penanda tangan tetap perlu diikat ke kunci publik melalui distribusi/registrasi kunci yang tepercaya.

## Tabel peran kunci produk

| Kunci | Peran | Pemilik | Tempat simpan |
|---|---|---|---|
| Kunci privat Ed25519 | Membuat tanda tangan digital; tidak boleh dibagikan | Pemilik Secure Notes/perangkat yang melakukan penandatanganan | Di luar repository: Windows `%LOCALAPPDATA%\\SecureNotes\\signing\\ed25519_private.pem`; macOS/Linux `~/.local/share/secure-notes/signing/ed25519_private.pem` |
| Kunci publik Ed25519 | Memverifikasi tanda tangan; boleh dibagikan kepada pemeriksa | Pasangan kunci milik penanda tangan | Di luar repository pada demo: folder `signing` yang sama, file `ed25519_public.pem`; dalam penggunaan bersama didistribusikan melalui kanal tepercaya |

## Cara menjalankan

```powershell
python -m pip install -r requirements.txt
python checkpoint1_signature_demo.py
python -m pytest -v
```

Jika pytest belum tersedia, pasang dengan `python -m pip install pytest`.

## Hasil yang diharapkan

- Pesan asli diverifikasi `True`.
- Pesan yang diubah diverifikasi `False`.
- Tanda tangan dari kunci privat lain ditolak.
- Tanda tangan yang bit-nya diubah ditolak.
- Ed25519 juga dapat menandatangani pesan kosong; ini perilaku algoritma yang valid, bukan pesan aplikasi yang direkomendasikan.

## Catatan keamanan

- Kunci dibangkitkan menggunakan generator Ed25519 dari pustaka `cryptography` (keacakan kriptografis dari sistem operasi).
- Kunci privat disimpan di luar repository dan jangan pernah di-commit. Pada sistem POSIX, demo membatasi permission file privat menjadi `0600`; di Windows, batasi akses melalui permission akun pengguna.
- Demo menyimpan kunci privat PEM tanpa enkripsi password agar sederhana untuk latihan. Untuk aplikasi nyata, gunakan OS keystore/secret manager dan perlindungan akses yang sesuai.
- Kunci publik harus didapat dari sumber tepercaya agar pemeriksa tahu kunci itu benar milik penanda tangan.
- Gunakan data sintetis, bukan data pribadi/rahasia.
