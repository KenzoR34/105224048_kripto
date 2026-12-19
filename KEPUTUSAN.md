# Keputusan Keamanan — Tugas 2 (v0.2)

## Kebutuhan
Catatan perlu dirahasiakan dan perubahan ciphertext/metadata atau penggunaan kunci salah harus terdeteksi. Masukan tidak valid harus ditolak.

## Mekanisme
Memakai AES-256-GCM melalui pustaka terpelihara `cryptography` (`AESGCM`). AEAD menyediakan kerahasiaan dan autentikasi/integritas dalam satu mekanisme.

## Parameter
- **Kunci:** 256 bit (32 byte), dibuat dengan `AESGCM.generate_key(bit_length=256)` yang menggunakan sumber acak kriptografis sistem operasi (CSPRNG).
- **Penyimpanan kunci:** di luar repository: `%LOCALAPPDATA%\\SecureNotes\\aesgcm.key` pada Windows. Fallback sistem lain: `~/.local/share/secure-notes/aesgcm.key`. Jangan commit file kunci. Untuk produksi gunakan OS key store/secret manager.
- **Nonce:** 96 bit (12 byte), baru pada setiap enkripsi melalui `os.urandom(12)`. Nonce harus unik untuk setiap enkripsi dengan kunci yang sama.
- **AAD:** `secure-notes:v0.2`; tidak dienkripsi tetapi diautentikasi.
- **Tag:** 128 bit (16 byte), dibuat dan ditambahkan oleh `AESGCM` ke ciphertext; tag diverifikasi sebelum plaintext diberikan.
- **Format:** JSON berisi versi, nonce, ciphertext+tag, dan AAD; data biner dikodekan Base64.

## Validasi dan gagal tertutup
Menolak teks kosong/non-teks, kunci salah tipe/panjang, format atau versi tidak valid, AAD berubah, nonce tidak valid, dan ciphertext/tag tidak lengkap. Jika autentikasi gagal (data diubah atau kunci salah), dekripsi gagal dan plaintext tidak dikembalikan.

## Batasan
Kehilangan kunci membuat catatan tidak dapat dipulihkan. Keamanan file kunci bergantung pada izin akun/perangkat. Contoh ini untuk demonstrasi; produksi memerlukan kontrol akses, rotasi, dan pencadangan aman.

---

# Draf Keputusan — Checkpoint 3 Tugas 3: Pengelolaan Kunci (Eksperimen Pekan 11)

## Masalah, pengguna, ancaman, dan cara kerja

- **Masalah:** fitur enkripsi catatan hanya aman selama kuncinya dikelola dengan benar. Kunci yang dibangkitkan lemah, disimpan sembarangan, tidak pernah dirotasi/dicabut, atau ditinggalkan di disk setelah tidak dipakai membuat seluruh kerahasiaan catatan jatuh meskipun algoritma enkripsinya kuat.
- **Pengguna:** pemilik catatan pada perangkatnya sendiri (prototipe akademik individual) — orang yang menulis dan membuka catatan terenkripsi serta bertanggung jawab atas berkas kunci di perangkatnya.
- **Ancaman yang dijawab:** (1) pembacaan file kunci oleh pihak/pemroses lain di perangkat (dijawab penyimpanan di luar repository + akses file dibatasi); (2) kunci kompromi yang terus dipakai (dijawab rotasi + pencabutan gagal tertutup); (3) kunci sisa yang dapat dipulihkan forensik dari disk atau memori setelah dianggap terhapus (dijawab pemusnahan aman: overwrite + zeroing); (4) penggunaan ulang nonce (dijawab nonce baru dari `os.urandom` per enkripsi).
- **Cara kerja (terintegrasi dengan produk):** fitur enkripsi catatan memakai kunci yang dikelola `KeyManager` (versi, rotasi, pencabutan); envelope menyimpan `key_version` sehingga catatan lama tetap terbuka setelah rotasi, sementara kunci yang dicabut menolak dekripsi. Eksperimen (`eksperimen_key_management.py`) menjalankan seluruh siklus hidup kunci dan menjadi bukti cara kerja yang diikat keputusan ini.

## Kebutuhan

Fitur enkripsi catatan Secure Notes memakai kunci simetris AES-256 dan pasangan Ed25519. Kuncinya harus dikelola sepanjang **siklus hidup** mengikuti kerangka NIST SP 800-57 Part 1 dan OWASP Key Management Cheat Sheet:

1. **Pembangkitan** — kunci dibangkitkan dari CSPRNG sistem operasi (`AESGCM.generate_key(256)`, `Ed25519PrivateKey.generate()`); tidak ada kunci statis/konstan.
2. **Penyimpanan** — kunci disimpan di luar repository (`%LOCALAPPDATA%\SecureNotes\...`), tidak pernah di-commit, dengan akses file dibatasi ke akun pemilik (POSIX `0600`; Windows memakai ACL akun pengguna secara bawaan).
3. **Penggunaan** — kunci dipakai enkripsi/dekripsi AES-256-GCM (nonce 12 byte baru per enkripsi) dan penandatanganan/verifikasi Ed25519.
4. **Rotasi** — `KeyManager.rotate_key()` membangkitkan kunci baru dan menjadikannya aktif; kunci lama masih tersedia untuk membuka catatan yang dibuat sebelum rotasi (setiap envelope menyimpan `key_version`).
5. **Pencabutan** — `KeyManager.revoke_key(version)` menghapus kunci; dekripsi data dengan kunci yang dicabut ditolak (gagal tertutup).
6. **Pemusnahan** — saat kunci tidak lagi diperlukan, file kunci dimusnahkan secara aman (overwrite beberapa pass lalu dihapus) dan sisa kunci di memori di-nol-kan (zeroing buffer).

Kebutuhan khusus yang mendorong eksperimen: status quo belum memiliki tahap **pemusnahan** dan pembatasan akses file belum dieksplisitkan, padahal kunci kompromi/kunci sisa di disk adalah risiko nyata dalam kerangka NIST/OWASP.

## Alternatif yang dibandingkan

**Alternatif A — Status quo (KeyManager terversi + file kunci tanpa pemusnahan aman).**
Kunci simetris dikelola in-memory oleh `KeyManager` (rotasi + pencabutan), kunci Ed25519 berupa file PEM di folder signing di luar repository. Tidak ada prosedur pemusnahan aman: file kunci lama/placeholder dihapus biasa (`unlink`), dan buffer kunci bisa tetap ada di memori.

**Alternatif B — Status quo + tahap pemusnahan aman dan penyimpanan dengan akses dibatasi.**
Semua kemampuan A, ditambah: (1) `store_*` menyimpan file kunci dengan akses dibatasi; (2) `destroy_key_file()` melakukan overwrite beberapa pass dengan data acak + `fsync` sebelum menghapus file; (3) `zeroize_buffer()` meng-nol-kan buffer kunci simetris di memori setelah kunci tidak dipakai. Implementasi prototipe murni Python (`os.urandom`, `r+b`, `fsync`), tanpa dependensi baru.

## Kriteria perbandingan

| Kriteria | A (status quo) | B (A + pemusnahan aman) |
|---|---|---|
| Ketepatan konsep siklus hidup (NIST 800-57: generate–store–use–rotate/revoke–destroy) | ❌ tahap destroy tidak ada | ✅ enam tahap lengkap |
| Risiko kunci sisa di disk setelah pencabutan | Ada — file dihapus biasa, isi dapat dipulihkan oleh alat forensik | Kecil — isi di-overwrite sebelum dihapus (best effort pada SSD/sistem file copy-on-write) |
| Risiko kunci sisa di memori | Ada — buffer kunci dirilis ke GC tanpa penghapusan eksplisit | Kecil — buffer di-nol-kan secara eksplisit |
| Kompleksitas implementasi | Rendah (sudah jadi) | Rendah–sedang (~60 baris Python murni, tanpa dependensi baru) |
| Kompatibilitas dengan CP1/CP2 | ✅ tidak berubah | ✅ tidak berubah (fungsi kripto yang ada tidak disentuh; eksperimen berdiri sendiri) |
| Dampak terhadap data lama saat rotasi | Tetap aman (kunci lama tersimpan terversi) | Tetap aman (perilaku rotasi tidak berubah) |
| Kesesuaian untuk prototipe akademik | Cukup | Lebih baik — mendemonstrasikan seluruh tahap yang dituntut checkpoint |

## Keputusan

Dipilih **Alternatif B**, diimplementasikan pada `eksperimen_key_management.py` dengan uji `tests/test_key_lifecycle.py` (K1–K6 + siklus end-to-end). Alasan:

1. Menuntaskan kebutuhan siklus hidup 6 tahap yang diminta checkpoint (ketepatan konsep NIST/OWASP) tanpa mengubah perilaku fungsi kripto yang sudah ada di CP1/CP2.
2. Pemusnahan aman menutup celah nyata pada tahap akhir siklus hidup kunci, dengan biaya implementasi kecil dan risiko serendah alternatif lain.
3. Rotasi/pencabutan terversi dari `KeyManager` dipertahankan karena sudah teruji dan memberi data lama tetap terbuka sementara kunci dicabut gagal tertutup.

**Alternatif yang tidak dipilih:** OS keystore/DPAPI Windows untuk penyimpanan kunci — dari sisi keamanan lebih baik, tetapi menambah dependensi/kompleksitas dan mengikat eksperimen ke platform Windows saja; dicatat sebagai langkah lanjutan untuk versi produksi.

## Eksperimen yang berjalan

```powershell
python eksperimen_key_management.py   # demo 6 tahap siklus hidup kunci
python -m pytest -v                   # uji otomatis K1–K6 + end-to-end
```

Output per tahap dicetak (pembangkitan → penyimpanan → penggunaan → rotasi → pencabutan → pemusnahan); file kunci eksperimen dibuat di folder temporer sementara dan tidak pernah masuk repository.

## Rujukan

- NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management: Part 1 — General.
- OWASP Key Management Cheat Sheet.
