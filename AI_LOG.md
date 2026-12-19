# AI Log

- **Alat:** ChatGPT (OpenAI).
- **Tujuan:** Membantu rancangan contoh AEAD AES-256-GCM, dokumentasi keputusan, dan pengujian.
- **Ringkasan perintah:** Meminta implementasi AEAD dengan parameter terdokumentasi, validasi masukan, kunci di luar repository, dan uji manipulasi ciphertext/AAD serta kunci salah.
- **Bagian yang dipakai/diubah:** Draf `secure_notes.py`, `test_secure.py`, dan `KEPUTUSAN.md` dibuat dengan bantuan AI; tinjau dan sesuaikan sebelum dikumpulkan.
- **Cara memeriksa:** Jalankan `python -m unittest -v`, baca dokumentasi `cryptography` untuk `AESGCM`, cek lokasi kunci di luar repository dan pastikan tidak ada secrets yang masuk Git.
- **Data uji:** Data sintetis, bukan data pribadi.

## Entri Checkpoint 3 Tugas 3 (Eksperimen Pekan 11 — Pengelolaan Kunci)

- **Alat:** OpenCode (GLM).
- **Tujuan:** Membantu menyusun eksperimen siklus hidup kunci (pembangkitan, penyimpanan, penggunaan, rotasi, pencabutan, pemusnahan) dan draf perbandingan dua alternatif pada `KEPUTUSAN.md`.
- **Ringkasan perintah:** Diminta merancang skrip eksperimen yang berjalan (`eksperimen_key_management.py`) dengan tahap-tahap mengikuti NIST SP 800-57 dan OWASP Key Management Cheat Sheet, memakai fungsi `KeyManager`/`DataEncryptor` yang sudah ada tanpa mengubahnya, ditambah uji pytest per tahap serta perbandingan alternatif A (status quo) vs B (status quo + pemusnahan aman).
- **Bagian yang dipakai/diubah:** Draf `eksperimen_key_management.py`, `tests/test_key_lifecycle.py`, bagian "Draf Keputusan" pada `KEPUTUSAN.md`, serta `demo_tugas3.py` (demonstrasi Bagian A dan B untuk pengumpulan Tugas 3) dibuat dengan bantuan AI; mahasiswa meninjau, menjalankan, dan memverifikasi hasilnya.
- **Cara memeriksa:** Jalankan `python eksperimen_key_management.py` (output 6 tahap tercetak), jalankan `python -m pytest -v` (27 passed), baca rujukan NIST/OWASP untuk mencocokkan terminologi tahap, dan pastikan tidak ada file kunci yang masuk Git.
- **Data uji:** Data sintetis; file kunci eksperimen dibuat di folder temporer dan dihapus setelah eksperimen.
