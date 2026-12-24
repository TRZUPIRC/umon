# TrzUp (com.upirc.trzup)
Pengembangan Android dari ponsel: repositori GitHub, TRZBuild, agen AI dengan pratinjau Keep/Discard.

## Fitur

### Repositori dan pengaturan
- Daftar repositori tersimpan di panel kiri (tambah, ubah, hapus)
- Token GitHub terenkripsi per repositori, token umum opsional sebagai cadangan
- Buat repo baru dari templat: Android (Compose + workflow build APK) atau web statis
- Repositori kosong: commit pertama (README.md) dibuat dari aplikasi setelah konfirmasi
- Cadangkan dan pulihkan pengaturan (repo, aturan proyek, task, token, profil AI) ke file terenkripsi kata sandi

### Tampilan
- Tab Chat, File, dan Perubahan untuk tiap repositori; task dan aturan dibuka dari Chat lewat tombol + di samping kotak ketik
- Rincian token (input, output, cache tulis, cache baca) per perintah di Chat dan per profil AI
- Baris status: token GitHub, model AI aktif, token AI terpakai, tanda kuota habis, cabang aktif
- Tema di Theme.kt (warna, bentuk, tipografi, header, panel dialog)
- Percakapan dan daftar belum di-Keep tetap tersimpan setelah aplikasi ditutup atau layar diputar
- Dua garis tipis RAM dan CPU di semua tab, merah mulai 80%; saat memori merah muncul tombol Keep semua, Commit, dan Bersihkan chat
- Tombol aksi berjajar tiga per baris dengan warna berbeda

### File dan editor
- Penjelajah file; file dibuka sebagai pop-up di atas tab; tombol Kembali dan Home di dalam folder, ukuran file, dan isi folder
- Editor kode dengan draf lokal otomatis, undo, redo, dan cari dalam file
- Baris tombol simbol, tab, dan panah kursor di atas keyboard
- Highlight baris baru (hijau) dan baris yang diganti atau dihapus (merah)
- Lompat ke definisi simbol
- Cari dan ganti di seluruh repo, dengan pratinjau dan pilihan per file
- Upload file dari perangkat (maks. 5 MB per file)
- Ganti nama dan hapus file
- Impor ZIP proyek (maks. 5 MB per file, 20 MB dan 300 file berubah)
- Impor ZIP bisa langsung commit dan push (bisa dimatikan); bila push gagal, impor bisa dibatalkan atau disimpan sebagai draf
- ZIP & Rilis: hanya dari commit bersih (tanpa draf atau commit yang belum digabung), dengan cek kelengkapan, jumlah file, folder, dan ukuran; unduh atau jadikan GitHub Release berversi
- Ringkasan jumlah file, folder, dan ukuran di tab File
- Tampilan README seperti di GitHub (ikon ⓘ di bar atas), dengan tombol Salin di blok kode dan tautan dibuka di browser
- Riwayat cadangan per file

### AI
- Daftar model berwarna, versi terbaru di atas per keluarga, dengan ukuran konteks bila diberi server
- Task, chat, draf, dan peta proyek terpisah per repo
- Kena limit, key ditolak, atau server error: pindah otomatis ke profil API lain; bila semua habis, mode salin-tempel ke AI web
- Mode AI Web (tombol Web di chat): pilih file, salin perintah lengkap, tempel balasan jadi draf Keep/Discard, perintah perbaikan, dan sambung ke task Riset
- Profil API tanpa batas (Gemini, Groq, OpenRouter, Claude, Cerebras, NVIDIA, Mistral, Cohere), cukup tempel key; pilihan Lainnya untuk API kompatibel OpenAI (alamat https + key): satu aktif, hitung token, tanda kuota habis
- Indeks ringan dan pencarian konteks
- Chat per repositori: AI memilih, mengubah, dan membuat file sebagai draf; bila gagal tidak mengubah file
- Panel agen dengan diff Keep/Discard
- Mode Rencana: AI menjelaskan langkah dulu, draf ditulis setelah disetujui
- Titik pulih: kembalikan semua file ke keadaan sebelum perintah AI
- Gambar referensi di chat (maks. 3, butuh model vision)
- Gambar aset dari chat, disimpan sebagai draf (bawaan assets/) dan dipakai AI di kode
- Aturan proyek disimpan di HP (panel Task & aturan); AGENTS.md di repo hanya dipakai bila aturan di HP kosong (maks. 20.000 karakter)
- Tombol "Kerjakan task berikutnya": mengerjakan task pertama yang belum dicentang di panel Task & aturan
- Pemeriksaan dasar usulan AI sebelum Keep
- Perbaikan dari log build, termasuk siklus otomatis untuk semua file yang error
- Penjelas error umum tanpa AI, plus "Jelaskan dengan AI" untuk log build

- Tab Riset: task dan catatan per repo disimpan di aplikasi (tambah, edit, hapus, atau disusun AI), bukan sebagai file di repo
- Peta proyek padat (folder, file, simbol) dibuat di HP dan selalu ikut di setiap perintah chat
- Susunan perintah chat: aturan, format balasan, dan peta di depan, lalu isi file, perintah paling akhir; untuk Claude dua bagian pertama di-cache (5 menit)
- Blok yang gagal diterapkan di Chat (SEARCH tidak cocok, hasil rusak, file belum dibaca, dan sejenisnya) diminta ulang otomatis satu kali, hanya untuk file yang gagal; bila masih gagal tidak ada file yang diubah
- Aturan hemat token di setiap perintah
- File di atas 30.000 karakter (sampai 500.000) dikirim potongan yang relevan saja di Chat (maks. 16.000 karakter per file); file yang dibaca sebagian tidak bisa ditimpa utuh
- Effort Claude: Normal (medium) atau Hemat (low) lewat tombol + di chat; pilih file, pesan commit, dan penjelas log selalu low
- Claude memakai API asli (/v1/messages) secara streaming; penyedia lain tetap lewat API kompatibel OpenAI

### Git dan GitHub
- Daftar draf di tab Perubahan: lihat diff, buang per file, commit dan push banyak file
- Saran pesan commit dari AI
- Penyelesai bentrok per file: Gabungkan, Pakai punyaku, atau Pakai dari GitHub
- Riwayat commit dan diff; batalkan commit mana pun sebagai commit baru
- Riwayat per file dan blame per baris
- Daftar, buat, dan ganti cabang; draf tersimpan per cabang
- Git mode aman: cabang salinan, gabungkan, batalkan commit
- Pull request: daftar, buat, lihat diff, komentar, dan merge
- Issues terbuka, bisa dijadikan isi kotak chat
- Kelola secrets GitHub Actions

### Build, pratinjau, dan terbit
- Build APK debug lewat GitHub Actions, dengan status, unduh, pasang, dan notifikasi selesai
- Pratinjau web offline (HTML, CSS, JavaScript; kode sisi server tidak dijalankan)
- Simulasi layar HP, tablet, dan desktop, plus mode mendatar; tombol layar dan console di bar atas, console tampil terpisah
- SQLite di Pratinjau (sql.js/WASM) dengan panel console
- Server lokal Node.js dan PHP lewat Termux (dijalankan manual)
- Terbitkan web statis ke GitHub Pages

### Pengaman
- File belum di-Keep tidak ikut commit
- Konfirmasi sebelum menghapus file, repositori, profil AI, token, dan draf
- Peringatan kebocoran key sebelum commit dan sebelum kirim ke AI
- Pratinjau crash tidak menutup aplikasi; log crash bisa disalin

## Batas
Maksimal 8 file per perintah AI, total 150.000 karakter terkirim. Panel agen, perbaikan otomatis, dan mode AI Web tetap mengirim file utuh, maksimal 60.000 karakter per file.
