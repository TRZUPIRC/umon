"""Indonesian text for interactive commands (`umon web`, `umon setup`). Call sites keep their English strings;
each whole line is matched and replaced when language=id. Unmatched text stays as it is."""
import re

from .cli_cfg import load_cfg

# (full-line pattern without leading spaces, replacement). Leading and trailing spaces of a line are kept.
LINES = (
    # umon web
    (r"Web UI will be reachable from", "Web UI akan bisa diakses dari"), (r"your network or the internet\.", "jaringan Anda atau internet."),
    (r"\+ Monitor from phone/browser", "+ Pantau dari HP/browser"), (r"- Login page is exposed", "- Halaman login terbuka"),
    (r"- Without TLS, password can be", "- Tanpa TLS, kata sandi bisa"), (r"sniffed", "disadap"),
    (r"Stay safe: use a strong", "Agar aman: pakai kata sandi"), (r"password, then run", "yang kuat, lalu jalankan"),
    (r"Turn off: umon web off", "Matikan: umon web off"),
    (r"Please answer y or n\.", "Jawab y atau n."), (r"Web port \[(\d+)\]:", r"Port web [\1]:"),
    (r"Enter a number from 1024 to 65535\.", "Masukkan angka 1024 sampai 65535."),
    (r"Use tunnel/proxy\?", "Pakai tunnel/proxy?"), (r"Enable TLS \(HTTPS\)\?", "Aktifkan TLS (HTTPS)?"),
    (r"\(self-signed: browser may warn", "(self-signed: browser bisa"), (r"or refuse\)", "memperingatkan/menolak)"),
    (r"\[FAIL\] Port must be 1024-65535", "[FAIL] Port harus 1024-65535"),
    (r"\[FAIL\] Cannot create TLS certificate: (.*)", r"[FAIL] Sertifikat TLS gagal dibuat: \1"),
    (r"Install openssl, or accept plain HTTP: umon web tls off", "Pasang openssl, atau pakai HTTP: umon web tls off"),
    (r"\[OK\] Web panel ON (.*)", r"[OK] Panel web ON \1"), (r"Open: (.*)", r"Buka: \1"),
    (r"Warning: HTTP is not encrypted\.", "Awas: HTTP tidak dienkripsi."),
    (r"Self-signed: browser will warn\.", "Self-signed: browser akan memperingatkan."),
    (r"\[OK\] Web panel OFF\. Status page stays online on port (\d+)\.", r"[OK] Panel web OFF. Halaman status tetap online di port \1."),
    (r"Status page: ONLINE (.*)", r"Halaman status: ONLINE \1"),
    (r"Status page: NOT LISTENING \(check logs/web\.log\)", "Halaman status: TIDAK AKTIF (cek logs/web.log)"),
    (r"Web panel  : (ON|OFF)", r"Panel web  : \1"),
    # umon setup
    (r"SETUP TIME / TIME ZONE", "SETUP WAKTU / ZONA WAKTU"), (r"Zone   : (.*)", r"Zona   : \1"), (r"Time   : (.*)", r"Waktu  : \1"),
    (r"Change : (.*)", r"Ubah   : \1"),
    (r"\[TIME\] Invalid zone '(.*)' \(examples: (.*)\)\.", r"[TIME] Zona '\1' tidak valid (contoh: \2)."),
    (r"\[TIME\] Set to (.*)", r"[TIME] Diatur ke \1"), (r"SETUP TELEGRAM BOT", "SETUP BOT TELEGRAM"),
    (r"Token  : installed \(systemd env\)", "Token  : terpasang (env systemd)"), (r"Token  : not set", "Token  : belum diisi"),
    (r"Token  : set", "Token  : sudah diisi"), (r"ChatID : not set", "ChatID : belum diisi"),
    (r"\[TG\] Telegram integration disabled\.", "[TG] Integrasi Telegram dimatikan."),
    (r"\[FAIL\] Config not saved \(run with sudo\)\.", "[FAIL] Config tidak tersimpan (pakai sudo)."),
    (r"\[TG\] Token saved\.", "[TG] Token disimpan."),
    (r"\[TG\] Token & Chat ID saved; notifications on\.", "[TG] Token & Chat ID disimpan; notifikasi aktif."),
    (r"Chat ID missing: (.*)", r"Chat ID belum ada: \1"), (r"\[CLOUD\] Test result: (.*)", r"[CLOUD] Hasil tes: \1"),
    (r"\[CLOUD\] Test failed: (.*)", r"[CLOUD] Tes gagal: \1"), (r"\[CLOUD\] Cloud integration disabled\.", "[CLOUD] Integrasi cloud dimatikan."),
    (r"\[CLOUD\] Cloud URL saved\.", "[CLOUD] URL cloud disimpan."), (r"ALERT THRESHOLD SETUP", "SETUP BATAS PERINGATAN"),
    (r"\[ALERT\] Thresholds set: (.*)", r"[ALERT] Batas diatur: \1"),
    (r"\[ALERT\] Enter valid percentages \((.*)\)\.", r"[ALERT] Isi persentase yang valid (\1)."),
    (r"ACTIVE UMON CONFIGURATION", "KONFIGURASI UMON AKTIF"), (r"Alert  : (.*)", r"Batas  : \1"),
    (r"Submenu: setup (.*)", r"Submenu: setup \1"), (r"Options: (.*)", r"Pilihan: \1"),
    (r"Run this from a terminal: umon setup", "Jalankan dari terminal: umon setup"),
    (r"Change web account\?", "Ganti akun web?"), (r"Set up Telegram\?", "Atur Telegram?"), (r"Bot token:", "Token bot:"),
    (r"Cancelled\.", "Dibatalkan."), (r"Saved\.", "Tersimpan."),
    (r"Enable the web admin panel\? \(the status page is always on\)", "Aktifkan panel admin web? (halaman status selalu aktif)"),
    # umon web passwd
    (r"Use (\d+)-(\d+) characters\. For extra safety, turn on 'umon web 2fa on'\.", r"Pakai \1-\2 karakter. Agar lebih aman, aktifkan 'umon web 2fa on'."),
    (r"Umon username \[(.*)\]:", r"Username Umon [\1]:"), (r"Use 1-32 letters, digits, \. _ -", "Pakai 1-32 huruf, angka, . _ -"),
    (r"Umon password \((\d+)-(\d+)\):", r"Kata sandi Umon (\1-\2):"), (r"Repeat password:", "Ulangi kata sandi:"),
    (r"Passwords do not match\.", "Kata sandi tidak sama."), (r"\[OK\] Umon account saved: (.*)", r"[OK] Akun Umon disimpan: \1"),
    (r"Password must be (\d+)-(\d+) characters\.", r"Kata sandi harus \1-\2 karakter."),
    (r"Too easy to guess \(common word, name or repetition\)\. Try unrelated words or mix in other characters\.",
     "Terlalu mudah ditebak (kata umum, nama, atau berulang). Pakai kata acak atau campur karakter lain."),
    # umon web 2fa | allow | audit | metrics
    (r"\[FAIL\] refused: cannot be set or read from the bot", "[FAIL] ditolak: tidak bisa diatur/dibaca dari bot"),
    (r"\(audit is empty\)", "(log audit kosong)"), (r"Metrik Prometheus: (.*)", r"Metrik Prometheus: \1"),
    (r"\[FAIL\] guard file is corrupt: the web refuses everything\. Recover: umon web 2fa off",
     "[FAIL] file guard rusak: web menolak semua akses. Pulihkan: umon web 2fa off"),
    (r"\[FAIL\] an interactive session \(TTY\) is required", "[FAIL] harus dari sesi interaktif (TTY)"),
    (r"\[FAIL\] the web state directory is not owned by the web account yet; run first: umon web on",
     "[FAIL] folder state web belum dimiliki akun web; jalankan dulu: umon web on"),
    (r"Add to your authenticator app:", "Tambahkan ke aplikasi authenticator:"), (r"6-digit code to confirm:", "Kode 6 digit untuk konfirmasi:"),
    (r"\[FAIL\] wrong code; 2FA was not enabled", "[FAIL] kode salah; 2FA tidak diaktifkan"),
    (r"\[FAIL\] invalid IP/CIDR: (.*)", r"[FAIL] IP/CIDR tidak valid: \1"),
    (r"/metrics token \(shown only once; 'metrics on' again = new token\):",
     "Token /metrics (hanya tampil sekali; 'metrics on' lagi = token baru):"),
    (r"The web must be running \(umon web on\)\. Outside access only over HTTPS or an SSH tunnel\.",
     "Web harus aktif (umon web on). Akses dari luar hanya lewat HTTPS atau tunnel SSH."),
    (r"\[OK\] saved \((.*)\)", r"[OK] disimpan (\1)"),
    # umon web sessions | tls
    (r"No active web sessions\.", "Tidak ada sesi web aktif."), (r"(\S+  \S+  login .+?)  active (.+)", r"\1  aktif \2"),
    (r"\[OK\] (\d+) session\(s\) ended\.", r"[OK] \1 sesi diakhiri."),
    (r"\[FAIL\] Cannot load cert/key: (.*)", r"[FAIL] Cert/key tidak bisa dimuat: \1"),
    (r"\[OK\] TLS (ON|OFF)\. Apply: umon web off; umon web on", r"[OK] TLS \1. Terapkan: umon web off; umon web on"),
    # umon web term | files | admin
    (r"Admin web : ACTIVE  (.*)", r"Admin web : AKTIF  \1"),
    (r"enabling session: (.*) \| close: umon web admin off", r"sesi pengaktif: \1 | tutup: umon web admin off"),
    (r"Admin web : OFF \(hidden\)(.*)", r"Admin web : OFF (tersembunyi)\1"),
    (r"\[OK\] Admin web OFF: (.*) closed", r"[OK] Admin web OFF: \1 ditutup"),
    (r"\[FAIL\] refused: this feature cannot be enabled from the bot", "[FAIL] ditolak: fitur ini tidak bisa diaktifkan dari bot"),
    (r"\[FAIL\] an interactive session \(TTY\) is required; cannot be enabled from a script/cron",
     "[FAIL] harus dari sesi interaktif (TTY); tidak bisa dari script/cron"),
    (r"\[FAIL\] the Web UI is not running yet\. Start it first: umon web on", "[FAIL] Web UI belum jalan. Aktifkan dulu: umon web on"),
    (r"\[FAIL\] the enabling login session was not detected \(an interactive login shell is required\)",
     "[FAIL] sesi login tidak terdeteksi (perlu shell login interaktif)"),
    (r"Type YES to continue:", "Ketik YES untuk lanjut:"), (r"Cancelled\. Nothing was enabled\.", "Dibatalkan. Tidak ada yang diaktifkan."),
    (r"\[FAIL\] could not write the lease", "[FAIL] lease tidak bisa ditulis"), (r"\[OK\] ACTIVE: (.*)", r"[OK] AKTIF: \1"),
    (r"Close when done: umon web admin off", "Tutup jika selesai: umon web admin off"),
    # general commands
    (r"Create an Umon account first\.", "Buat akun Umon dulu."),
    (r"\[FAIL\] No web account\. Run: umon web passwd", "[FAIL] Belum ada akun web. Jalankan: umon web passwd"),
    (r"Usage:(.*)", r"Cara pakai:\1"), (r"Removes Umon completely: all files, configuration & history\.",
     "Menghapus Umon sepenuhnya: semua file, konfigurasi & riwayat."),
    (r"sudo required: (.*)", r"perlu sudo: \1"), (r"sudo required for --apply", "perlu sudo untuk --apply"),
    (r"Uninstall UMON and delete all its data\? \[y/N\]:", "Uninstall UMON dan hapus semua datanya? [y/N]:"),
    (r"\[QUARANTINE\] Vault is clean \(0 threats\)\.", "[QUARANTINE] Karantina kosong (0 ancaman)."),
    (r"\[QUARANTINE\] (\d+) files permanently destroyed\.", r"[QUARANTINE] \1 file dihapus permanen."),
    (r"\[QUARANTINE\] PID (.*) isolated -> (.*)", r"[QUARANTINE] PID \1 diisolasi -> \2"),
    (r"\[CLOUD\] Push/ping test executed\.", "[CLOUD] Tes push/ping dijalankan."),
    (r"Config can only be changed by root: (.*)", r"Config hanya bisa diubah root: \1"),
    (r"\[OK\] Language: (.*)\. Restart the Umon service to apply\.", r"[OK] Bahasa: \1. Restart layanan Umon agar berlaku."),
    (r"Language: (.*)", r"Bahasa: \1"), (r"Run this from a terminal\.", "Jalankan dari terminal."),
    (r"\[FAIL\] Run this from a terminal\.", "[FAIL] Jalankan dari terminal."),
    (r"Set TLS from the server terminal, not Telegram\.", "Atur TLS dari terminal server, bukan Telegram."),
    (r"Manage web sessions from the server terminal, not Telegram\.", "Kelola sesi web dari terminal server, bukan Telegram."),
    (r"\[AUTO-HEAL\] PID (\d+) resumed \(SIGCONT\)\.", r"[AUTO-HEAL] PID \1 dilanjutkan (SIGCONT)."),
    (r"\[KILL\] PID (\d+) killed \(SIGKILL\)\.", r"[KILL] PID \1 dimatikan (SIGKILL)."),
    (r"\[GUARD\] no anomalies\.", "[GUARD] tidak ada anomali."),
    (r"unknown command: (.*)", r"perintah tidak dikenal: \1"), (r"type: umon help", "ketik: umon help"),
    # Telegram
    (r"\[OK\] Token saved", "[OK] Token disimpan"), (r"Chat ID missing: (.*)", r"Chat ID belum ada: \1"),
    (r"\[OK\] Telegram notifications on", "[OK] Notifikasi Telegram aktif"), (r"\[FAIL\] TG token empty", "[FAIL] Token TG kosong"),
    (r"\[FAIL\] Chat ID empty", "[FAIL] Chat ID kosong"), (r"Run: (.*)", r"Jalankan: \1"),
    (r"\[OK\] Telegram bot OFF", "[OK] Bot Telegram OFF"), (r"Token  : configured", "Token  : terpasang"), (r"Token  : empty", "Token  : kosong"),
    (r"==> Open the bot in Telegram and send:  (.*)", r"==> Buka bot di Telegram, kirim:  \1"),
    (r"==> Add the bot as Admin in the Channel/Group, then send:  (.*)", r"==> Jadikan bot Admin di Channel/Grup, lalu kirim:  \1"),
    (r"Waiting for Telegram confirmation \(90 s limit\)\.\.\.", "Menunggu konfirmasi Telegram (maks 90 dtk)..."),
    (r"Run with sudo: (.*)", r"Jalankan dengan sudo: \1"),
    (r"Telegram disabled\. Umon is running in Full CLI mode\.", "Telegram dimatikan. Umon berjalan dalam mode CLI penuh."),
    (r"Token already saved\. Use the existing token\? \[Y/n\]:", "Token sudah tersimpan. Pakai token itu? [Y/n]:"),
    (r"Enter the new Bot Token:", "Masukkan Bot Token baru:"), (r"Enter the Bot Token from @BotFather:", "Masukkan Bot Token dari @BotFather:"),
    (r"Invalid token\.", "Token tidak valid."), (r"Connected to bot: (.*)", r"Terhubung ke bot: \1"),
    (r"Choose the notification target:", "Pilih tujuan notifikasi:"), (r"\[1\] Private DM", "[1] DM pribadi"),
    (r"\[2\] Telegram Channel / Group", "[2] Channel / Grup Telegram"), (r"Choice \[1/2\]:", "Pilihan [1/2]:"),
    (r"Timeout: pairing code not received within 90 seconds\.", "Waktu habis: kode pairing tidak diterima dalam 90 detik."),
    (r"Optional - your personal Telegram ID for /umon commands \(leave empty if not needed\):",
     "Opsional - ID Telegram pribadi untuk perintah /umon (kosongkan jika tidak perlu):"),
    (r"Success! Telegram is active \(Chat ID: (.*)\)\.", r"Berhasil! Telegram aktif (Chat ID: \1)."),
    (r"Active apps owned by user '(.*)':", r"Aplikasi aktif milik user '\1':"), (r"\(no active app processes found\)", "(tidak ada proses aplikasi aktif)"),
    (r"Run 'sudo umon discover --apply' to register them automatically in (.*)",
     r"Jalankan 'sudo umon discover --apply' untuk mendaftarkannya otomatis di \1"),
    (r"Done: (\d+) new services added and Umon restarted\.", r"Selesai: \1 layanan baru ditambahkan, Umon di-restart."),
    # shed
    (r"Shed mode: (\S+)\. Stop order \(first = stopped first\):", r"Mode shed: \1. Urutan stop (pertama = dihentikan dulu):"),
    (r"Shed mode: (.*)", r"Mode shed: \1"), (r"No state yet: is the umon daemon running\?", "Belum ada status: apakah daemon umon jalan?"),
    (r"Stopped by shed: (.*)", r"Dihentikan shed: \1"), (r"Waiting for a manual start: (.*)", r"Menunggu start manual: \1"),
    (r"Hold: nothing will be stopped for (\d+)m more", r"Tahan: tidak ada yang dihentikan selama \1 mnt lagi"),
    (r"Invalid shed config: (.*)", r"Config shed tidak valid: \1"),
    (r"Hold set: nothing will be stopped for (\d+) min\.", r"Ditahan: tidak ada yang dihentikan selama \1 mnt."),
    (r"Hold released\.", "Penahanan dilepas."), (r"\(no services registered\)", "(belum ada layanan terdaftar)"),
    (r"Unknown service: (.*)\. Registered: (.*)", r"Layanan tidak dikenal: \1. Terdaftar: \2"),
    (r"(.*) is protected and is never stopped\.", r"\1 dilindungi dan tidak pernah dihentikan."),
    (r"(.*) is class 'never' in the config; set another class first\.", r"\1 berkelas 'never' di config; ubah kelasnya dulu."),
    (r"Saved\. Shed is off \(shed\.mode\), so nothing is stopped yet\.", "Tersimpan. Shed mati (shed.mode), belum ada yang dihentikan."),
    # blackbox, why
    (r"Files  : (\d+) \((\d+) chained, (\d+) legacy\) in (.*)", r"File   : \1 (\2 berantai, \3 lama) di \4"),
    (r"Crash dumps  : (\d+) files in (.*)", r"Dump crash   : \1 file di \2"), (r"HMAC chain   : (.*)", r"Rantai HMAC  : \1"),
    (r"details: umon bb verify", "rincian: umon bb verify"), (r"Latest       : (.*)", r"Terbaru      : \1"),
    (r"Trigger      : (.*)", r"Pemicu       : \1"),
    (r"Services in ledger: (.*)", r"Layanan di ledger: \1"), (r"No '(.*)' events in the ledger\.", r"Tidak ada kejadian '\1' di ledger."),
    (r"Check the name: umon history <word>", "Cek namanya: umon history <kata>"),
    # mute, block, upgrade
    (r"Maintenance pause: not active", "Jeda pemeliharaan: tidak aktif"), (r"Maintenance pause: (.*)", r"Jeda pemeliharaan: \1"),
    (r"\[OK\] Maintenance pause stopped\. The daemon sends the summary of held notifications on the next cycle\.(.*)",
     r"[OK] Jeda dihentikan. Daemon mengirim ringkasan notifikasi tertahan pada siklus berikutnya.\1"),
    (r"\[FAIL\] cannot write the pause \((.*)\); run with sudo\.", r"[FAIL] jeda tidak bisa ditulis (\1); pakai sudo."),
    (r"\[OK\] Maintenance pause (.*)", r"[OK] Jeda pemeliharaan \1"),
    (r"The daemon starts holding notifications on the next cycle \(max 30 s\); a summary is sent when the pause ends\.",
     "Daemon mulai menahan notifikasi pada siklus berikutnya (maks 30 dtk); ringkasan dikirim saat jeda berakhir."),
    (r"Turn this on from an interactive terminal\.", "Aktifkan dari terminal interaktif."),
    (r"Do you have console access\? Type  I UNDERSTAND  to continue:", "Punya akses console? Ketik  I UNDERSTAND  untuk lanjut:"),
    (r"\[FAIL\] iptables is not usable on this server, nothing changed\.", "[FAIL] iptables tidak bisa dipakai di server ini, tidak ada yang diubah."),
    (r"\[OK\] Blocking is ON \((.*)\)\.", r"[OK] Pemblokiran ON (\1)."),
    (r"\[OK\] Blocking is OFF, all UMON firewall rules removed\.", "[OK] Pemblokiran OFF, semua aturan firewall UMON dihapus."),
    (r"\[OK\] (\S+) unblocked\.", r"[OK] \1 dibuka blokirnya."),
    (r"Blocking: (.*) \| blocked addresses: (\d+)", r"Pemblokiran: \1 | alamat diblokir: \2"),
    (r"checksum matches\. (.*)", r"checksum cocok. \1"),
    (r"done: umon (.*)\. If the Web UI is running: (.*)", r"selesai: umon \1. Jika Web UI jalan: \2"),
    (r"upgrade is only possible from the server terminal", "upgrade hanya bisa dari terminal server"),
    (r"upgrade refused: (.*)", r"upgrade ditolak: \1"),
)


def text(value, lang=None):
    if lang is None:
        lang = load_cfg().get("language", "en")
    if lang != "id":
        return value
    out = []
    for line in str(value).split("\n"):
        core = line.strip()
        for pattern, repl in LINES:
            m = re.fullmatch(pattern, core)
            if m:
                line = line.replace(core, m.expand(repl), 1)
                break
        out.append(line)
    return "\n".join(out)


def say(*args, **kw):
    print(*(text(a) for a in args), **kw)
