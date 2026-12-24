"""Interface translations. English text is the key; anything missing stays English. Standard library only."""
import re

ID = {
    'Operational': 'Normal',
    'Degraded': 'Terganggu',
    'Restarting': 'Memulai ulang',
    'Down': 'Mati',
    'Unknown': 'Tidak diketahui',
    'Server Status': 'Status Server',
    'Server': 'Server',
    'Overview': 'Ringkasan',
    'Ready': 'Siap',
    'available': 'tersedia',
    'Active': 'Aktif',
    'healthy': 'sehat',
    'crashes': 'crash',
    'incidents': 'insiden',
    'in vault': 'di karantina',
    'dumps': 'rekaman',
    'attacks': 'serangan',
    'new ports': 'port baru',
    'changes': 'perubahan',
    'dependencies': 'dependensi',
    'Crash diagnosis': 'Diagnosis crash',
    'Resource watch': 'Pantau sumber daya',
    'Flight recorder': 'Perekam kejadian',
    'Secret redaction': 'Penyamaran rahasia',
    'Tamper-evident records': 'Catatan anti-ubah',
    'Intrusion guard': 'Penjaga penyusup',
    'Temp-folder execution watch': 'Pantau eksekusi dari folder temp',
    'Deleted-binary detection': 'Deteksi binary terhapus',
    'Hidden shell detection': 'Deteksi shell tersembunyi',
    'SSH login watch': 'Pantau login SSH',
    'Brute-force detection': 'Deteksi brute-force',
    'File integrity watch': 'Pantau keutuhan file',
    'Account and key watch': 'Pantau akun dan kunci',
    'New port detection': 'Deteksi port baru',
    'Alert engine': 'Mesin peringatan',
    'Server-down heartbeat': 'Heartbeat server mati',
    'Reboot alerts': 'Peringatan reboot',
    'Clock drift check': 'Cek selisih jam',
    'Disk-full forecast': 'Perkiraan disk penuh',
    'Container watch': 'Pantau container',
    'Port and TLS checks': 'Cek port dan TLS',
    'Auto-freeze threats': 'Bekukan ancaman otomatis',
    'Self-healing': 'Pemulihan mandiri',
    'Automatic IP blocking': 'Blokir IP otomatis',
    'Threat detection': 'Deteksi ancaman',
    'Response': 'Respons',
    'Forensics': 'Forensik',
    'Access hardening': 'Pengamanan akses',
    'Kernel exec events': 'Event exec kernel',
    'SSH login alerts': 'Peringatan login SSH',
    'Suspicious process guard': 'Penjaga proses mencurigakan',
    'Listening port watch': 'Pantau port terbuka',
    'Key file monitoring': 'Pantau file kunci',
    'Freeze before quarantine': 'Bekukan sebelum karantina',
    'Opt-in IP blocking': 'Blokir IP opsional',
    'Binary quarantine': 'Karantina binary',
    'SHA-256 fingerprinting': 'Sidik jari SHA-256',
    'Automatic recovery': 'Pemulihan otomatis',
    'Emergency load shedding': 'Pelepasan beban darurat',
    'Telegram and webhook alerts': 'Peringatan Telegram dan webhook',
    'Black box recorder': 'Perekam black box',
    'Hash-chained history': 'Riwayat berantai hash',
    'Signed evidence export': 'Ekspor bukti bertanda tangan',
    'Crash classification': 'Klasifikasi crash',
    'Log evidence capture': 'Pengambilan bukti log',
    'Two-factor login': 'Login dua faktor',
    'IP allowlist': 'Daftar IP diizinkan',
    'PBKDF2 passwords': 'Kata sandi PBKDF2',
    'Optional HTTPS': 'HTTPS opsional',
    'Web audit log': 'Log audit web',
    'Privilege separation': 'Pemisahan hak akses',
    'Self-expiring admin tools': 'Alat admin kedaluwarsa otomatis',
    'Checksum-verified upgrades': 'Upgrade terverifikasi checksum',
    'Isolated status server': 'Server status terisolasi',
    'Zero external dependencies': 'Tanpa dependensi eksternal',
    'CPU load': 'Beban CPU',
    'Memory': 'Memori',
    'Disk': 'Disk',
    'Uptime': 'Uptime',
    'Typical time to freeze a threat': 'Waktu tipikal membekukan ancaman',
    'Slowest measured': 'Terlambat yang terukur',
    'protections running': 'perlindungan aktif',
    'checked just now': 'baru saja dicek',
    'Built-in security arsenal': 'Perangkat keamanan bawaan',
    'Services': 'Layanan',
    'Some services are down': 'Sebagian layanan mati',
    'Some services are degraded': 'Sebagian layanan terganggu',
    'All systems operational': 'Semua sistem normal',
    'Status unknown': 'Status tidak diketahui',
    'no data': 'tidak ada data',
    'no data yet': 'belum ada data',
    '%.2f%% uptime': 'uptime %.2f%%',
    '%d days ago': '%d hari lalu',
    'Today': 'Hari ini',
    'Incident history': 'Riwayat insiden',
    'Resolved after %s': 'Pulih setelah %s',
    'Ongoing for %s': 'Berlangsung selama %s',
    'No incidents recorded.': 'Belum ada insiden tercatat.',
    'Updated %s': 'Diperbarui %s',
    'This page is out of date. Current status is unknown.': 'Halaman ini sudah usang. Status saat ini tidak diketahui.',
    'Connection lost': 'Koneksi terputus',
    'Login is not available from this address': 'Login tidak tersedia dari alamat ini',
    'Cancel': 'Batal',
    'checked ': 'dicek ',
    ' s ago': ' dtk lalu',
    '%d s': '%d dtk',
    '%d min': '%d mnt',
    '%d h %d min': '%d jam %d mnt',
    '%dd %dh': '%dh %dj',
    'May': 'Mei',
    'Aug': 'Agu',
    'Oct': 'Okt',
    'Dec': 'Des',
    'crash': 'crash',
    'code %s': 'kode %s',
    'module %s': 'modul %s',
    'restart #%d in a row': 'restart ke-%d beruntun',
    'Cause: ': 'Penyebab: ',
    'Fix: ': 'Solusi: ',
    '✅ umon active · watching %s': '✅ umon aktif · memantau %s',
    'nothing': 'tidak ada',
    '\n⚠️ not found: %s · check: sudo umon doctor': '\n⚠️ tidak ditemukan: %s · cek: sudo umon doctor',
    '✅ %s is back up': '✅ %s sudah jalan lagi',
    ' · down %s s': ' · mati %s dtk',
    '✅ %s resolved': '✅ %s sudah teratasi',
    '+%d more alerts · /umon history': '+%d peringatan lagi · /umon history',
    'umon: notification test OK': 'umon: tes notifikasi OK',
    '\n(+%d repeats since the last notice)': '\n(+%d pengulangan sejak pemberitahuan terakhir)',
    '(+%d more)': '(+%d lagi)',
    'Held during quiet hours (%d):\n%s': 'Ditahan selama jam tenang (%d):\n%s',
    'Daily summary: %d critical, %d error, %d warning, %d repeats suppressed': 'Ringkasan harian: %d kritis, %d error, %d peringatan, %d pengulangan ditahan',
    'Weekly summary: %d critical, %d error, %d warning, %d repeats suppressed': 'Ringkasan mingguan: %d kritis, %d error, %d peringatan, %d pengulangan ditahan',
    "Check: sudo systemctl status {unit} ; log: sudo journalctl -u {unit} --since '-10min' --no-pager | tail -40": "Cek: sudo systemctl status {unit} ; log: sudo journalctl -u {unit} --since '-10min' --no-pager | tail -40",
    'If it repeats: collect a core dump (ulimit -c unlimited) and get a backtrace; consider updating the software': 'Jika berulang: kumpulkan core dump (ulimit -c unlimited) dan ambil backtrace; pertimbangkan update software',
    "Check RAM and the kernel log: free -m ; sudo journalctl -k --since '-15min' | tail -20": "Cek RAM dan log kernel: free -m ; sudo journalctl -k --since '-15min' | tail -20",
    'See the biggest users: ps aux --sort=-rss | head -8 ; free -m': 'Lihat pemakai terbesar: ps aux --sort=-rss | head -8 ; free -m',
    "Lower the service's memory use, or add swap/RAM": 'Kurangi pemakaian memori layanan, atau tambah swap/RAM',
    'Check the failcnt column: cat /proc/user_beancounters': 'Cek kolom failcnt: cat /proc/user_beancounters',
    'Reduce processes/open files or ask the provider for a higher limit': 'Kurangi proses/file terbuka atau minta limit lebih tinggi ke penyedia',
    'Fix the line named in the traceback': 'Perbaiki baris yang disebut di traceback',
    'sudo systemctl restart {unit}': 'sudo systemctl restart {unit}',
    'Check for a port conflict: ss -ltnp ; check the config and file permissions': 'Cek bentrok port: ss -ltnp ; cek config dan izin file',
    'Check for a port conflict: ss -ltnp ; fix the config, then restart {unit}': 'Cek bentrok port: ss -ltnp ; perbaiki config, lalu restart {unit}',
    'Look for network or disk calls without a timeout': 'Cari panggilan jaringan atau disk tanpa timeout',
    'If it was not you: last -x | head': 'Jika bukan Anda: last -x | head',
    'Find what is growing: du -xh / --max-depth=3 | sort -h | tail ; check logs (journalctl --disk-usage) and backups': 'Cari apa yang membesar: du -xh / --max-depth=3 | sort -h | tail ; cek log (journalctl --disk-usage) dan backup',
    'The host is taking CPU time from this VPS: confirm with vmstat 5 (column st), then ask your provider or move the VPS': 'Host mengambil waktu CPU dari VPS ini: pastikan dengan vmstat 5 (kolom st), lalu tanya penyedia atau pindahkan VPS',
    'Processes are waiting on disk: see vmstat 5 (column wa) and iotop -o; also check for heavy swapping (free -m)': 'Proses menunggu disk: lihat vmstat 5 (kolom wa) dan iotop -o; cek juga swapping berat (free -m)',
    'Check: sudo systemctl status {unit} ; if it is down: sudo systemctl restart {unit}': 'Cek: sudo systemctl status {unit} ; jika mati: sudo systemctl restart {unit}',
    'Port not responding: sudo systemctl restart {unit}; check fds (ls /proc/PID/fd | wc -l) and calls without a timeout': 'Port tidak merespons: sudo systemctl restart {unit}; cek fd (ls /proc/PID/fd | wc -l) dan panggilan tanpa timeout',
    'Repeated crashes: first sudo systemctl stop {unit}, read the cause of the last crash, fix it, then start again': 'Crash berulang: sudo systemctl stop {unit} dulu, baca penyebab crash terakhir, perbaiki, lalu start lagi',
    "Restarting too often: see sudo journalctl -u {unit} --since '-24h' | grep -iE 'exited|killed'": "Terlalu sering restart: lihat sudo journalctl -u {unit} --since '-24h' | grep -iE 'exited|killed'",
    'Low RAM: ps aux --sort=-rss | head -8 ; stop or shrink what you do not need, consider swap': 'RAM menipis: ps aux --sort=-rss | head -8 ; matikan atau kecilkan yang tidak perlu, pertimbangkan swap',
    'Disk full: du -xh /home --max-depth=2 | sort -h | tail ; remove old logs and archives': 'Disk penuh: du -xh /home --max-depth=2 | sort -h | tail ; hapus log dan arsip lama',
    'Open files near the limit: ls /proc/PID/fd | wc -l ; look for an fd leak (unclosed connections/logs)': 'File terbuka mendekati limit: ls /proc/PID/fd | wc -l ; cari kebocoran fd (koneksi/log tidak ditutup)',
    'Container file limit reached: cat /proc/user_beancounters ; reduce open fds or ask for a higher limit': 'Limit file container tercapai: cat /proc/user_beancounters ; kurangi fd terbuka atau minta limit lebih tinggi',
    'memory is not being released: check recent changes or plugins; restart the service in a quiet hour as a stopgap': 'memori tidak dilepas: cek perubahan atau plugin terbaru; sementara, restart layanan di jam sepi',
    'fds keep rising: suspect code opening connections/files without closing them; schedule restarts as a stopgap': 'fd terus naik: curigai kode yang membuka koneksi/file tanpa menutup; sementara, jadwalkan restart',
    'Check the service and its network, then test again: umon check': 'Cek layanan dan jaringannya, lalu tes lagi: umon check',
    'Renew the domain at your registrar and turn on auto-renew': 'Perpanjang domain di registrar dan aktifkan perpanjangan otomatis',
    "Check the backup job's log, free disk space and schedule, then run it once by hand": 'Cek log job backup, ruang disk, dan jadwalnya, lalu jalankan sekali secara manual',
    "Renew that service's certificate (e.g. certbot renew), then reload the service": 'Perbarui sertifikat layanan itu (mis. certbot renew), lalu reload layanan',
    'Inodes running low: du --inodes -x / | sort -n | tail ; delete piles of small files (cache/sessions/queues)': 'Inode menipis: du --inodes -x / | sort -n | tail ; hapus tumpukan file kecil (cache/session/antrean)',
    'Install security updates (Ubuntu/Debian: sudo apt-get update && sudo apt-get upgrade)': 'Pasang update keamanan (Ubuntu/Debian: sudo apt-get update && sudo apt-get upgrade)',
    'Renew the certificate: issue a new one (e.g. certbot renew), then reload the service': 'Perbarui sertifikat: terbitkan yang baru (mis. certbot renew), lalu reload layanan',
    "One of umon's data sources is unreadable: sudo umon doctor": 'Salah satu sumber data umon tidak terbaca: sudo umon doctor',
    'Send /umon procs to see all processes (real CPU per account/service); stop the resource hog: /umon kill <pid> (if kill is enabled)': 'Kirim /umon procs untuk melihat semua proses (CPU nyata per akun/layanan); hentikan yang rakus: /umon kill <pid> (jika kill aktif)',
    'Over SSH if you can still log in: sudo umon status ; kill -9 <pid> ; if the unit comes back: sudo systemctl stop <unit>': 'Lewat SSH kalau masih bisa login: sudo umon status ; kill -9 <pid> ; jika unit muncul lagi: sudo systemctl stop <unit>',
    'was killed by a signal': 'dimatikan oleh sinyal',
    'was killed because memory ran out': 'dimatikan karena memori habis',
    'hit a container limit': 'mentok limit container',
    'crashed with a segmentation fault': 'crash dengan segmentation fault',
    'aborted itself': 'menghentikan dirinya sendiri (abort)',
    'failed with a Python error': 'gagal karena error Python',
    'failed to start': 'gagal start',
    'has a config or port problem': 'bermasalah pada config atau port',
    'is alive but stuck': 'masih hidup tapi macet',
    'exited with an error code': 'keluar dengan kode error',
    'was stopped from outside (not a crash)': 'dihentikan dari luar (bukan crash)',
    'stopped and no cause was recorded': 'berhenti dan penyebabnya tidak tercatat',
    '1 h': '1 jam',
    '%d h': '%d jam',
    '🔥 %s · CPU peak %d%% · RAM %d%% · load %.1f · culprit %s%s': '🔥 %s · puncak CPU %d%% · RAM %d%% · load %.1f · penyebab %s%s',
    ' · %d%% untraced': ' · %d%% tak terlacak',
    '(+%d lighter spikes)': '(+%d lonjakan lebih ringan)',
    '📈 Peak %s %d%% at %s%s': '📈 Puncak %s %d%% pukul %s%s',
    '⏸ umon collector stalled %d s at %s (sign of a crowded VPS)': '⏸ collector umon macet %d dtk pukul %s (tanda VPS padat)',
    'recovered %s': 'pulih %s',
    'recovered': 'pulih',
    'NOT recovered': 'BELUM pulih',
    'unknown': 'tidak diketahui',
    '(+%d older events in this window · /umon history)': '(+%d kejadian lebih lama · /umon history)',
    '🚧 OpenVZ limit: %s refused %d times (failcnt rising)': '🚧 Limit OpenVZ: %s ditolak %d kali (failcnt naik)',
    '✅ No spikes or errors in the last %s.': '✅ Tidak ada lonjakan atau error dalam %s terakhir.',
    '(note: spike data is recorded since %s because of the daily reset)': '(catatan: data lonjakan tercatat sejak %s karena reset harian)',
    'HISTORY, LAST %s': 'RIWAYAT %s TERAKHIR',
    'DAILY REPORT · ': 'LAPORAN HARIAN · ',
    '[Health] NOT MONITORED: umon collector is down or data is stale; history is inactive.': '[Health] TIDAK DIPANTAU: collector umon mati atau data usang; riwayat tidak aktif.',
    '[Health] 🔴 HEAVY: ': '[Health] 🔴 BERAT: ',
    '[Health] ⚠️ ATTENTION — ': '[Health] ⚠️ PERHATIAN — ',
    '[Health] ✅ HEALTHY: all normal': '[Health] ✅ SEHAT: semua normal',
    'HELP umon %s': 'BANTUAN umon %s',
    'OFTEN USED': 'SERING DIPAKAI',
    'status         state + 1 h history': 'status         kondisi + riwayat 1jam',
    'status <name>  one service detail': 'status <nama>  detail 1 layanan',
    'why            why busy + kill': 'why            sebab sibuk + kill',
    'pid            heaviest + kill copy': 'pid            terberat + salin kill',
    'CONTROL': 'KENDALI',
    'restart <name> e.g. app1': 'restart <nama> mis. app1',
    'kill <name|pid> [force] · %s': 'kill <nama|pid> [force] · %s',
    'start|stop <name>': 'start|stop <nama>',
    'kill on|off    toggle kill': 'kill on|off    nyala/matikan kill',
    'MORE': 'LAINNYA',
    'history        crash history': 'history        riwayat crash',
    'report         full diagnosis (.txt)': 'report         diagnosis lengkap .txt',
    'media [n]      media files + free disk': 'media [n]      file media + sisa disk',
    'whoami         your Telegram id': 'whoami         id Telegram Anda',
    'SETTINGS (SSH, root)': 'PENGATURAN (SSH, root)',
    'check   sudo umon doctor': 'cek     sudo umon doctor',
    'on': 'aktif',
    'OFF': 'MATI',
    'KILL · %d heaviest processes': 'KILL · %d proses terberat',
    'Server  CPU %.0f%% · RAM %.0f%% · kill %s': 'Server  CPU %.0f%% · RAM %.0f%% · kill %s',
    'send /umon kill on to enable (no SSH)': 'kirim /umon kill on untuk aktifkan',
    '#  PID     CPU%   RAM PROCESS': '#  PID     CPU%   RAM PROSES',
    'no processes.': 'tidak ada proses.',
    'Service': 'Layanan',
    'The public status page is turned off.': 'Halaman status publik dimatikan.',
    'PER PROJECT (no pid, stops all its processes)': 'PER PROYEK (tanpa pid, hentikan semua prosesnya)',
    '🔒 protected · force = SIGKILL · Restart= units come back: kill svc:<name>.service': '🔒 dilindungi · force = SIGKILL · unit Restart= hidup lagi: kill svc:<nama>.service',
    'LIMITS · current value vs limit': 'LIMIT · nilai sekarang vs batas',
    '🟢 safe · 🟡 caution · 🔴 reduce load': '🟢 aman · 🟡 waspada · 🔴 kurangi beban',
    'NOW': 'KINI',
    'YELLOW': 'KUNING',
    'RED': 'MERAH',
    'not rising': 'tidak naik',
    'CPU = kernel figure, same as top/panel. High system CPU = too many forks/network/IO, not heavy code. High 15-min load = long stall.': 'CPU = angka kernel, sama dengan top/panel. CPU sistem tinggi = terlalu banyak fork/jaringan/IO, bukan kode berat. Load 15 menit tinggi = macet lama.',
    'failcnt 24 h: ': 'failcnt 24 jam: ',
    'ADD / REMOVE BOTS': 'TAMBAH / KURANGI BOT',
    'Add only if average CPU < %.0f%%, never ≥ %.0f%% since the last report, average RAM < %.0f%%. Add a little, wait 15 min, check /umon status.': 'Tambah hanya jika rata-rata CPU < %.0f%%, tidak pernah ≥ %.0f%% sejak laporan terakhir, rata-rata RAM < %.0f%%. Tambah sedikit, tunggu 15 menit, cek /umon status.',
    'Remove if CPU ≥ %.0f%% stays long, 15-min load ≥ %.1f, or RAM is yellow/red.': 'Kurangi jika CPU ≥ %.0f%% bertahan lama, load 15 menit ≥ %.1f, atau RAM kuning/merah.',
    "'units' in the panel are only a relative weight; the real quota = 100% in the panel.": "'units' di panel hanya bobot relatif; kuota asli = 100% di panel.",
    'Large untraced CPU = many short-lived processes; see /umon why.': 'CPU tak terlacak besar = banyak proses berumur pendek; lihat /umon why.',
    '2FA code': 'Kode 2FA',
    'Security Gate': 'Gerbang Keamanan',
    'Username': 'Nama pengguna',
    'Password': 'Kata sandi',
    'Hold to peek': 'Tahan untuk melihat',
    'AUTHORIZE ACCESS': 'MASUK',
    'CHECKING...': 'MEMERIKSA...',
    'Access denied': 'Akses ditolak',
    'Client IP': 'IP Anda',
    'Defense': 'Pertahanan',
    'IP %s locked (%ds).': 'IP %s dikunci (%d dtk).',
    'Bot detected.': 'Bot terdeteksi.',
    'PoW token expired, reloading...': 'Token PoW kedaluwarsa, memuat ulang...',
    '5 failures (%s). Locked for 15 minutes.': '5 kali gagal (%s). Dikunci 15 menit.',
    'ACCESS DENIED (%d/5).': 'AKSES DITOLAK (%d/5).',
}


def tr(lang, text):
    return ID.get(text, text) if lang == "id" else text


# Crash causes and warning details are stored in English (ledger, history). They are translated only when
# shown in an alert: (full-match pattern, replacement). Unmatched text stays as it is.
PHRASES = (
    (r"(.+) stopped \(cause not recorded\)", r"\1 berhenti (penyebab tidak tercatat)"),
    (r"(.+) restarted \(cause not recorded\)", r"\1 restart (penyebab tidak tercatat)"),
    (r"(.+) is running but port (\d+) does not respond", r"\1 berjalan tetapi port \2 tidak merespons"),
    (r"VPS is hot", r"VPS panas"),
    (r"(.+): certificate (.+) HAS EXPIRED", r"\1: sertifikat \2 SUDAH KEDALUWARSA"),
    (r"(.+): certificate (.+) expires in (\S+) days", r"\1: sertifikat \2 kedaluwarsa dalam \3 hari"),
    (r"(.+) stopped \(cause unknown\)", r"\1 berhenti (penyebab tidak diketahui)"),
    (r"(.+) exited: SIGSEGV \(segfault\)", r"\1 keluar: SIGSEGV (segfault)"),
    (r"(.+) killed by SIGKILL; OOM recorded in the system log", r"\1 dimatikan SIGKILL; OOM tercatat di log sistem"),
    (r"(.+) killed by SIGKILL; systemd recorded the result 'oom-kill'", r"\1 dimatikan SIGKILL; systemd mencatat hasil 'oom-kill'"),
    (r"(.+) killed by SIGKILL; kernel OOM killer seen in the (.+)", r"\1 dimatikan SIGKILL; OOM killer kernel terlihat di \2"),
    (r"(.+) killed by SIGKILL; container limit exceeded \(failcnt rose: (.+)\)", r"\1 dimatikan SIGKILL; limit container terlampaui (failcnt naik: \2)"),
    (r"(.+) killed by SIGKILL", r"\1 dimatikan SIGKILL"),
    (r"(.+) stopped cleanly \((.+)\)", r"\1 berhenti normal (\2)"),
    (r"(.+) stopped by signal (\S+)", r"\1 dihentikan sinyal \2"),
    (r"(.+) stopped with code 0 \(clean restart/stop\)", r"\1 berhenti dengan kode 0 (restart/stop normal)"),
    (r"(.+) failed to start \(exit code (\d+) after (\d+) s\)", r"\1 gagal start (kode keluar \2 setelah \3 dtk)"),
    (r"(.+) exited with code (\d+)", r"\1 keluar dengan kode \2"),
    (r"(.+) killed for OOM \(systemd: oom-kill\)", r"\1 dimatikan karena OOM (systemd: oom-kill)"),
    (r"(.+) killed by the systemd watchdog", r"\1 dimatikan watchdog systemd"),
    (r"(.+) failed to start \(systemd: (.+)\)", r"\1 gagal start (systemd: \2)"),
    (r"(.+) exited: (.+)", r"\1 keluar: \2"),
    (r"(.+): (.+) failed \((.*)\)", r"\1: \2 gagal (\3)"),
    (r"(.+): (.+) HAS EXPIRED", r"\1: \2 SUDAH KEDALUWARSA"),
    (r"(.+): the certificate expires in (\S+) days", r"\1: sertifikat kedaluwarsa dalam \2 hari"),
    (r"(.+): (.+) expires in (\S+) days", r"\1: \2 kedaluwarsa dalam \3 hari"),
    (r"inode (.+) usage (\S+)%", r"pemakaian inode \1 \2%"),
    (r"(\d+) security updates pending", r"\1 update keamanan menunggu"),
    (r"data source unreadable: (.+)", r"sumber data tidak terbaca: \1"),
    (r"ledger full \((\d+) records\); the oldest will be dropped", r"ledger penuh (\1 catatan); yang terlama akan dibuang"),
    (r"server clock not synchronized \(NTP\); times in logs and evidence may be off",
     r"jam server tidak sinkron (NTP); waktu di log dan bukti bisa meleset"),
    (r"(CPU steal time|IO wait) (\d+)% \(limit (\d+)%\) for (\d+)\+ minutes", r"\1 \2% (batas \3%) selama \4+ menit"),
    (r"disk predicted full in about (\S+) days \((\S+)% used, (\d+) MB free\)",
     r"disk diperkirakan penuh dalam sekitar \1 hari (terpakai \2%, sisa \3 MB)"),
    (r"(.+): memory keeps rising \((\d+) -> (\d+) MB in (\d+) hours\)", r"\1: memori terus naik (\2 -> \3 MB dalam \4 jam)"),
    (r"evidence chain INVALID: (.+)", r"rantai bukti TIDAK VALID: \1"),
    (r"evidence chain not yet proven (.+)", r"rantai bukti belum terbukti \1"),
    ('CPU (\\d+)% almost all nice (\\d+)% \\(background work, user (\\d+)%\\)', 'CPU \\1% hampir semua nice \\2% (kerja latar, user \\3%)'),
    ('CPU (\\d+)% high', 'CPU \\1% tinggi'),
    ('system CPU (\\d+)% \\(kernel work: excess fork/network/IO\\)', 'CPU sistem \\1% (kerja kernel: fork/jaringan/IO berlebih)'),
    ('load (\\S+) is high but user CPU is only (\\d+)% \\(nice (\\d+)% \\+ system (\\d+)%: fork/polling, not a heavy program\\)', 'load \\1 tinggi tapi CPU user hanya \\2% (nice \\3% + sistem \\4%: fork/polling, bukan program berat)'),
    ('load (\\S+) high', 'load \\1 tinggi'),
    ('RAM (\\d+)% high', 'RAM \\1% tinggi'),
    ('heavy forking (\\d+)/s', 'fork berat \\1/dtk'),
    ('(.+) hung \\(port not responding\\)', '\\1 macet (port tidak merespons)'),
    ('(.+) failed \\(unit failed\\)', '\\1 gagal (unit gagal)'),
    ('(.+) down', '\\1 mati'),
    ('umon collector stalled (\\d+) s \\(sign of CPU starvation, nice adds pressure\\)', 'collector umon macet \\1 dtk (tanda CPU kelaparan, nice menambah tekanan)'),
    ('unit failed: (.+)', 'unit gagal: \\1'),
)


def phrase(lang, text):
    if lang == "id" and text:
        for pattern, repl in PHRASES:
            m = re.match(r"(?:%s)\Z" % pattern, text)
            if m:
                return m.expand(repl)
    return text


# Telegram command replies (errors and confirmations), matched against the whole message.
REPLIES = (
    (r"could not change the config: (.+)", r"config tidak bisa diubah: \1"),
    (r"config invalid after the change, restored: (.+)", r"config tidak valid setelah diubah, dikembalikan: \1"),
    (r"kill is ON\. Check the heaviest processes with /umon pid, then copy /umon kill <pid>\. Turn off: /umon kill off",
     r"kill AKTIF. Cek proses terberat dengan /umon pid, lalu salin /umon kill <pid>. Matikan: /umon kill off"),
    (r"kill is OFF\. Turn on: /umon kill on", r"kill MATI. Nyalakan: /umon kill on"),
    (r"svc: must be a unit name ending in \.service (.+)", r"svc: harus nama unit berakhiran .service \1"),
    (r"no running process in (.+)\.", r"tidak ada proses berjalan di \1."),
    (r"(.+) has (\d+) processes \(>50\); name the pid you mean\.", r"\1 punya \2 proses (>50); sebutkan pid yang dimaksud."),
    (r"(?:process )?scan failed(\.|: .+)", r"pemindaian proses gagal\1"),
    (r"no project named '(.*)'\. Available names: (.+)", r"tidak ada proyek bernama '\1'. Nama tersedia: \2"),
    (r"'(.*)' matches (\d+) names: (.+)\. Name one exactly\.", r"'\1' cocok dengan \2 nama: \3. Sebutkan satu dengan tepat."),
    (r"project '(.*)' does not run under a systemd unit \(no \.service\); use /umon kill\.",
     r"proyek '\1' tidak berjalan sebagai unit systemd (tanpa .service); pakai /umon kill."),
    (r"no unit or project named '(.*)'\.", r"tidak ada unit atau proyek bernama '\1'."),
    (r"(.+) is protected \(monitor/SSH/system\): not run from Telegram\.", r"\1 dilindungi (monitor/SSH/sistem): tidak dijalankan dari Telegram."),
    (r"(\S+) (\S+) FAILED \(code (\S+)\): (.+)", r"\1 \2 GAGAL (kode \3): \4"),
    (r"(\S+ \S+): OK · now (.+)", r"\1: OK · kini \2"),
    (r"no output from systemctl \(code (.+)\)\.", r"systemctl tidak memberi output (kode \1)."),
    (r"history timed out; narrow the query\.", r"history kehabisan waktu; persempit pencarian."),
    (r"history could not run: (.+)", r"history tidak bisa dijalankan: \1"),
    (r"report timed out \((\d+) s\)\.", r"report kehabisan waktu (\1 dtk)."),
    (r"report could not run: (.+)", r"report tidak bisa dijalankan: \1"),
    (r"unknown command: (.*)\nsend /umon help", r"perintah tidak dikenal: \1\nkirim /umon help"),
)


# Fixed usage hints and refusals of the Telegram bot (literal English text -> Indonesian).
_FIXED = (
    ("usage: /umon restart|start|stop|status <name>  (e.g. app1; no need to type '.service'). Name = systemd unit or a project in /umon status.\n"
     "restart/start/stop need kill enabled (/umon kill on); status is always allowed.",
     "cara pakai: /umon restart|start|stop|status <nama>  (mis. app1; tidak perlu mengetik '.service'). Nama = unit systemd atau proyek di /umon status.\n"
     "restart/start/stop butuh kill aktif (/umon kill on); status selalu boleh."),
    ("usage: /umon kill <project-name> [force]  (e.g. my-app; names are in /umon why or /umon pid)  or  /umon kill <pid> [force]  or  svc:<name.service>\n"
     "(SIGTERM first, automatic SIGKILL if still alive; 'force' = SIGKILL at once). List pids: /umon pid",
     "cara pakai: /umon kill <nama-proyek> [force]  (mis. my-app; nama ada di /umon why atau /umon pid)  atau  /umon kill <pid> [force]  atau  svc:<nama.service>\n"
     "(SIGTERM dulu, otomatis SIGKILL bila masih hidup; 'force' = langsung SIGKILL). Daftar pid: /umon pid"),
    ("usage: /umon status <name>  (e.g. my-app, app1, pid:1234) · /umon status <name> unit = systemd status",
     "cara pakai: /umon status <nama>  (mis. my-app, app1, pid:1234) · /umon status <nama> unit = status systemd"),
    ("Bot is locked (allowed_user_ids is empty). Send /umon whoami, then add your ID to config.json.",
     "Bot terkunci (allowed_user_ids kosong). Kirim /umon whoami, lalu tambahkan ID Anda ke config.json."),
    ("Upgrade via Telegram was permanently removed for safety. Update with the official package over SSH.",
     "Upgrade lewat Telegram sudah dihapus permanen demi keamanan. Perbarui dengan paket resmi lewat SSH."),
    ("report is empty.", "report kosong."),
)
REPLIES += tuple((re.escape(en), local) for en, local in _FIXED) + (
    (r"your Telegram id: (.+)\nchat: (.+)\nadd this id to telegram\.commands\.allowed_user_ids to enable commands\.",
     r"ID Telegram Anda: \1\nchat: \2\ntambahkan id ini ke telegram.commands.allowed_user_ids untuk mengaktifkan perintah."),
    (r"you are not allowed to run (\S+) \(id (.+)\)\. /umon whoami shows your id\.",
     r"Anda tidak diizinkan menjalankan \1 (id \2). /umon whoami menampilkan id Anda."),
    (r"Telegram kill is not enabled \(telegram\.commands\.kill\.enabled\)\. Enable it here: send /umon kill on "
     r"\(or set it to true in (.+), then: sudo systemctl restart umontg\)",
     r"Kill lewat Telegram belum aktif (telegram.commands.kill.enabled). Aktifkan di sini: kirim /umon kill on "
     r"(atau set true di \1, lalu: sudo systemctl restart umontg)"),
    (r"(\S+) from Telegram follows the kill switch \(telegram\.commands\.kill\.enabled\)\. Enable: send /umon kill on",
     r"\1 lewat Telegram mengikuti saklar kill (telegram.commands.kill.enabled). Aktifkan: kirim /umon kill on"),
    (r"could not send the (report|process) file \((.+)\)\.", r"file \1 tidak bisa dikirim (\2)."),
)

# Result of /umon kill: a head line, one line per pid, notes. Process descriptions are left as they are.
KILL_HEAD = r"^kill (\S+)( \(force\))?: (\d+) of (\d+) processes stopped$"
KILL = (
    (KILL_HEAD, r"kill \1\2: \3 dari \4 proses dihentikan"),
    (r"^✔ pid (\d+) stopped \((SIGTERM|SIGKILL)\): ", r"✔ pid \1 berhenti (\2): "),
    (r"^✔ pid (\d+) stopped \(SIGKILL \(SIGTERM for (\d+) s was not enough\)\): ",
     r"✔ pid \1 berhenti (SIGKILL (SIGTERM selama \2 dtk tidak cukup)): "),
    (r"^(✔ .*) \[zombie: waiting for its parent\]$", r"\1 [zombie: menunggu induknya]"),
    (r"^✘ pid (\d+) STILL alive \(state (\S+)\): ", r"✘ pid \1 MASIH hidup (state \2): "),
    (r"^(✘ .*): state D \(waiting for I/O\): the kernel cannot kill it until the I/O finishes$",
     r"\1: state D (menunggu I/O): kernel tidak bisa mematikannya sampai I/O selesai"),
    (r"^pid (\d+): not found$", r"pid \1: tidak ditemukan"),
    (r"^pid (\d+): refused by the OS \(permission\)$", r"pid \1: ditolak OS (izin)"),
    (r"^pid (\d+): REFUSED: pid 1 \(init/systemd\) must not be killed$", r"pid \1: DITOLAK: pid 1 (init/systemd) tidak boleh dimatikan"),
    (r"^pid (\d+): REFUSED: this is umon-ctl itself \(or its parent\)$", r"pid \1: DITOLAK: ini umon-ctl sendiri (atau induknya)"),
    (r"^pid (\d+): REFUSED: kernel thread / process without a command line refused$",
     r"pid \1: DITOLAK: thread kernel / proses tanpa baris perintah"),
    (r"^pid (\d+): REFUSED: protected ", r"pid \1: DITOLAK: dilindungi "),
    (r"^REFUSED by helper: ", "DITOLAK helper: "),
    (r"^\(\+(\d+) more lines\)$", r"(+\1 baris lagi)"),
    (r"^note: umon-helper is not active; other users' processes need the helper ",
     "catatan: umon-helper tidak aktif; proses milik user lain butuh helper "),
    (r"^note: if systemd or a watchdog runs that process \(e\.g\. a supervisor\), it may start again\.$",
     "catatan: bila systemd atau watchdog menjalankan proses itu (mis. supervisor), ia bisa hidup lagi."),
    (r"^note: systemd may start it again \(Restart=\)\. To stop the unit: ",
     "catatan: systemd bisa menghidupkannya lagi (Restart=). Untuk menghentikan unit: "),
)


def copy_labels(lang, text):
    """Headings above the copyable commands of a boxed Telegram message (views.pack)."""
    if lang != "id" or not text:
        return text
    return text.replace("\n\nTap to copy:\n", "\n\nKetuk untuk salin:\n").replace("\n\nCopy, then send:\n", "\n\nSalin, lalu kirim:\n")


# Stored cause sentences (classify.py, detect.py). A hint is several sentences joined, so each one is replaced where it occurs.
# Log excerpts quoted inside a hint and cgroup counter sentences stay as they are.
HINTS = (
    (r"Memory crash in native code; the exact cause needs a Python dump or core dump\.", r"Crash memori di kode native; penyebab pasti butuh dump Python atau core dump."),
    (r"The process stopped itself \(abort\), usually a corrupted heap or an assert in native code; the triggering module cannot be determined yet\.",
     r"Proses menghentikan dirinya (abort), biasanya heap rusak atau assert di kode native; modul pemicunya belum bisa ditentukan."),
    (r"An OOM kill was recorded in the system log around the event\.", r"OOM kill tercatat di log sistem sekitar waktu kejadian."),
    (r"systemd \(reading the unit cgroup oom_kill counter\) marked the unit as OOM-killed\.", r"systemd (membaca penghitung oom_kill cgroup unit) menandai unit dimatikan karena OOM."),
    (r"systemd marked the unit as OOM-killed \(cgroup oom_kill counter\)\.", r"systemd menandai unit dimatikan karena OOM (penghitung oom_kill cgroup)."),
    (r"cgroup v2 evidence \(kernel counters, not log lines\) points to OOM\.", r"bukti cgroup v2 (penghitung kernel, bukan baris log) menunjuk ke OOM."),
    (r"An OpenVZ limit was probably reached \((.+?)\)\.", r"Kemungkinan limit OpenVZ tercapai (\1)."),
    (r"SIGKILL without OOM evidence or a failcnt increase: could be a manual kill, OOM on the host, or another killer; cannot be determined\.",
     r"SIGKILL tanpa bukti OOM atau kenaikan failcnt: bisa kill manual, OOM di host, atau pembunuh lain; tidak bisa dipastikan."),
    (r"Stopped from outside \(systemctl, a watchdog script, or kill\); not a crash\.", r"Dihentikan dari luar (systemctl, skrip watchdog, atau kill); bukan crash."),
    (r"Stopped by signal (\w+); the sender is unknown\.", r"Dihentikan sinyal \1; pengirimnya tidak diketahui."),
    (r"Normal exit; usually systemctl restart/stop or a watchdog script\.", r"Keluar normal; biasanya systemctl restart/stop atau skrip watchdog."),
    (r"The process exited right at start; check the configuration, port, or certificate file\.", r"Proses keluar tepat saat start; periksa konfigurasi, port, atau file sertifikat."),
    (r"The process exited by itself with an error code; see logExcerpt if present\.", r"Proses keluar sendiri dengan kode error; lihat cuplikan log bila ada."),
    (r"systemd considered the process unresponsive\.", r"systemd menganggap proses tidak merespons."),
    (r"systemd failed to run the unit; see the unit journal for details\.", r"systemd gagal menjalankan unit; lihat journal unit untuk rinciannya."),
    (r"MemAvailable was only (\d+) MB at the time of the event\.", r"MemAvailable hanya \1 MB saat kejadian."),
    (r"glibc message in the log: ", r"pesan glibc di log: "),
    (r"The kernel/system log recorded a segfault: ", r"Log kernel/sistem mencatat segfault: "),
    (r"The system log recorded OOM: ", r"Log sistem mencatat OOM: "),
    (r"The log points to a configuration/port problem: ", r"Log menunjuk ke masalah konfigurasi/port: "),
    (r"Seen only from /proc: the event time is an estimate \(\+-1 cycle\) and the exit signal is unknown because the ExecStopPost hook did not record it\.",
     r"Hanya terlihat dari /proc: waktu kejadian perkiraan (+-1 siklus) dan sinyal keluar tidak diketahui karena hook ExecStopPost tidak mencatatnya."),
    (r"The process was replaced by a new instance between two cycles; the ExecStopPost hook did not record its exit signal, so the cause is unknown\.",
     r"Proses diganti instance baru di antara dua siklus; hook ExecStopPost tidak mencatat sinyal keluarnya, jadi penyebabnya tidak diketahui."),
    (r"The process is in /proc but TCP connections to the IRC port failed repeatedly; it may be hung or out of file descriptors \(not confirmed\)\.",
     r"Proses ada di /proc tetapi koneksi TCP ke port IRC berulang kali gagal; mungkin macet atau kehabisan file descriptor (belum dipastikan)."),
    (r"Recovered from the systemd journal\.", r"Dipulihkan dari journal systemd."),
    (r"A Python traceback was recorded just before the process exited\.", r"Traceback Python tercatat tepat sebelum proses keluar."),
    (r"Deliberately stopped by UMON Shed to relieve resource pressure\.", r"Sengaja dihentikan UMON Shed untuk meredakan tekanan resource."),
    (r"Last seen ([\d:]+): ", r"Terakhir terlihat \1: "),
    (r"System free memory (\d+) MB\.", r"Memori bebas sistem \1 MB."),
    (r"RSS rose (\d+) -> (\d+) MB in (\d+) min \(possible memory leak\)\.", r"RSS naik \1 -> \2 MB dalam \3 menit (mungkin memory leak)."),
)


def hint(lang, text):
    if lang == "id" and text:
        for pattern, repl in HINTS:
            text = re.sub(pattern, repl, text)
    return text


# /umon procs all (.txt): labels only, anchored so process command lines stay untouched.
FULL = (
    (r"^VPS DETAILS ", "DETAIL VPS "), (r"^\[ACCOUNT (.+?)\] ", r"[AKUN \1] "), (r"^\[Time\] ", "[Waktu] "),
)


def reply(lang, text):
    if lang == "id" and text:
        if re.match(KILL_HEAD, text.split("\n", 1)[0]):
            return lines(lang, text, KILL)
        for pattern, repl in REPLIES:
            m = re.match(r"(?:%s)\Z" % pattern, text)
            if m:
                return m.expand(repl)
    return text


# /umon why: replacements applied line by line. The [Label] part and kill commands are left as they are.
WHY = (
    (r"LOAD CAUSE", "PENYEBAB BEBAN"), (r" — requested$", " — diminta"),
    (r"(\d+)% live processes \+ (\d+)% dead children \(short-lived\) = (\d+)% · (\d+)% NOT traced \(kernel/IO\)",
     r"\1% proses hidup + \2% proses anak yang sudah mati (berumur pendek) = \3% · \4% TIDAK terlacak (kernel/IO)"),
    (r"(\d+) new processes/s", r"\1 proses baru/dtk"), (r"([\d.]+) new processes/s", r"\1 proses baru/dtk"),
    (r"(\d+) new processes from ", r"\1 proses baru dari "),
    (r"CPU is mostly SYSTEM \((\d+)%\): kernel work \(fork/network/IO\), not code computation",
     r"CPU sebagian besar SYSTEM (\1%): kerja kernel (fork/jaringan/IO), bukan komputasi kode"),
    (r"CPU is mostly niced processes \((\d+)%\): background work \(e\.g\. media or batch jobs\) using up the quota",
     r"CPU sebagian besar proses nice (\1%): kerja latar (mis. media atau batch) menghabiskan kuota"),
    (r"CPU is mostly USER \((\d+)%\): some program is computing heavily", r"CPU sebagian besar USER (\1%): ada program yang menghitung berat"),
    (r"steal (\d+)%: the physical host/node is busy, not your processes", r"steal \1%: host/node fisik sibuk, bukan proses Anda"),
    (r" · own CPU ", " · CPU sendiri "), (r" \+ dead-children ", " + anak mati "), (r" (\d+) procs\b", r" \1 proses"),
    (r" spawns short-lived processes using (\d+)% CPU \(already dead, not in the process list\)",
     r" melahirkan proses berumur pendek yang memakai \1% CPU (sudah mati, tidak ada di daftar proses)"),
    (r"(\d+) processes born in (\d+) s \(≈(\d+)/s\):", r"\1 proses lahir dalam \2 dtk (≈\3/dtk):"),
    (r" · parent: ", " · induk: "), (r"only (\d+) caught in (\d+) s", r"hanya \1 tertangkap dalam \2 dtk"),
    (r"fork rate (\S+)/s ≈ (\d+) processes in (\d+) s, the watcher saw only (\d+): the rest died before being read; see \[CPU spawner\] for the parent",
     r"laju fork \1/dtk ≈ \2 proses dalam \3 dtk, pemantau hanya melihat \4: sisanya mati sebelum terbaca; induknya lihat di [CPU spawner]"),
    (r"(\d+)% CPU is still untraced even with dead children counted: kernel/IO/network work, or processes that are not direct children \(detached daemons\)",
     r"\1% CPU masih tak terlacak walau anak mati sudah dihitung: kerja kernel/IO/jaringan, atau proses bukan anak langsung (daemon lepas)"),
    (r"STOP WITHOUT A PID \(copy\)", "HENTIKAN TANPA PID (salin)"), (r"\bCAUSE$", "PENYEBAB"),
    (r"⚠️ not enabled: send /umon kill on", "⚠️ belum aktif: kirim /umon kill on"),
    (r"nothing worth stopping: no project is using notably much CPU/RAM \(load comes from short-lived processes, not one process\)",
     "tidak ada yang perlu dihentikan: tidak ada proyek yang memakai CPU/RAM menonjol (beban dari proses berumur pendek, bukan satu proses)"),
)


def why(lang, text):
    if lang != "id" or not text:
        return text
    lines = []
    for line in text.split("\n"):
        for pattern, repl in WHY:
            line = re.sub(pattern, repl, line)
        lines.append(line)
    return "\n".join(lines)


# /umon procs and /umon history: line-by-line replacements anchored to the start of a line, so log excerpts stay untouched.
PROCS = (
    (r"^👤 ACCOUNTS$", "👤 AKUN"), (r"^🧩 HEAVIEST SERVICES \(ordered by CPU/RAM pressure\)$", "🧩 LAYANAN TERBERAT (urut tekanan CPU/RAM)"),
    (r"^📌 HEAVIEST PROCESSES$", "📌 PROSES TERBERAT"), (r"^(\[\+\d+) other accounts\] small, not shown$", r"\1 akun lain] kecil, tidak ditampilkan"),
    (r"^(\[Suspect\]) not certain: (\d+)% CPU cannot be traced to a process · largest visible ", r"\1 belum pasti: \2% CPU tidak terlacak ke proses · terbesar yang terlihat "),
    (r"^(\[Suspect\]) none \(CPU (\d+)%, RAM (\d+)%; both below 50%\)$", r"\1 tidak ada (CPU \2%, RAM \3%; keduanya di bawah 50%)"),
    (r"^(\[Suspect\].*)\((\d+)% of all load\)", r"\1(\2% dari semua beban)"), (r"^(\[Suspect\].*)\((\d+)% of RAM\)", r"\1(\2% dari RAM)"),
    (r"^➡️ /umon procs all \(full file\)", "➡️ /umon procs all (file lengkap)"), (r"^no matching process \((.*)\)\.$", r"tidak ada proses yang cocok (\1)."),
)
HISTORY = (
    (r"^umon history — (\d+) of (\d+) records match", r"riwayat umon — \1 dari \2 catatan cocok"), (r"^query: ", "pencarian: "),
    (r"^now: ", "sekarang: "), (r"^no matching records\. Try looser filters \(e\.g\. since:7d\) or type 'help'\.$",
                                r"tidak ada catatan yang cocok. Longgarkan filter (mis. since:7d) atau ketik 'help'."),
    (r"^no matching records\. Ledger is empty\.$", "tidak ada catatan yang cocok. Ledger kosong."),
    (r"^(   .*)\bNOT recovered$", r"\1BELUM pulih"), (r"^(   .*)\brecovered, down ", r"\1pulih, mati "), (r"^(   .*)\brecovered$", r"\1pulih"),
    (r"^(   .*)\bmedian gap ", r"\1jeda median "), (r"^… \+(\d+) older episodes \(narrow with (.*)\)$", r"… +\1 episode lebih lama (persempit dengan \2)"),
    (r"^patterns:$", "pola:"), (r"^… \+(\d+) more \(add filters or -n\)$", r"… +\1 lagi (tambah filter atau -n)"),
    (r"^time: ", "waktu: "), (r"^recovered: yes, downtime ", "pulih: ya, mati "), (r"^recovered: yes$", "pulih: ya"), (r"^recovered: no$", "pulih: belum"),
    (r"^attempt #", "percobaan #"), (r"^sources: ", "sumber: "), (r"^likely cause: ", "kemungkinan penyebab: "), (r"^id not found$", "id tidak ditemukan"),
)


# `umon status` and `umon history` on screen. Anchored to whole lines or fixed prefixes so log lines stay untouched.
# --json, --tsv and --alerts are never translated. Table labels keep their width.
STATUS = (
    (r"^USED  ", "PAKAI "), (r"^IDLE ", "SISA "), (r"^System\[", "Sistem["), (r"^(\+\d+) more\[", r"\1 lagi["),
    (r"^\[SERVICE\] '(.*)' not found\.$", r"[SERVICE] '\1' tidak ditemukan."),
    (r"^PID    : (.*) \| Owner: ", r"PID    : \1 | Pemilik: "), (r"^Threads: (\d+) \| Open FDs: ", r"Threads: \1 | FD terbuka: "),
    (r"^(Guard  : )SAFE \(0 alerts\)$", r"\1AMAN (0 peringatan)"), (r"^(Guard  : )WARNING ", r"\1WASPADA "),
    (r"^LAST LOG:$", "LOG TERAKHIR:"),
    (r"^LAST 6 HOURS HISTORY$", "RIWAYAT 6 JAM TERAKHIR"), (r"^\[Health\] NOT MONITORED$", "[Health] TIDAK DIPANTAU"),
    (r"^• Umon collector down / stale data$", "• Collector Umon mati / data basi"),
    (r"^• Start the daemon to monitor\.$", "• Jalankan daemon untuk memantau."),
    (r"^\[Health\] HEALTHY$", "[Health] SEHAT"), (r"^• all systems normal$", "• semua sistem normal"),
    (r"^• No spikes or alerts$", "• Tidak ada lonjakan/peringatan"), (r"^  in the last 6 hours\.$", "  dalam 6 jam terakhir."),
    (r"^\[Health\] WARNING \((\d+) records?\)$", r"[Health] WASPADA (\1 catatan)"), (r"^• 6h peak: ", "• Puncak 6 jam: "),
    (r"^(• \[\S+\] \d+)x events \((.+) ago\)$", r"\1x kejadian (\2 lalu)"),
    (r"^→ Details: history \[keyword\]$", "→ Rincian: history [kata kunci]"),
)
RECENT = (
    (r"^HISTORY (\d+)H ", r"RIWAYAT \1 JAM "), (r"^Samples: (\d+) points \(last (\d+)h\)$", r"Sampel : \1 titik (\2 jam terakhir)"),
    (r"^(CPU    : |RAM    : )avg (\S+) \| peak ", r"\1rata \2 | puncak "), (r"^Security & containers:$", "Keamanan & container:"),
    (r"^• No matching records ", "• Tidak ada catatan "), (r"^• No alerts/incidents recorded$", "• Tidak ada peringatan/insiden"),
    (r"^  in the last (\d+) hours\.$", r"  dalam \1 jam terakhir."), (r"^Summary: ", "Ringkasan: "),
    (r"^(\+\d+) more events \(use --all\)$", r"\1 kejadian lagi (pakai --all)"), (r"^   run: umon bb verify$", "   jalankan: umon bb verify"),
    (r"^!! Blackbox: HMAC chain INVALID$", "!! Blackbox: rantai HMAC RUSAK"),
)


# `umon why <service>`. HEAD is everything above the separator: only unindented labels, so log excerpts stay untouched.
WHY_HEAD = (
    (r"^WHY ", "KENAPA "), (r"^Event   : (.*) \((\S+) ago\)$", r"Waktu   : \1 (\2 lalu)"),
    (r"^Record  : (\d+) of (\d+) ", r"Catatan : \1 dari \2 "), (r"^Cause   : ", "Sebab   : "), (r"^Message : ", "Pesan   : "),
    (r"^Cause not recorded\. Without the hook$", "Sebab tidak tercatat. Tanpa hook"),
    (r"^systemd, kill -9 and crash cannot$", "systemd, kill -9 dan crash tidak"),
    (r"^be told apart \(use install\.sh\)\.$", "bisa dibedakan (pakai install.sh)."),
    (r"^Likely  : ", "Dugaan  : "), (r"^Code    : ", "Kode    : "),
    (r"^Restored: yes, down (\d+)s$", r"Pulih   : ya, mati \1 dtk"), (r"^Restored: yes$", "Pulih   : ya"),
    (r"^Restored: not recorded$", "Pulih   : tidak tercatat"), (r"^Sources : ", "Sumber  : "), (r"^Last log:$", "Log terakhir:"),
)
WHY_TAIL = (
    (r"^Blackbox: no frames in the$", "Blackbox: tidak ada frame dalam"), (r"^  (\d+) s before the event\.$", r"  \1 dtk sebelum kejadian."),
    (r"^  that window \((.*)\)\.$", r"  rentang itu (\1)."), (r"^  Dumps are only made on anomalies$", "  Dump hanya dibuat saat anomali"),
    (r"^  or unclean restarts\.$", "  atau restart tidak bersih."), (r"^  (\d+) unreadable dumps: ", r"  \1 dump tak terbaca: "),
    (r"^Blackbox before the event:$", "Blackbox sebelum kejadian:"),
    (r"^  last frame (\S+) before death$", r"  frame akhir \1 sebelum mati"), (r"^  peak: RAM (\S+) load ", r"  puncak: RAM \1 load "),
    (r"^  peak memory PSI ", "  puncak PSI memori "), (r"^  some frames marked ANOMALY$", "  ada frame bertanda ANOMALY"),
    (r"^Top processes \(last frame\):$", "Proses teratas (frame akhir):"), (r" \(up\)$", " (naik)"), (r" \(down\)$", " (turun)"),
    (r" \(stable\)$", " (stabil)"), (r"^Chain  : OK \(evidence intact\)$", "Rantai : OK (bukti utuh)"),
    (r"^!! Chain (\S+): evidence doubtful$", r"!! Rantai \1: bukti diragukan"), (r"^   run: umon bb verify$", "   jalankan: umon bb verify"),
    (r"^Chain  : (\S+) \(unproven\)$", r"Rantai : \1 (belum terbukti)"),
)


def lines(lang, text, *tables):
    if lang != "id" or not text:
        return text
    out = []
    for line in text.split("\n"):
        for table in tables:
            for pattern, repl in table:
                line = re.sub(pattern, repl, line)
        out.append(line)
    return "\n".join(out)
