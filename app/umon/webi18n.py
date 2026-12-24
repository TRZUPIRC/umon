"""Indonesian web dashboard. The English page is the source: when language=id, exact snippets of it are
replaced before it is sent. Each snippet carries enough markup or code to match only visible text.
tests/test_i18n.py fails if a snippet no longer exists in its page."""
import re

from .i18n import phrase


def _text(before, after, *pairs):
    """Pairs that share the same surroundings, e.g. <span>X</span>."""
    return [(before + en + after, before + idn + after) for en, idn in pairs]


DASH = (
    [("<!doctype html><html><head>", '<!doctype html><html lang="id"><head>')]
    # header, tabs, toolbars
    + _text('title="', '"', ("Trends: 24 hours - 30 days", "Tren: 24 jam - 30 hari"), ("Refresh", "Muat ulang"),
            ("Download", "Unduh"), ("Rename", "Ubah nama"), ("Delete", "Hapus"), ("New Folder", "Folder Baru"),
            ("Upload", "Unggah"))
    + _text(">", "</button>", ("TRENDS", "TREN"), ("Turn off", "Matikan"), ("All", "Semua"), ("Upload", "Unggah"),
            ("clear", "bersihkan"), ("Run", "Jalankan"), ("Cancel", "Batal"))
    + _text("<span>", "</span></button>", ("Processes", "Proses"), ("System", "Sistem"), ("Files", "Berkas"))
    + _text('placeholder="', '"', ("Filter process / port...", "Saring proses / port..."),
            ("Type a command...", "Ketik perintah..."), ("Command...", "Perintah..."), ("Filter...", "Saring..."))
    + [('class="lout-txt">Logout<', 'class="lout-txt">Keluar<'), (">Loading...<", ">Memuat...<"),
       ("+ Upload</label>", "+ Unggah</label>"),
       ("'⚠ ACTIVE: '", "'⚠ AKTIF: '"), ("' — close when not in use'", "' — tutup jika tidak dipakai'"),
       ("ownBtn.textContent=POWN==='all'?'All'", "ownBtn.textContent=POWN==='all'?'Semua'"),
       ("dpo.textContent=POWN==='all'?'All'", "dpo.textContent=POWN==='all'?'Semua'")]
    # dialogs and files
    + _text("<span>", "</span><b>", ("Name", "Nama"), ("Size", "Ukuran"), ("Modified", "Diubah"),
            ("Permission", "Izin"), ("Owner &amp; State", "Pemilik &amp; Status"), ("RSS Memory", "Memori RSS"),
            ("Systemd Unit", "Unit Systemd"), ("Status & PID", "Status & PID"), ("Uptime / Restart", "Uptime / Restart"),
            ("Web User", "User Web"), ("SSH Sessions / Blocked", "Sesi SSH / Diblokir"))
    + [("pop('Confirm',", "pop('Konfirmasi',"), ("'Detail File'", "'Detail Berkas'"),
       ("↓ Download</button>", "↓ Unduh</button>"), ("✎ Rename</button>", "✎ Ubah nama</button>"),
       ("✕ Delete</button>", "✕ Hapus</button>"), ("<small>Empty folder.</small>", "<small>Folder kosong.</small>"),
       ("<small>Empty.</small>", "<small>Kosong.</small>"),
       ("'Failed to open folder'", "'Gagal membuka folder'"), ("'Failed to load directory'", "'Gagal memuat folder'"),
       ("askPrompt('New Folder','Location: ~/'", "askPrompt('Folder Baru','Lokasi: ~/'"),
       ("'Folder name...','Create'", "'Nama folder...','Buat'"),
       ("askPrompt('Rename', 'Item: '", "askPrompt('Ubah nama', 'Item: '"),
       ("'New name...', 'Save'", "'Nama baru...', 'Simpan'"), ("msg(r.msg||'Done')", "msg(r.msg||'Selesai')"),
       ("{msg(r.msg||'Done');", "{msg(r.msg||'Selesai');"), ("msg(r.msg||'Deleted')", "msg(r.msg||'Terhapus')"),
       ("'Calculating...'", "'Menghitung...'"), ("msg:'Invalid response'", "msg:'Respons tidak valid'"),
       ("msg:'Connection lost'", "msg:'Koneksi terputus'"), ("pop('Upload to Server',", "pop('Unggah ke Server',"),
       (">Preparing...<", ">Menyiapkan...<"), ("Destination: ~/", "Tujuan: ~/"),
       ("'Transfer cancelled'", "'Transfer dibatalkan'"), ("`Failed: ${", "`Gagal: ${"),
       ("} file(s) uploaded`", "} berkas terunggah`"), ("`Delete ${isDir", "`Hapus ${isDir"),
       ("will be permanently deleted.", "akan dihapus permanen."), ("'Delete',async", "'Hapus',async"),
       ("r.title||'Result'", "r.title||'Hasil'"), ("'[Connection error]'", "'[Koneksi bermasalah]'")]
    # processes and services
    + [("pop(`Group ${name}", "pop(`Grup ${name}"), ("MGRP?'Group':'PID'", "MGRP?'Grup':'PID'"),
       ("} processes · ", "} proses · "), ("MGRP?'groups':'processes'", "MGRP?'grup':'proses'"),
       ("'Highest → Lowest':'Lowest → Highest'", "'Tertinggi → Terendah':'Terendah → Tertinggi'"),
       ("<small>No data.</small>", "<small>Tidak ada data.</small>"), ("`Free: ${", "`Sisa: ${"),
       ("'Filter folder...':'Filter processes / PID...'", "'Saring folder...':'Saring proses / PID...'"),
       ("${ICO_PAUSE}Pause<", "${ICO_PAUSE}Jeda<"), ("${ICO_PLAY}Resume<", "${ICO_PLAY}Lanjutkan<"),
       ("${ICO_SHD}Quarantine<", "${ICO_SHD}Karantina<"), ("${ICO_KILL}Kill PID<", "${ICO_KILL}Matikan PID<"),
       ("⏹ Stop Unit<", "⏹ Stop Unit<"), ("USER-LOCAL mode: root &amp; systemd controls locked",
                                           "Mode USER-LOCAL: kontrol root &amp; systemd dikunci"),
       ("`Terminate ${p.name}?`", "`Matikan ${p.name}?`"), ("`Send SIGKILL to <b", "`Kirim SIGKILL ke <b"),
       ("'Kill PID',()", "'Matikan PID',()"), ("`Run <b", "`Jalankan <b"),
       ("Service will stay stopped until started again.", "Layanan tetap berhenti sampai dijalankan lagi."),
       ("pop(`Service · ", "pop(`Layanan · "), ("p.running?'RUNNING':'DOWN'", "p.running?'JALAN':'MATI'"),
       ("p.running?'RUN':'DOWN'", "p.running?'JALAN':'MATI'")]
    # status, process list, system
    + _text("<b>", "</b>", ("MONITORED SERVICES", "LAYANAN DIPANTAU"), ("TOP 5 RESOURCE", "5 PEMAKAI TERATAS"),
            ("LISTENING PORTS", "PORT TERBUKA"), ("OPEN PORTS", "PORT TERBUKA"), ("SYSTEM & KERNEL", "SISTEM & KERNEL"),
            ("NETWORK INTERFACES", "ANTARMUKA JARINGAN"), ("NETWORK & SECURITY", "JARINGAN & KEAMANAN"),
            ("SECURITY & SESSION", "KEAMANAN & SESI"), ("EVENTS & DIAGNOSTICS", "KEJADIAN & DIAGNOSTIK"),
            ("VPS HEALTH (6H)", "KESEHATAN VPS (6 JAM)"))
    + _text("<span>", " ↗</span>", ("Operating System", "Sistem Operasi"), ("Virtualization", "Virtualisasi"),
            ("Kernel & Uptime", "Kernel & Uptime"), ("Processor & Load", "Prosesor & Beban"))
    + _text("<span>", "</span><span>↗</span>", ("Quarantine", "Karantina"), ("Open Ports", "Port Terbuka"))
    + [("} ACTIVE</span>", "} AKTIF</span>"), ("'● HEALTHY':'▲ ATTENTION'", "'● SEHAT':'▲ PERHATIAN'"),
       ("} OPEN</span>", "} TERBUKA</span>"), ("} LISTENING</span>", "} TERBUKA</span>"),
       ("<small>No open ports.</small>", "<small>Tidak ada port terbuka.</small>"),
       ("'▲ Collapse'", "'▲ Ciutkan'"), ("+' more'", "+' lagi'"), ("} blocked</b>", "} diblokir</b>"),
       ("● Kernel Sentinel Active", "● Kernel Sentinel Aktif"), ("No 6H spikes ↗", "Tidak ada lonjakan 6 jam ↗"),
       ("os:['Operating System',", "os:['Sistem Operasi',"), ("virt:['Virtualization & Net',", "virt:['Virtualisasi & Jaringan',"),
       ("['Network',vd.net", "['Jaringan',vd.net"), ("['Processes',D.procs", "['Proses',D.procs"),
       ("cpu:['Processor & Load',", "cpu:['Prosesor & Beban',"), ("['Load 1/5/15m',", "['Beban 1/5/15 mnt',"),
       ("['Usage',", "['Pemakaian',"), ("'Tap outside / ✕ to close'", "'Ketuk di luar / ✕ untuk menutup'")]
)

TRENDS = (
    ("&larr; Dashboard</a>", "&larr; Dasbor</a>"), (">Report</a>", ">Laporan</a>"), (">Logout</button>", ">Keluar</button>"),
    ("UMON · Trends</title>", "UMON · Tren</title>"), ("['Load',[6]", "['Beban',[6]"),
    ("'Network in / out'", "'Jaringan masuk / keluar'"),
    ('No data yet. Set "trends": {"enabled": true} in the config, then restart umon.',
     'Belum ada data. Set "trends": {"enabled": true} di config, lalu restart umon.'),
)

# Server replies shown as a toast: (full-match pattern, replacement). Command output is not translated.
MESSAGES = (
    (r"Not found", "Tidak ditemukan"), (r"The root directory cannot be deleted", "Folder utama tidak boleh dihapus"),
    (r"Item not found", "Item tidak ditemukan"), (r"Deleted: (.+)", r"Terhapus: \1"),
    (r"Invalid folder name", "Nama folder tidak valid"), (r"Folder '(.+)' created", r"Folder '\1' dibuat"),
    (r"Invalid new name", "Nama baru tidak valid"), (r"Source item not found", "Item asal tidak ditemukan"),
    (r"Destination name already exists", "Nama tujuan sudah ada"), (r"Renamed to: (.+)", r"Nama diubah menjadi: \1"),
    (r"Saved: (.+)", r"Tersimpan: \1"), (r"Invalid file name", "Nama berkas tidak valid"),
    (r"File size exceeds the 64MB limit", "Ukuran berkas melebihi batas 64MB"),
    (r"This service has no systemd unit", "Layanan ini tidak punya unit systemd"),
    (r"System unit '(.+)' is protected", r"Unit sistem '\1' dilindungi"), (r"System PID is protected", "PID sistem dilindungi"),
    (r"Process '(.+)' is protected", r"Proses '\1' dilindungi"),
    (r"Not available from the panel; run it from the CLI", "Tidak tersedia di panel; jalankan lewat CLI"),
    (r"PID (\d+) \((.+)\) terminated", r"PID \1 (\2) dimatikan"), (r"PID (\d+) \((.+)\) paused \(STOP\)", r"PID \1 (\2) dijeda (STOP)"),
    (r"PID (\d+) \((.+)\) resumed", r"PID \1 (\2) dilanjutkan"), (r"Unknown action", "Aksi tidak dikenal"),
    (r"Write actions are disabled \(Web UI read-only\)\.", "Aksi tulis dinonaktifkan (Web UI hanya-baca)."),
)


def page(lang, html, table=DASH):
    if lang == "id":
        for en, idn in table:
            html = html.replace(en, idn)
    return html


def result(lang, res):
    """A copy of an API reply with its msg translated."""
    text = res.get("msg")
    if lang == "id" and text:
        for pattern, repl in MESSAGES:
            if re.fullmatch(pattern, text):
                return dict(res, msg=re.sub(pattern, repl, text))
    return res


def live(lang, data):
    """A copy of the /api payload with warning and crash texts translated; the cached original is not touched."""
    if lang != "id":
        return data
    out = dict(data)
    for key in ("snap",):
        if isinstance(out.get(key), dict):
            part = dict(out[key])
            for name in ("warnings", "crashes"):
                if part.get(name):
                    part[name] = [dict(x, message=phrase(lang, x.get("message"))) for x in part[name]]
            out[key] = part
    return out
