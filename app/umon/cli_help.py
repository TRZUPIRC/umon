"""`umon help` text."""


HELP_ID = (                              # each line stays within 38 columns
    "umon status      Laporan server",
    "umon doctor      Kesehatan & fitur",
    "umon web on|off  Panel web",
    "  (halaman status tetap aktif)",
    "umon web sessions  Login web aktif",
    "umon shed        Kurangi beban",
    "umon setup       Ubah pengaturan",
    "umon lang en|id  Bahasa tampilan",
    "umon uninstall   Hapus UMON",
)


def render_adaptive_help(lang=None):
    from . import VERSION
    if lang is None:
        from .cli_cfg import load_cfg
        lang = load_cfg().get("language", "en")
    if lang == "id":
        return "\n".join(("UMON v%s" % VERSION, "") + HELP_ID)
    return "\n".join([
        "UMON v%s" % VERSION,
        "",
        "umon status      Server report",
        "umon doctor      Health & features",
        "umon web on|off  Web panel (status page stays on)",
        "umon web sessions  List or end web logins",
        "umon shed        Load shedding (plan, status, priorities)",
        "umon setup       Change settings",
        "umon lang en|id  Interface language",
        "umon uninstall   Remove UMON",
    ])
