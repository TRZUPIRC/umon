"""38-column line cutter (no heavy dependencies); used by the CLI, notifications, and bot."""


def format_cli_38(text, w=38):
    import re, textwrap
    ansi = re.compile(r'\033\[[0-9;]*m')
    out = []
    for raw in str(text).splitlines():
        st = raw.strip()
        if st.startswith(('{', '["', '[{"')):
            out.append(raw); continue
        pl = ansi.sub('', raw)
        if re.fullmatch(r'[=\-]{10,}', pl.strip()):
            out.append(raw.replace(pl.strip(), pl.strip()[0] * w)); continue
        if len(pl) <= w:
            out.append(raw); continue
        if ':' in pl and not pl.lstrip().startswith(('http', '[')):
            i = pl.find(':')
            if 2 <= i <= 24:
                l, r = pl[:i+1].rstrip(), pl[i+1:].strip()
                out.extend([f"{l} {r}"] if len(l)+1+len(r) <= w else [l] + ["  "+x for x in textwrap.wrap(r, w-2, break_long_words=True)])
                continue
        out.extend(textwrap.wrap(pl, w, subsequent_indent="  ", break_long_words=True))
    return "\n".join(out) + ("\n" if str(text).endswith("\n") else "")
