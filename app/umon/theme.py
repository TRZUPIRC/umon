"""Dark and light theme for the web panel.

The pages are written with dark colors. Each color becomes a CSS variable and its light value is derived here,
so a new color in a page is themed without keeping a second palette by hand.
"""
import colorsys
import re

# not after "&" (HTML entities); white stays white (text on colored buttons)
_HEX = re.compile(r"(?<=[:\s,('\"?])#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])")
_SVG = re.compile(r'\b(stroke|fill)="(var\(--u-[0-9a-f]{6}\)|\$\{[^}"]*--u-[^}"]*\})"')

BUTTON = ('<button type="button" id="thm" class="ibtn" style="height:26px;width:28px" onclick="umonTheme()" '
          'title="Theme" aria-label="Theme"></button>')

_SCRIPT = """<script>(function(){
var K='umon-theme',M=['auto','light','dark'],q=matchMedia('(prefers-color-scheme: light)');
var ICON={auto:'\\u25D0',light:'\\u2600',dark:'\\u263E'};
function get(){try{var v=localStorage.getItem(K);return M.indexOf(v)<0?'auto':v}catch(e){return window.__thm||'auto'}}
function apply(){var m=get(),t=m==='auto'?(q.matches?'light':'dark'):m,d=document.documentElement;
d.setAttribute('data-theme',t);
var c=document.querySelector('meta[name="theme-color"]');if(c)c.content=getComputedStyle(d).getPropertyValue('--u-111722').trim()||c.content;
var b=document.getElementById('thm');if(b){b.textContent=ICON[m];b.title='Theme: '+m}}
window.umonTheme=function(){var n=M[(M.indexOf(get())+1)%3];window.__thm=n;try{localStorage.setItem(K,n)}catch(e){}apply()};
apply();document.addEventListener('DOMContentLoaded',apply);
if(q.addEventListener)q.addEventListener('change',apply);
window.addEventListener('storage',apply);
})();</script>"""


def light(color):
    """Light-theme value of a dark-theme color ("rrggbb" -> "#rrggbb"), same hue."""
    h, lum, sat = colorsys.rgb_to_hls(*(int(color[i:i + 2], 16) / 255.0 for i in (0, 2, 4)))
    if lum < 0.14:
        new = min(0.985, 0.90 + lum * 0.7)          # backgrounds: the raised surface stays the lighter one
    elif lum < 0.35 and not (sat > 0.65 and lum >= 0.2):
        new = 0.95 - lum * 0.6                      # borders, hover and selected states
    elif sat > 0.4:
        new = min(lum, 0.38)                        # accents: dark enough to read on white
    else:
        new = min(1.0 - lum, 0.45)                  # text
    return "#%02x%02x%02x" % tuple(int(round(v * 255)) for v in colorsys.hls_to_rgb(h, max(new, 0.08), sat))


def apply(page):
    used = set()

    def var(m):
        c = m.group(1).lower()
        if len(c) == 3:
            c = "".join(x * 2 for x in c)
        if c == "ffffff":
            return m.group(0)
        used.add(c)
        return "var(--u-%s)" % c

    page = _HEX.sub(var, page)
    page = _SVG.sub(lambda m: 'style="%s:%s"' % (m.group(1), m.group(2)), page)   # SVG attributes cannot hold var()
    page = page.replace("rgba(0,0,0,", "rgba(0,0,0,var(--u-shade)*")            # softer shadows when light
    page = re.sub(r"rgba\(0,0,0,var\(--u-shade\)\*([0-9.]+)\)", r"rgba(0,0,0,calc(var(--u-shade)*\1))", page)
    used.add("111722")
    cols = sorted(used)
    css = "<style>:root{color-scheme:dark;--u-shade:1;%s}:root[data-theme=light]{color-scheme:light;--u-shade:.25;%s}</style>" % (
        "".join("--u-%s:#%s;" % (c, c) for c in cols), "".join("--u-%s:%s;" % (c, light(c)) for c in cols))
    return page.replace("</head>", css + _SCRIPT + "</head>", 1)
