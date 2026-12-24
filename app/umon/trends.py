"""Light trends: one fixed-size binary ring file (minutes for 24 h + hours for 30 days). Off by default (trends.enabled)."""
import math, os, stat, struct, time

NAME = "trends.bin"
MAGIC = b"UMTR1\0\0\0"
SLOT = struct.Struct("<II8f")                     # bucket start, count, values
FIELDS = ("cpu", "cpu_max", "mem", "mem_max", "disk", "load", "rx", "tx")
PEAKS = (1, 3)
TIERS = {"min": (60, 1440), "hour": (3600, 720)}
RANGES = {"24h": ("min", 86400), "7d": ("hour", 7 * 86400), "30d": ("hour", 30 * 86400)}
SIZE = len(MAGIC) + sum(n for _r, n in TIERS.values()) * SLOT.size
NAN = float("nan")


def _offset(tier, ts):
    res, n = TIERS[tier]
    base = len(MAGIC) + (TIERS["min"][1] * SLOT.size if tier == "hour" else 0)
    return base + (ts // res) % n * SLOT.size


def _open(path):
    """The collector (may be root) writes into data/ owned by run_user: reject symlinks/hardlinks, recreate if invalid."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == SIZE and os.pread(fd, len(MAGIC), 0) == MAGIC:
            return fd
        os.close(fd)
    except OSError:
        pass
    if os.path.lexists(path):
        os.unlink(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    os.fchmod(fd, 0o644)
    os.ftruncate(fd, SIZE)
    os.pwrite(fd, MAGIC, 0)
    return fd


def record(path, values, now):
    """values: 8 numbers in FIELDS order (NaN = absent). Averaged directly into minute and hour buckets."""
    fd = _open(path)
    try:
        for tier, (res, _n) in TIERS.items():
            start, off = int(now) // res * res, _offset(tier, int(now))
            old = SLOT.unpack(os.pread(fd, SLOT.size, off))
            ts, count, cur = old[0], old[1], list(old[2:])
            if ts != start:
                count, cur = 0, [NAN] * len(FIELDS)
            for i, v in enumerate(values):
                if math.isnan(v):
                    continue
                if math.isnan(cur[i]):
                    cur[i] = v
                elif i in PEAKS:
                    cur[i] = max(cur[i], v)
                else:
                    cur[i] += (v - cur[i]) / (count + 1)
            os.pwrite(fd, SLOT.pack(start, count + 1, *cur), off)
    finally:
        os.close(fd)


def read(path, rng, now=None):
    """[[ts, values...]] in time order; [] if the file is missing or invalid."""
    tier, span = RANGES[rng]
    res, n = TIERS[tier]
    now = int(time.time() if now is None else now)
    try:
        with open(path, "rb") as f:
            buf = f.read(SIZE + 1)
    except OSError:
        return []
    if len(buf) != SIZE or not buf.startswith(MAGIC):
        return []
    base = _offset(tier, 0)
    out = []
    for i in range(n):
        slot = SLOT.unpack_from(buf, base + i * SLOT.size)
        if slot[1] and now - span < slot[0] <= now:
            out.append([slot[0]] + [None if math.isnan(v) else round(v, 1) for v in slot[2:]])
    return sorted(out)


class Sampler(object):
    def __init__(self):
        self.prev = None

    def sample(self, disk_path, proc="/proc", now=None):
        now = time.time() if now is None else now
        cpu = mem = disk = load = rx = tx = NAN
        busy = total = net = None
        try:
            with open(proc + "/stat") as f:
                v = [int(x) for x in f.readline().split()[1:9]]
            total, busy = sum(v), sum(v) - v[3] - v[4]
        except (OSError, ValueError, IndexError):
            pass
        try:
            with open(proc + "/meminfo") as f:
                m = dict((l.split(":")[0], int(l.split()[1])) for l in f if len(l.split()) > 1)
            from .util import mem_avail
            mem = 100.0 * (1 - mem_avail(m) / float(m["MemTotal"]))
        except (OSError, ValueError, KeyError, ZeroDivisionError):
            pass
        try:                                       # physical/VPS interfaces only: bridges/veth would count twice
            with open(proc + "/net/dev") as f:
                rows = [l.split(":", 1) for l in f.readlines()[2:]]
            vals = [r[1].split() for r in rows if not r[0].strip().startswith(("lo", "docker", "veth", "br-", "virbr"))]
            net = (sum(int(x[0]) for x in vals), sum(int(x[8]) for x in vals))
        except (OSError, ValueError, IndexError):
            pass
        for p in (disk_path, "/"):
            try:
                s = os.statvfs(p)
                used = s.f_blocks - s.f_bfree
                disk = 100.0 * used / (used + s.f_bavail)
                break
            except (OSError, ZeroDivisionError):
                pass
        try:
            load = os.getloadavg()[0]
        except OSError:
            pass
        if self.prev:
            t0, busy0, total0, net0 = self.prev
            if total is not None and total0 is not None and total > total0:
                cpu = max(0.0, min(100.0, 100.0 * (busy - busy0) / (total - total0)))
            if net and net0 and now > t0 and net[0] >= net0[0] and net[1] >= net0[1]:
                rx, tx = (net[0] - net0[0]) / (now - t0), (net[1] - net0[1]) / (now - t0)
        self.prev = (now, busy, total, net)
        return [cpu, cpu, mem, mem, disk, load, rx, tx]


PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMON · Trends</title>
<style>body{margin:0;padding:10px;background:#080c11;color:#d6deeb;font:12px ui-monospace,monospace;max-width:900px;margin:auto}
a,button{color:#58a6ff;background:#111722;border:1px solid #1f2a3a;border-radius:5px;padding:4px 10px;font:inherit;text-decoration:none;cursor:pointer}
button.on{background:#1f6feb;color:#fff}.c{margin-top:10px;background:#111722;border:1px solid #1f2a3a;border-radius:6px;padding:6px}
svg{width:100%;height:90px;display:block}path{fill:none;stroke-width:1.4;vector-effect:non-scaling-stroke;stroke-linecap:round}</style></head><body>
<a href="/">&larr; Dashboard</a> <a href="/report">Report</a> <button onclick="out()">Logout</button> <span id="b"></span><div id="g"></div><script>
const SPAN={'24h':[86400,60],'7d':[604800,3600],'30d':[2592000,3600]};let R='24h';
const kb=v=>v>=1048576?(v/1048576).toFixed(1)+' MB/s':(v/1024).toFixed(1)+' KB/s',pc=v=>v.toFixed(1)+'%';
const CH=[['CPU',[1,2],100,pc],['RAM',[3,4],100,pc],['Disk',[5],100,pc],['Load',[6],0,v=>v.toFixed(2)],['Network in / out',[7,8],0,kb]];
async function out(){await fetch('/api/logout',{method:'POST',headers:{'X-Umon':'1'}});location.href='/'}
async function draw(){
 const r=await fetch('/api/trend?r='+R);if(r.status!==200){location.href='/';return}
 const d=(await r.json()).points,[span,res]=SPAN[R],t0=Date.now()/1000-span;
 b.innerHTML=Object.keys(SPAN).map(k=>`<button class="${k===R?'on':''}" onclick="R='${k}';draw()">${k}</button>`).join(' ');
 if(!d.length){g.innerHTML='<div class="c">No data yet. Set "trends": {"enabled": true} in the config, then restart umon.</div>';return}
 g.innerHTML=CH.map(([name,cols,max,f])=>{
  const all=d.flatMap(p=>cols.map(c=>p[c])).filter(v=>v!==null),top=max||Math.max(...all,0.01);
  const lines=cols.map((c,i)=>{let s='',last=0;for(const p of d){if(p[c]===null)continue;
    const x=((p[0]-t0)/span*600).toFixed(1),y=(88-p[c]/top*86).toFixed(1);s+=(p[0]-last>res*3?'M':'L')+x+' '+y+(p[0]-last>res*3?'h.1':'');last=p[0]}
    return `<path stroke="${i?'#d29922':'#3fb950'}" d="${s}"/>`}).join('');
  const now=cols.map(c=>d[d.length-1][c]).map(v=>v===null?'-':f(v)).join(' / ');
  return `<div class="c"><b>${name}</b> ${now} · puncak ${all.length?f(Math.max(...all)):'-'}<svg viewBox="0 0 600 90" preserveAspectRatio="none">${lines}</svg></div>`}).join('');
}
draw();setInterval(draw,60000);
</script></body></html>"""
