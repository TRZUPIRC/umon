import os
from pathlib import Path

def protect_ssh_lifeline():
    if os.geteuid() != 0:
        return
    pids = {os.getpid()}
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                if (p / "comm").read_text().strip() == "sshd":
                    pids.add(int(p.name))
            except OSError:
                pass
    cg = Path("/sys/fs/cgroup/umon.slice/umon-critical.slice")
    if Path("/sys/fs/cgroup/cgroup.controllers").exists():
        try:
            b = Path("/sys/fs/cgroup/umon.slice")
            b.mkdir(parents=True, exist_ok=True)
            (b / "cgroup.subtree_control").write_text("+cpu +memory +pids")
            cg.mkdir(parents=True, exist_ok=True)
            (cg / "cpu.weight").write_text("1000")
            (cg / "memory.min").write_text(str(128 * 1024 * 1024))
        except OSError:
            pass
    for pid in pids:
        try: Path(f"/proc/{pid}/oom_score_adj").write_text("-1000")
        except OSError: pass
        try: (cg / "cgroup.procs").write_text(str(pid))
        except OSError: pass
