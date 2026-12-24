from .fmt38 import format_cli_38 as _fmt38

import sys as _s; from pathlib import Path as _P; _s.path.insert(0, str(_P(__file__).resolve().parents[2])); from umon_env import UMON_HOME
"""Telegram `/umon ...` commands — served by umon-ctl (ctl.py), NOT by the collector.

Commands: status (RAM/CPU per account/project + 1 h history) · vps (detailed report) · limits (values vs safe limits) · pid (kill cheat sheet) · history [query] · report [query] (.txt file) · procs [all|user:X|svc:X|pid:N] · kill <pid|svc:unit> ·
whoami · help. Only telegram.chat_id is served, and only ids listed in
telegram.commands.allowed_user_ids may run commands: an empty list locks the bot (whoami is always answered so the id can be
learned). Old messages (before activation) are skipped. Outgoing connections only (long polling).

WARNING: Telegram allows only ONE getUpdates consumer per token. If another application uses the bot (e.g. a relay),
HTTP 409 occurs -> retried every 5 minutes and logged. A separate bot is recommended.
"""
import grp
import json
import logging
import os
import pwd
import re
import subprocess
import sys
import threading
import time

from . import VERSION, cfg as cfgmod, detail, helper as helpermod, history, notify, procfs, status as statusmod, sysinfo, units, util, views, vps
from .i18n import FULL, PROCS, WHY, copy_labels, lines, reply as reply_text

log = logging.getLogger("umon.tgcmd")
_CMD = re.compile(r"^/umon(?:@\w+)?(?:\s+(.*))?$", re.S)
ZP_ACTIONS = {"reload": "reload", "refresh-ip": "refresh-ip", "refresh": "refresh-ip", "route": "route"}
MIN_REPLY_GAP_S = 2.0
MAX_QUERY = 300
CONFLICT_WAIT_S = 300
HISTORY_TIMEOUT_S = 15
REPORT_TIMEOUT_S = 45
REPORT_MAX_BYTES = 400000
FORCE_WORDS = ("force", "-9")
_PID_RX = re.compile(r"^\d{1,8}$")
_UNIT_RX = re.compile(r"^[A-Za-z0-9@._:-]{1,80}\.service$")
UNIT_ACTIONS = ("restart", "start", "stop")
UNIT_PROTECT = ("sshd.service", "ssh.service", "dbus.service", "systemd-journald.service", "systemd-logind.service")
UNIT_USAGE = ("usage: /umon restart|start|stop|status <name>  (e.g. app1; no need to type '.service'). Name = systemd unit or a project in /umon status.\n"
              "restart/start/stop need kill enabled (/umon kill on); status is always allowed.")
_NAME_RX = re.compile(r"^[A-Za-z0-9@._-]{1,60}$")
KILL_USAGE = ("usage: /umon kill <project-name> [force]  (e.g. my-app; names are in /umon why or /umon pid)  or  /umon kill <pid> [force]  or  svc:<name.service>\n"
              "(SIGTERM first, automatic SIGKILL if still alive; 'force' = SIGKILL at once). List pids: /umon pid")


def _drop_privileges(user):
    """preexec_fn: drop privileges to `user` when root; fails CLOSED (never falls back to root)."""
    if os.geteuid() != 0:
        return None
    pw = pwd.getpwnam(user)                       # KeyError -> the caller refuses to run
    gids = set(os.getgrouplist(user, pw.pw_gid))
    try:                                          # the collector gets the "umon" group via SupplementaryGroups=, not /etc/group membership
        gids.add(grp.getgrnam("umon").gr_gid)     # without this a 640 root:umon config is unreadable to the history child
    except KeyError:
        pass
    gids = sorted(gids)

    def f():
        try:
            os.setpriority(os.PRIO_PROCESS, 0, 0)    # umon-ctl is high priority; history/report children need not be
        except OSError:
            pass
        os.setgroups(gids)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    return f


class CommandPoller(object):
    def __init__(self, cfg, api=notify.api_call, history_fn=None, upgrader=None, config_path=str(UMON_HOME / "config" / "config.json"),
                 report_fn=None, doc_fn=None, procs_fn=None, vps_fn=None, kill_fn=None, dl_fn=None, pid_fn=None, status_fn=None, sysctl_fn=None, scan_fn=None):
        self.cfg, self.tg, self.api = cfg, cfg["telegram"], api
        self.sysctl_fn = sysctl_fn or self._sysctl
        self._own_sysctl = sysctl_fn is None
        self.helper = helpermod.Client((self.cfg.get("helper") or {}).get("socket", helpermod.DEFAULT_SOCKET))
        self.cmds = self.tg["commands"]
        self.kill_cfg = self.cmds.get("kill") or {}
        self.procs_fn = procs_fn or self._procs
        self.vps_fn = vps_fn or self._vps_text
        self.kill_fn = kill_fn or self._kill
        self.pid_fn = pid_fn or self._pid_text
        self.status_fn = status_fn or self._status_text
        self.scan_fn = scan_fn or (lambda: vps.take_avg(self.cfg["vps"], 1))
        self.upgrader = upgrader
        self.config_path = config_path
        self.history_fn = history_fn or self._history_child
        self.report_fn = report_fn or self._report_child
        self.doc_fn = doc_fn or notify.send_document
        self.dl_fn = dl_fn or notify.download_file
        self.offset_path = os.path.join(cfg["paths"]["base"], "tg_offset")
        self.stop = threading.Event()
        self.handled = 0
        self.conflicts = 0
        self._last_reply = 0.0
        self._fails = 0
        self._off = None                             # ZG-3e: the in-memory offset is the primary source (a full disk must not repeat commands)

    # ---- offset (own file)
    def _offset(self):
        if self._off is not None:
            return self._off
        try:
            with open(self.offset_path) as f:
                return int(f.read().strip())
        except (IOError, OSError, ValueError):
            return None

    def _save(self, n):
        self._off = n
        try:
            util.atomic_write(self.offset_path, str(n).encode("ascii"), 0o640, sync=False)
        except OSError:
            log.warning("telegram command offset was not saved")

    # ---- history in a low-privilege child process
    def _history_child(self, query):
        try:
            pre = _drop_privileges(self.cfg["run_user"])
        except KeyError:
            return "user %s not found; history refused (not run as root)." % self.cfg["run_user"]
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8",
               "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(history.__file__)))}
        try:
            p = subprocess.run([sys.executable, "-m", "umon.history", "--config", self.config_path,
                                "--max-chars", str(notify.MAX_TEXT), query], env=env, preexec_fn=pre,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=HISTORY_TIMEOUT_S)
            out = p.stdout.decode("utf-8", "replace")[:notify.MAX_TEXT]
            if out:
                return out
            err = p.stderr.decode("utf-8", "replace").strip().splitlines()
            return "history produced no output (code %s)%s" % (p.returncode, ": " + err[-1][:200] if err else ".")
        except subprocess.TimeoutExpired:
            return "history timed out; narrow the query."
        except OSError as e:
            return "history could not run: %s" % e

    # ---- full report: low-privilege child process -> (bytes|None, error)
    def _report_child(self, query):
        try:
            pre = _drop_privileges(self.cfg["run_user"])
        except KeyError:
            return None, "user %s not found; report refused (not run as root)." % self.cfg["run_user"]
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8",
               "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(history.__file__)))}
        try:
            p = subprocess.run([sys.executable, "-m", "umon.report", "--config", self.config_path, query],
                               env=env, preexec_fn=pre, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=REPORT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return None, "report timed out (%d s)." % REPORT_TIMEOUT_S
        except OSError as e:
            return None, "report could not run: %s" % e
        if p.stdout:
            return p.stdout[:REPORT_MAX_BYTES], None
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        return None, "report is empty (code %s)%s" % (p.returncode, ": " + err[-1][:200] if err else ".")

    def _send_doc(self, msg, data, token, kind="report"):
        gap = time.time() - self._last_reply
        if gap < MIN_REPLY_GAP_S:
            time.sleep(MIN_REPLY_GAP_S - gap)
        self._last_reply = time.time()
        thread = msg.get("message_thread_id") if msg.get("is_topic_message") else None
        name = "umon-%s-%s.txt" % (kind, time.strftime("%Y%m%d-%H%M"))
        cap = "%s umon · %s · %.1f KB" % (kind, time.strftime("%d %b %H:%M"), len(data) / 1024.0)
        return self.doc_fn(self.tg["api_base"], token, self.tg["chat_id"], name, data, cap, thread, msg.get("message_id"))

    # ---- procs / vps / kill: done inside umon-ctl itself (root) using only /proc + os.kill, WITHOUT fork:
    # still works when the VPS hits its process limit (numproc) and SSH and fork fail.
    def _procs(self, query):
        """-> (text, None) or (None, .txt bytes)."""
        try:
            S = vps.take(self.cfg["vps"])
        except Exception as e:                       # noqa: BLE001
            log.exception("process scan failed")
            return "process scan failed: %s" % e.__class__.__name__, None
        kind, val = vps.parse_filter(query)
        if kind == "all":
            head, sep, body = vps.fmt_full(S).partition("=" * 78)     # command lines are below the rule: never run WHY on them
            lang = self.cfg.get("language", "en")
            text = lines(lang, head, FULL, WHY, PROCS) + sep + lines(lang, body, FULL)
            return None, text.encode("utf-8", "replace")[:REPORT_MAX_BYTES]
        if kind:
            return lines(self.cfg.get("language", "en"), vps.fmt_filtered(S, kind, val), WHY, PROCS), None
        return lines(self.cfg.get("language", "en"), vps.fmt_summary(S), WHY, PROCS), None

    def _vps_text(self):
        v = self.cfg["vps"]
        try:
            S = vps.take_avg(v, 3)
        except Exception as e:                       # noqa: BLE001
            log.exception("process scan failed")
            return "process scan failed: %s" % e.__class__.__name__
        try:
            d = (util.read_json(self.cfg["paths"]["state"], {}) or {}).get("vps") or {}
            snap = util.read_json(self.cfg["paths"]["snapshot"], None)
            names = dict((p["name"], p.get("display_name")) for p in self.cfg["processes"])
            return vps.daily_text(S, d, v, history._live(snap, names), vps.failed_units(5, v["ignore_units"]),
                                  sysinfo.disk_free(self.cfg["paths"]["disk_path"]), title="STATUS SERVER")
        except Exception:                            # noqa: BLE001 - broken state/snapshot must not fail the command
            log.exception("vps status: 24 h data unreadable; showing the summary only")
            return vps.fmt_summary(S)

    def _status_text(self):
        """/umon status: RAM/CPU block + account -> project -> process (monospace) + 1 h HISTORY. -> (html, plain text)."""
        v = self.cfg["vps"]
        try:
            S = vps.take_avg(v, 3)
        except Exception as e:                       # noqa: BLE001
            log.exception("process scan failed")
            return "process scan failed: %s" % e.__class__.__name__
        try:
            return statusmod.compose(self.cfg, S, self._labeler(), vps.failed_units(5, v["ignore_units"]), sysinfo.disk_free(self.cfg["paths"]["disk_path"]))
        except Exception:                            # noqa: BLE001 - broken history data must not fail the command
            log.exception("new status failed; using the old summary")
            return self._vps_text()

    def _limits_text(self):
        """/umon limits: current values vs limits + rules for adding/removing load."""
        v = self.cfg["vps"]
        try:
            S = vps.take_avg(v, 3)
            d = (util.read_json(self.cfg["paths"]["state"], {}) or {}).get("vps") or {}
            bc, _ = sysinfo.beancounters(self.cfg["paths"]["bc_copy"])
            hist = (util.read_json(self.cfg["paths"]["state"], {}) or {}).get("bc") or {}
            now_ms = util.now_ms()
            rose = {}
            for r, h in hist.items():                    # 24-hour failcnt difference (same as state.bc_delta), not the lifetime total
                if h:
                    base = h[0][1]
                    for ts, val in h:
                        if ts <= now_ms - 86400000:
                            base = val
                    cur = bc[r]["failcnt"] if r in bc else h[-1][1]
                    rose[r] = max(0, cur - base)
            return views.limits_view(S, v, d, sysinfo.disk_free(self.cfg["paths"]["disk_path"]), bc, rose if hist else None, lang=self.cfg.get("language", "en"))
        except Exception as e:                       # noqa: BLE001
            log.exception("limits failed")
            return "scan failed: %s" % e.__class__.__name__

    def _pid_text(self):
        """/umon pid: cheat sheet of the heaviest processes (CPU averaged over several windows) + copy-ready kill command."""
        try:
            S = vps.take_avg(self.cfg["vps"], 3)
            return views.pid_view(S, lang=self.cfg.get("language", "en"), kill_on=bool(self.kill_cfg.get("enabled")), extra=self.kill_cfg.get("protect_extra") or [],
                                  labeler=self._labeler())
        except Exception as e:                       # noqa: BLE001
            log.exception("process scan failed")
            return "process scan failed: %s" % e.__class__.__name__

    def _help_view(self):
        return views.help_view(VERSION, self.kill_cfg.get("enabled"), self.upgrader is not None,
                               self.cfg.get("language", "en"))

    def _help_text(self):
        on = lambda b: "on" if b else "OFF"
        return "\n".join([
            "\U0001F4D6 umon %s HELP" % VERSION,
            "",
            "\U0001F4CA MAIN COMMANDS",
            "[/umon status] RAM/CPU + projects + TOP 5 + 1 h history",
            "[/umon why] why the VPS is busy NOW + kill commands",
            "[/umon pid] heaviest processes + copy-ready kill",
            "[more] vps · limits · history · procs · report",
            "",
            "\U0001F6E0 CONTROLS",
            "[/umon kill <name>] stop ALL processes of a project without a pid (e.g. my-app) · or <pid> (SIGTERM, then SIGKILL) — %s" % on(self.kill_cfg.get("enabled")),
            "[/umon kill svc:<unit>.service] stop all processes of a unit",
            "[/umon restart|start|stop <name>] control a systemd unit without typing .service (e.g. app1); follows the kill switch",
            "[/umon status <name>] detail of one service/project (e.g. app1)",
            "[/umon kill on | off] turn kill on or off from Telegram (no SSH)",
            "[/umon kill <pid> force] SIGKILL at once",
            "[/umon whoami] your Telegram id",
            "",
            "\u2699\ufe0f SETTINGS (over SSH, as root)",
            "[kill] /umon kill on (your ID must be in telegram.commands.allowed_user_ids)",
            "[config] edit %s then sudo systemctl restart umondb umontg" % self.config_path,
            "[check] sudo umon doctor · sudo umon bb export",
            "",
            "\U0001F4A1 Kill flow: /umon pid → copy the ➜ line → send. A daily message goes out at 07:00.",
        ])

    def _kill_switch(self, on):
        """/umon kill on|off: change telegram.commands.kill.enabled in the config (written in place, mode/owner kept), effective
        immediately. Only ids in allowed_user_ids get here (same right as for kill itself)."""
        path = self.config_path
        try:
            with open(path, encoding="utf-8") as f:
                old = f.read()
            c = json.loads(old)
            cm = c.setdefault("telegram", {}).setdefault("commands", {})
            cm.setdefault("kill", {})["enabled"] = bool(on)
            if on:
                cm["enabled"] = True
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(c, indent=2, ensure_ascii=False) + "\n")
        except (IOError, OSError, ValueError) as e:
            return "could not change the config: %s" % e.__class__.__name__
        try:
            cfgmod.load(path)
        except cfgmod.ConfigError as e:
            with open(path, "w", encoding="utf-8") as f:       # restore the previous content
                f.write(old)
            return "config invalid after the change, restored: %s" % str(e)[:200]
        self.kill_cfg["enabled"] = bool(on)
        log.warning("telegram kill changed to %s", "ON" if on else "OFF")
        return ("kill is ON. Check the heaviest processes with /umon pid, then copy /umon kill <pid>. Turn off: /umon kill off" if on
                else "kill is OFF. Turn on: /umon kill on")

    def _kill_many(self, pids, force):
        """Root: direct. Non-root (separate bot): via umon-helper (SO_PEERCRED + allowlist), instead of making the bot root."""
        if os.geteuid() != 0:
            if self.helper.available():
                return self.helper.kill(pids, force)
            done, lines = vps.kill_many(pids, force, float(self.kill_cfg.get("term_wait_seconds", 4)), self.kill_cfg.get("protect_extra") or [])
            return done, lines + ["note: umon-helper is not active; other users' processes need the helper (sudo systemctl enable --now umon-helper.socket)"]
        return vps.kill_many(pids, force, float(self.kill_cfg.get("term_wait_seconds", 4)), self.kill_cfg.get("protect_extra") or [])

    def _mutate_unit(self, action, unit):
        if os.geteuid() != 0 and self._own_sysctl:
            if self.helper.available():
                return self.helper.unit(action, unit)
            return 1, "umon-helper is not active (sudo systemctl enable --now umon-helper.socket)"
        return self.sysctl_fn([action, unit], 40)

    def _kill(self, rest, uid=None):
        toks = rest.split()
        force = any(t.lower() in FORCE_WORDS for t in toks)
        toks = [t for t in toks if t.lower() not in FORCE_WORDS]
        if len(toks) != 1:
            return KILL_USAGE
        target, svc = toks[0], None
        if _PID_RX.match(target):
            pids = [int(target)]
            svc = vps.service_of(pids[0])
        elif target.lower().startswith("svc:"):
            svc = target[4:]
            if not _UNIT_RX.match(svc):
                return "svc: must be a unit name ending in .service (e.g. svc:my-app.service)."
            pids = vps.pids_of_service(svc, procfs.scan())
            if not pids:
                return "no running process in %s." % svc
            if len(pids) > 50:
                return "%s has %d processes (>50); name the pid you mean." % (svc, len(pids))
        elif re.match(r"^[A-Za-z0-9._:-]{2,40}$", target):          # project/service name (no pid): /umon kill my-app
            lab = self._labeler()
            try:
                scan = procfs.scan()
                procs = vps.build(scan, {})
            except Exception:                        # noqa: BLE001
                log.exception("scan for kill by name failed")
                return "process scan failed."
            names, groups = vps.resolve_label(procs, target[5:] if target.lower().startswith("name:") else target, lab)
            if not names:
                ks = sorted(groups, key=lambda k: -groups[k]["cpu"])[:8]
                return "no project named '%s'. Available names: %s" % (target[:30], ", ".join(ks) or "-")
            if len(names) > 1:
                return "'%s' matches %d names: %s. Name one exactly." % (target[:30], len(names), ", ".join(names[:8]))
            g = groups[names[0]]
            pids, svc = sorted(g["pids"]), None
            if len(pids) > 50:
                return "%s has %d processes (>50); name the pid you mean." % (names[0], len(pids))
            target = names[0]
        else:
            return KILL_USAGE
        done, lines = self._kill_many(pids, force)
        log.warning("telegram kill by user %s: %s%s -> %d/%d stopped", uid, target, " force" if force else "", done, len(pids))
        head = "kill %s%s: %d of %d processes stopped" % (target, " (force)" if force else "", done, len(pids))
        out = [head] + lines[:15] + (["(+%d more lines)" % (len(lines) - 15)] if len(lines) > 15 else [])
        if done and not svc:
            out.append("note: if systemd or a watchdog runs that process (e.g. a supervisor), it may start again.")
        if done and svc and svc.endswith(".service"):
            out.append("note: systemd may start it again (Restart=). To stop the unit: sudo systemctl stop %s" % svc)
        return "\n".join(out)

    # ---- restart / start / stop / status <name> (v1.17.2): short name -> systemd unit, no need to type '.service'
    @staticmethod
    def _sysctl(args, timeout=30):
        """-> (exit_code, text). Argument list (no shell); never raises."""
        try:
            p = subprocess.run(["systemctl", "--no-pager", "--no-ask-password"] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=timeout, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            return p.returncode, p.stdout.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            return 124, "systemctl exceeded the %d s limit" % timeout
        except (OSError, ValueError) as e:
            return 127, "systemctl could not run: %s" % e.__class__.__name__

    def _unit_exists(self, unit):
        rc, out = self.sysctl_fn(["show", "-p", "LoadState", unit], 10)
        return rc == 0 and "LoadState=loaded" in out

    def resolve_unit(self, target):
        """-> (unit, error). Order: exact unit (app1 -> app1.service, also stopped ones) -> unit in config (name/display_name) -> project in /umon status."""
        t = (target or "").strip()
        if t.lower().startswith("svc:"):
            t = t[4:]
        base = re.sub(r"\.service$", "", t)
        if not _NAME_RX.match(base):
            return None, UNIT_USAGE
        if self._unit_exists(base + ".service"):
            return base + ".service", None
        low = base.lower()
        for pc in self.cfg.get("processes") or []:
            names = (pc.get("name"), (pc.get("display_name") or "").split(" ")[0])
            if pc.get("unit") and low in [str(x).lower() for x in names if x]:
                return pc["unit"], None
        try:
            procs = vps.build(procfs.scan(), {})
            found, groups = vps.resolve_label(procs, base, self._labeler())
        except Exception:                            # noqa: BLE001
            log.exception("scan for unit name failed")
            return None, "process scan failed."
        if len(found) > 1:
            return None, "'%s' matches %d names: %s. Name one exactly." % (base[:30], len(found), ", ".join(found[:8]))
        if found:
            cpu = {}
            for p in groups[found[0]]["procs"]:
                if str(p.get("svc") or "").endswith(".service"):
                    cpu[p["svc"]] = cpu.get(p["svc"], 0.0) + p.get("cpu", 0.0) + 0.001
            if cpu:
                return sorted(cpu.items(), key=lambda kv: (-kv[1], kv[0]))[0][0], None
            return None, "project '%s' does not run under a systemd unit (no .service); use /umon kill." % found[0]
        return None, "no unit or project named '%s'." % base[:30]

    def status_target(self, rest):
        """/umon status <name> [unit] (T28-4). `<name> unit` = systemctl status of that unit (old way). Otherwise the name is matched to a
        /umon status row (service, project block, pid:N); typos get suggestions. Match -> detail view (detail.py, T28-6): (html, text); else text."""
        toks = rest.split()
        if len(toks) >= 2 and toks[-1].lower() == "unit":
            return self.unit_status(" ".join(toks[:-1]))
        if len(toks) != 1:
            return "usage: /umon status <name>  (e.g. my-app, app1, pid:1234) · /umon status <name> unit = systemd status"
        try:
            S = self.scan_fn()
            v = self.cfg["vps"]

            def unit_of(name):
                u, _err = self.resolve_unit(name)
                return u
            R, view = detail.status_for(S, v, toks[0], self.sysctl_fn, unit_of, statusmod.total_ghz(S, v), self.kill_cfg.get("protect_extra") or ())
        except Exception:                            # noqa: BLE001
            log.exception("status <name>: failed")
            return "process scan failed."
        if view:
            return view
        if R["kind"] == "none":                      # a stopped unit has no process: it can still be viewed through systemd
            unit, err = self.resolve_unit(toks[0])
            return self.unit_status(toks[0]) if unit else R["msg"]
        return R["msg"]

    def unit_status(self, rest):
        unit, err = self.resolve_unit(rest)
        if err:
            return err
        rc, out = self.sysctl_fn(["status", "-n", "6", unit], 15)
        lines = [l.rstrip() for l in out.splitlines() if l.strip()]
        text = "\n".join(lines[:16]) + (("\n(+%d lines)" % (len(lines) - 16)) if len(lines) > 16 else "")
        return re.sub(r"\.service\b", "", text)[:3000] or "no output from systemctl (code %s)." % rc

    def unit_action(self, action, rest, uid=None):
        if action not in UNIT_ACTIONS:
            return UNIT_USAGE
        unit, err = self.resolve_unit(rest)
        if err:
            return err
        extra = tuple(self.kill_cfg.get("protect_extra") or ())
        if unit in UNIT_PROTECT or unit in units.protected_units() or unit in extra:
            return "%s is protected (monitor/SSH/system): not run from Telegram." % unit.replace(".service", "")
        rc, out = self._mutate_unit(action, unit)
        log.warning("%s %s from telegram by user %s -> code %s", action, unit, uid, rc)
        short = unit.replace(".service", "")
        if rc != 0:
            return "%s %s FAILED (code %s): %s" % (action, short, rc, re.sub(r"\.service\b", "", out.strip())[:300] or "no message")
        rc2, st = self.sysctl_fn(["show", "-p", "ActiveState,SubState,MainPID", unit], 10)
        kv = dict(l.split("=", 1) for l in st.splitlines() if "=" in l)
        return "%s %s: OK · now %s/%s · pid %s" % (action, short, kv.get("ActiveState", "?"), kv.get("SubState", "?"), kv.get("MainPID", "?"))

    # ---- one round
    def poll_once(self, timeout=0):
        """-> (served_command_count, info)."""
        token = (notify._read_token(self.tg.get("token_file", "")) or str(self.tg.get("bot_token") or "").strip())
        if not token:
            return 0, "empty token"
        off = self._offset()
        if off is None:                              # first time: skip the old queue
            ok, body, info = self.api(self.tg["api_base"], token, "getUpdates", {"offset": -1, "limit": 1, "timeout": 0})
            if not ok:
                return 0, info
            res = (body or {}).get("result") or []
            self._save(res[-1]["update_id"] + 1 if res else 0)
            return 0, "ok"
        ok, body, info = self.api(self.tg["api_base"], token, "getUpdates",
                                  {"offset": off, "timeout": timeout, "allowed_updates": json.dumps(["message"])},
                                  timeout=timeout + 10)
        if not ok:
            return 0, info
        n = 0
        for u in (body or {}).get("result") or []:
            off = max(off, int(u.get("update_id", 0)) + 1)
            self._save(off)                          # save BEFORE running: an upgrade must not repeat if the process dies
            try:
                n += 1 if self._handle(u, token) else 0
            except Exception:                        # noqa: BLE001 - one bad message must not kill the service
                log.exception("telegram command failed")
        self.handled += n
        return n, "ok"

    def _send(self, msg, text, token, html=None, quote=True):
        """html (optional) = parse_mode=HTML version; if Telegram rejects it, plain `text` is sent as fallback.
        quote=False: no reply quote (v1.15.0: /umon status looks clean)."""
        gap = time.time() - self._last_reply
        if gap < MIN_REPLY_GAP_S:
            time.sleep(MIN_REPLY_GAP_S - gap)
        self._last_reply = time.time()
        if html is None:
            text = reply_text(self.cfg.get("language", "en"), text)
        else:
            lang = self.cfg.get("language", "en")
            text, html = copy_labels(lang, text), copy_labels(lang, html)
        p = {"chat_id": self.tg["chat_id"], "text": _fmt38(text, 38)[:notify.MAX_TEXT], "disable_web_page_preview": "true"}
        if quote and msg.get("message_id"):
            p["reply_to_message_id"] = msg["message_id"]
        if msg.get("is_topic_message") and msg.get("message_thread_id"):
            p["message_thread_id"] = msg["message_thread_id"]
        elif not quote and self.tg.get("thread_id"):
            p["message_thread_id"] = self.tg["thread_id"]
        if html:
            ph = dict(p, text=html, parse_mode="HTML")
            res = self.api(self.tg["api_base"], token, "sendMessage", ph)
            if res and res[0]:
                return
            log.warning("status HTML rejected (%s); sending plain text", res[2] if res else "?")
        self.api(self.tg["api_base"], token, "sendMessage", p)

    def _view(self, msg, res, token, cur=None):
        """res = (html, plain text) ready to send, or old text (restyled into a box). Short one-line messages (errors) are sent as is."""
        if not isinstance(res, tuple):
            if "\n" not in (res or "") and len(res or "") < 90:
                return self._send(msg, res, token)
            res = views.view_text(res, cur)
        self._send(msg, res[1], token, html=res[0], quote=False)

    def notify_text(self, text):
        """Guardian notice to the group (not a command reply): box style, kill commands below; HTML rejected -> plain text."""
        token = (notify._read_token(self.tg.get("token_file", "")) or str(self.tg.get("bot_token") or "").strip())
        if not token:
            return
        ready = text if isinstance(text, tuple) else None     # (html, plain text) already built
        plain0 = ready[1] if ready else text
        p = {"chat_id": self.tg["chat_id"], "text": plain0[:notify.MAX_TEXT], "disable_web_page_preview": "true"}
        if self.tg.get("thread_id"):
            p["message_thread_id"] = self.tg["thread_id"]
        try:
            h, plain = ready or views.view_text(text)
            lang = self.cfg.get("language", "en")
            h, plain = copy_labels(lang, h), copy_labels(lang, plain)
            ph = dict(p, text=h, parse_mode="HTML")
            res = self.api(self.tg["api_base"], token, "sendMessage", ph)
            if res and res[0]:
                return
            p["text"] = plain[:notify.MAX_TEXT]
        except Exception:                            # noqa: BLE001 - guardian notices must still be sent
            log.exception("guard alert: boxed style failed; plain text")
        self.api(self.tg["api_base"], token, "sendMessage", p)

    def _labeler(self):
        return vps.make_labeler(self.cfg["vps"], self.cfg["processes"])

    def _why_text(self):
        """/umon why: cause of current CPU load (type, heaviest group, short processes + parents) + kill without pid."""
        v = self.cfg["vps"]
        try:
            lab = self._labeler()
            S = vps.take_avg(v, 2)
            pr = vps.churn_probe(v["guardian"]["probe_seconds"], labeler=lab)
            return vps.alert_text(S, pr, lab, v, bool(self.kill_cfg.get("enabled")), 0, "requested", title="LOAD CAUSE",
                                  lang=self.cfg.get("language", "en"))
        except Exception as e:                       # noqa: BLE001
            log.exception("why failed")
            return "scan failed: %s" % e.__class__.__name__

    def _handle(self, u, token):
        msg = u.get("message") or {}
        if str((msg.get("chat") or {}).get("id")) != str(self.tg["chat_id"]):
            return False                             # not the configured group: ignore silently
        raw = (msg.get("text") or msg.get("caption") or "").strip()
        m = _CMD.match(raw)                          # caption = command attached to a file
        if not m:
            return False
        uid = (msg.get("from") or {}).get("id")
        allowed = self.cmds["allowed_user_ids"]
        arg = (m.group(1) or "").strip()[:MAX_QUERY]
        sub, _, rest = arg.partition(" ")
        sub = sub.lower()
        reply = lambda t: self._send(msg, t, token)
        if sub in ("whoami", "id"):
            reply("your Telegram id: %s\nchat: %s\nadd this id to telegram.commands.allowed_user_ids to enable commands." % (
                uid, (msg.get("chat") or {}).get("id")))
            return True
        if not allowed:
            reply("Bot is locked (allowed_user_ids is empty). Send /umon whoami, then add your ID to config.json.")
            return True
        if sub in ("reload", "update", "upgrade"):
            reply("Upgrade via Telegram was permanently removed for safety. Update with the official package over SSH.")
            return True
        if sub == "kill":
            arg = rest.strip().lower()
            if uid not in allowed:
                reply("you are not allowed to run kill (id %s). /umon whoami shows your id." % uid)
            elif arg in ("on", "off"):
                reply(self._kill_switch(arg == "on"))
            elif not self.kill_cfg.get("enabled"):
                reply("Telegram kill is not enabled (telegram.commands.kill.enabled). Enable it here: send /umon kill on "
                      "(or set it to true in %s, then: sudo systemctl restart umontg)" % self.config_path)
            else:
                reply(self.kill_fn(rest, uid))
            return True
        if sub in UNIT_ACTIONS:
            if uid not in allowed:
                reply("you are not allowed to run %s (id %s). /umon whoami shows your id." % (sub, uid))
            elif not self.kill_cfg.get("enabled"):
                reply("%s from Telegram follows the kill switch (telegram.commands.kill.enabled). Enable: send /umon kill on" % sub)
            elif not rest.strip():
                reply(UNIT_USAGE)
            else:
                reply(self.unit_action(sub, rest, uid))
            return True
        if allowed and uid not in allowed:
            return False                             # not an allowed member: stay silent
        if sub in ("history", "hist"):
            self._view(msg, self.history_fn(rest), token, "history")
            return True
        elif sub in ("report", "detail", "diag"):
            data, err = self.report_fn(rest)
            if not data:
                reply(err or "report is empty.")
                return True
            ok, _, info = self._send_doc(msg, data, token)
            if not ok:
                reply("could not send the report file (%s)." % info)
            return True
        elif sub in ("procs", "ps", "top", "proc"):
            text, data = self.procs_fn(rest)
            if data:
                ok, _, info = self._send_doc(msg, data, token, kind="procs")
                if not ok:
                    reply("could not send the process file (%s)." % info)
                return True
            self._view(msg, text, token)
            return True
        elif sub == "status" and rest.strip():       # /umon status <name>: resolver T28-4; `<name> unit` = systemctl status (old way)
            res = self.status_target(rest)
            if isinstance(res, tuple):
                self._send(msg, res[1], token, html=res[0], quote=False)
            else:
                reply(res)
            return True
        elif sub == "status":
            res = self.status_fn()
            if isinstance(res, tuple):
                self._send(msg, res[1], token, html=res[0], quote=False)
                return True
            text = res
        elif sub in ("vps", "server", "daily"):
            self._view(msg, self.vps_fn(), token, "vps")
            return True
        elif sub in ("why",):
            self._view(msg, self._why_text(), token, "why")
            return True
        elif sub in ("limits", "limit"):
            self._view(msg, self._limits_text(), token, "limits")
            return True
        elif sub in ("pid",):
            if _PID_RX.match(rest.strip()):          # /umon pid 1234 -> detail of one process
                text, data = self.procs_fn("pid:" + rest.strip())
                self._view(msg, text, token)
            else:
                self._view(msg, self.pid_fn(), token, "pid")
            return True
        elif sub in ("", "help"):
            self._view(msg, self._help_view(), token)
            return True
        else:
            text = "unknown command: %s\nsend /umon help" % sub[:30]
        reply(text)
        return True

    # ---- loop (called by ctl.main in the main thread)
    def run(self):
        while not self.stop.is_set() and True:
            n, info = self.poll_once(25)
            if info == "ok":
                self._fails = 0
                continue
            self._fails += 1
            if info == "HTTP 409":
                self.conflicts += 1
                if self.conflicts == 1:
                    log.warning("telegram commands: HTTP 409 (token used by another getUpdates consumer); retrying every %d s",
                                CONFLICT_WAIT_S)
                wait = CONFLICT_WAIT_S
            elif info in notify.PERMANENT or info == "empty token":
                if self._fails == 1:
                    log.warning("telegram commands: %s; retrying every 5 minutes", info)
                wait = CONFLICT_WAIT_S
            else:
                wait = min(60, 3 * (2 ** min(self._fails, 5)))
            self.stop.wait(wait)

    def close(self):
        self.stop.set()
