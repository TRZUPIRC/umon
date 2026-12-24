"""Scheduled chain verification and signed incident evidence bundles.
Verify on another machine: PYTHONPATH=app python3 -m umon.evidence check bundle.json
Export key = HMAC(chain key): can check/sign bundles, cannot forge the chain on the server."""
import json, os, socket, subprocess, sys, time

from . import chain, redact

TAG = b"umon-export-v1"
APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def report(data_dir, secret_dir):
    rep = chain.verify(data_dir, secret_dir)
    bad = [m for lv, m in rep["items"] if lv in ("FAIL", "WARN")]
    return {"status": rep["status"], "msg": "; ".join(bad[:3])[:300], "items": rep["items"]}


def scheduled(state, hours, data_dir, secret_dir, now_ms):
    """Check every `hours` hours in a subprocess (OpenSSL does not stay in daemon RAM). Returns the last (status, message)."""
    last = state.get("at")
    if last is None or not 0 <= now_ms - last < hours * 3600000:
        try:
            r = subprocess.run([sys.executable, "-m", "umon.evidence", "status", data_dir, secret_dir],
                               env=dict(os.environ, PYTHONPATH=APP), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
            got = json.loads(r.stdout.decode("utf-8"))
            res = (got["status"], got["msg"])
        except Exception as e:                      # noqa: BLE001 - a failed check must be visible
            res = ("ERROR", "check could not run (%s)" % type(e).__name__)
        state.update(at=now_ms, status=res[0], msg=res[1])
    return state["status"], state["msg"]


def export_key(secret_dir):
    key, why = chain.load_key_readonly(secret_dir)
    if key is None:
        raise ValueError("chain key unreadable (%s); run as root" % why)
    return chain.hmac.new(key, TAG, chain.hashlib.sha256).hexdigest()


def _sign(body, key_hex):
    return chain.hmac.new(bytes.fromhex(key_hex), chain.canonical(body), chain.hashlib.sha256).hexdigest()


def _scrub(v):
    if isinstance(v, str):
        return redact.redact(v)
    if isinstance(v, list):
        return [_scrub(x) for x in v]
    if isinstance(v, dict):                          # the chain block is left as is: it holds a MAC, not a secret
        return {k: (x if k == "chain" else _scrub(x)) for k, x in v.items()}
    return v


def _tail(path, limit=256 * 1024):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return []
    with os.fdopen(fd, "rb") as f:
        f.seek(max(0, os.fstat(fd).st_size - limit))
        return f.read(limit).decode("utf-8", "replace").splitlines()[-200:]


def export(data_dir, secret_dir, ledger_path, out):
    """Write the bundle to `out` (new file, 0600). Returns the SHA-256 of the file content."""
    key = export_key(secret_dir)
    rep = report(data_dir, secret_dir)
    body = {"type": "umon-evidence", "v": 1, "created": int(time.time()), "host": socket.gethostname(),
            "chain": {"status": rep["status"], "items": rep["items"]},
            "dumps": [{"name": d["name"], "error": d["err"], "doc": _scrub(d["doc"])} for d in chain.read_dumps(data_dir)],
            "ledger": [redact.redact(x) for x in _tail(ledger_path)]}
    body = json.loads(json.dumps(body))
    raw = json.dumps(dict(body, sig=_sign(body, key))).encode("utf-8")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
            os.fchown(fd, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID") or -1))
    return chain.hashlib.sha256(raw).hexdigest()


def check(path, key_hex):
    """(valid, doc|None). valid = the bundle signature matches."""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(64 << 20).decode("utf-8"))
        sig = doc.pop("sig")
        ok = doc["type"] == "umon-evidence" and chain.hmac.compare_digest(sig.encode(), _sign(doc, key_hex.strip()).encode())
        return (True, doc) if ok else (False, None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False, None


def stamp(cfg, digest):
    """External time witness: send the bundle SHA-256 to a third party. Returns the list of destinations that accepted it."""
    from . import cfg as cfgmod, notify, alerts
    cfg = cfgmod.deep_merge(cfgmod.DEFAULTS, cfg or {})
    text, sent = "umon evidence sha256:%s" % digest, []
    tg = cfg["telegram"]
    token = tg["enabled"] and notify._read_token(tg["token_file"])
    if token and notify.api_call(tg["api_base"], token, "sendMessage", {"chat_id": tg["chat_id"], "text": text})[0]:
        sent.append("telegram")
    url = cfg["alerts"]["webhook_url"]
    if url and alerts.url_ok(url):
        hook = alerts.Webhook(url)
        try:                                        # sent directly; redact would mask the hex, so not via put()
            hook._post(json.dumps({"key": "evidence", "sha256": digest, "ts": int(time.time())}).encode())
            sent.append("webhook")
        except Exception:                           # noqa: BLE001
            pass
    return sent


def cli(args, data_dir, secret_dir, cfg, tg_ctx=False, tty=None):
    """umon bb export [file] [--stamp] | export-key | check <file> [key-file]"""
    cmd, rest = args[0], [a for a in args[1:] if a != "--stamp"]
    if tg_ctx:
        print("[FAIL] refused: not available from the bot")
        return 1
    try:
        if cmd == "export-key":
            if not (os.isatty(1) if tty is None else tty):
                raise ValueError("only shown in a terminal")
            print("%s\nStore it on the checking machine. Anyone holding it can create a fake bundle." % export_key(secret_dir))
        elif cmd == "export":
            out = rest[0] if rest else "umon-evidence-%d.json" % int(time.time())
            digest = export(data_dir, secret_dir, ((cfg or {}).get("paths") or {}).get("ledger") or os.path.join(data_dir, "ledger.jsonl"), out)
            print("[OK] %s\n     sha256 %s" % (out, digest))
            if "--stamp" in args:
                sent = stamp(cfg, digest)
                print("     external timestamp: %s" % (", ".join(sent) or "FAILED (no destination accepted it)"))
                if not sent:
                    return 1
        else:
            if not rest:
                raise ValueError("Usage: umon bb check <bundle.json> [key-file]")
            if len(rest) > 1:
                with open(rest[1]) as f:
                    key = f.read()
            else:
                import getpass
                key = os.environ.get("UMON_EXPORT_KEY") or getpass.getpass("Export key: ")
            ok, doc = check(rest[0], key)
            if not ok:
                print("[FAIL] bundle INVALID (changed, corrupt, or wrong key)")
                return 1
            st = doc["chain"]["status"]
            print("[OK] bundle intact from %s, %s UTC; %d dumps" % (doc["host"], time.strftime("%Y-%m-%d %H:%M", time.gmtime(doc["created"])), len(doc["dumps"])))
            print("Chain at export time: %s" % st)
            for lv, msg in doc["chain"]["items"]:
                print("  [%s] %s" % (lv, msg))
            return 0 if st in ("OK", "NONE", "LEGACY") else 2
    except (OSError, ValueError) as e:
        print("[FAIL] %s" % e)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["status"]:
        print(json.dumps(report(sys.argv[2], sys.argv[3])))
    else:
        sys.exit(cli(sys.argv[1:] or ["check"], "", "", {}))
