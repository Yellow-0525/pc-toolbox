# -*- coding: utf-8 -*-
"""本地服务：只管接口和静态页面，所有实际动作都在 act.py，扫描在 scan.py。"""
import os
import json
import threading
import subprocess
import webbrowser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

import scan
import act
import dupes

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
CACHE = os.path.join(DATA, "last_scan.json")
DUPCACHE = os.path.join(DATA, "dupes.json")
PORT = 8770

STATE = {"result": None, "running": False, "error": None,
         "dup": None, "dup_running": False, "dup_phase": {}, "health": None,
         "drives": ["C"]}
LOCK = threading.Lock()


def run_scan(drives=None):
    with LOCK:
        if STATE["running"]:
            return
        STATE["running"] = True
        drv = drives or STATE.get("drives") or ["C"]
        STATE["drives"] = drv
    try:
        r = scan.scan_all(8, drv)
        STATE["result"] = r
        STATE["error"] = None
        os.makedirs(DATA, exist_ok=True)
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False)
    except Exception as e:  # noqa: BLE001
        STATE["error"] = repr(e)
    finally:
        STATE["running"] = False


def _is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _ps(cmd, timeout=60):
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                       capture_output=True, timeout=timeout)
    out = p.stdout or b""
    for enc in ("utf-8", "gbk"):
        try:
            return out.decode(enc)
        except UnicodeDecodeError:
            continue
    return out.decode("utf-8", "replace")


def run_dupes():
    with LOCK:
        if STATE["dup_running"] or not STATE["result"]:
            return
        STATE["dup_running"] = True
        STATE["dup_phase"] = {"phase": "准备"}
    try:
        r = dupes.find(STATE["result"]["big"],
                       cb=lambda kw: STATE.update(dup_phase=kw))
        STATE["dup"] = r
        os.makedirs(DATA, exist_ok=True)
        with open(DUPCACHE, "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False)
    except Exception as e:  # noqa: BLE001
        STATE["dup_phase"] = {"error": repr(e)}
    finally:
        STATE["dup_running"] = False


def health():
    ps = ("$d=Get-PhysicalDisk|Select-Object DeviceId,FriendlyName,MediaType,BusType,"
          "@{n='GB';e={[math]::Round($_.Size/1GB)}},HealthStatus;"
          "$t=(fsutil behavior query DisableDeleteNotify);"
          "$v=Get-Volume -DriveLetter C|Select-Object "
          "@{n='TotalGB';e={[math]::Round($_.Size/1GB)}},"
          "@{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,2)}};"
          "$s=Get-ScheduledTask -TaskName ScheduledDefrag -ErrorAction SilentlyContinue|"
          "Select-Object TaskName,@{n='State';e={[string]$_.State}};"
          "[pscustomobject]@{disk=@($d);trim=@($t);vol=$v;task=@($s)}"
          "|ConvertTo-Json -Depth 4 -Compress")
    try:
        info = json.loads(_ps(ps, 45).strip())
        info["admin"] = _is_admin()
        STATE["health"] = info
        return info
    except Exception as e:  # noqa: BLE001
        return {"error": repr(e), "admin": _is_admin()}


def do_trim():
    if not _is_admin():
        return {"ok": False, "error": "需要管理员权限：用 启动.bat 重新打开"}
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Optimize-Volume -DriveLetter C -ReTrim -Verbose"],
                           capture_output=True, timeout=600)
        return {
            "ok": p.returncode == 0,
            "out": (p.stdout or b"").decode("gbk", "replace")[-600:],
            "err": (p.stderr or b"").decode("gbk", "replace")[-300:],
            "free": act.free_space(),
        }
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": repr(e)}


REPARSE = 0x400


def _newest_of(p):
    try:
        if os.path.isfile(p):
            return int(os.path.getmtime(p))
    except OSError:
        return 0
    mx = 0
    for root, _, fs in os.walk(p):
        for f in fs:
            try:
                mx = max(mx, os.path.getmtime(os.path.join(root, f)))
            except OSError:
                pass
    return int(mx)


def _refresh_free():
    """可用空间每次现取。缓存里存的是扫描那一刻的值，隔几小时就不准了。"""
    res = STATE.get("result")
    if not res:
        return
    disks = res.get("disks") or []
    for d in disks:
        d["free"] = scan.free_of(d["letter"])
        d["used"] = max(0, d["total"] - d["free"])
    if disks:
        res["disk"] = disks[0]


def _save():
    os.makedirs(DATA, exist_ok=True)
    if STATE["result"]:
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(STATE["result"], f, ensure_ascii=False)
    if STATE["dup"]:
        with open(DUPCACHE, "w", encoding="utf-8") as f:
            json.dump(STATE["dup"], f, ensure_ascii=False)


def _gone(p, moved):
    """删掉了 → 路径不存在；搬走了 → 原路径变成 reparse point。"""
    try:
        st = os.lstat(p)
    except OSError:
        return True
    return bool(st.st_file_attributes & REPARSE) if moved else False


def _prune(paths, moved=False):
    """把刚删掉/刚搬走的东西从内存结果里摘掉，并写回缓存文件。

    不做这一步的话前端刷新一次就退回旧数据——因为 /api/data 读的是
    STATE["result"]，而它原先只在扫描时更新。
    """
    res = STATE.get("result")
    if not res:
        return 0
    gone = {p.lower().rstrip("\\") for p in paths if _gone(p, moved)}
    if not gone:
        return 0

    def hit(p):
        """路径本身没了，或者它的某个上级目录被删/被搬走了，都算没了。

        只比完整路径是不够的：删掉 C:\\Windows\\Temp 之后，Temp 里的
        大文件记录还挂在「大文件」列表里。
        """
        lp = p.lower()
        for g in gone:
            if lp == g or lp.startswith(g + "\\"):
                return True
        return False

    res["big"] = [x for x in res["big"] if not hit(x["p"])]
    res["dirs"] = [x for x in res["dirs"] if not hit(x["p"])]
    res["apps"] = [x for x in res["apps"] if not hit(x["p"])]

    kept = []
    for item in res["junk"]:
        rest = [p for p in item["paths"] if not hit(p)]
        if not rest:
            continue
        if len(rest) != len(item["paths"]):
            item["paths"] = rest
            item["size"] = sum(act.path_size(p) for p in rest)
            item["count"] = len(rest)
            item["m"] = max((_newest_of(p) for p in rest), default=0)
            if item["size"] <= 0:
                continue
        kept.append(item)
    res["junk"] = kept

    dup = STATE.get("dup")
    if dup and dup.get("groups"):
        groups = []
        for g in dup["groups"]:
            files = [f for f in g["files"] if not hit(f["p"])]
            if len(files) < 2:
                continue
            if hit(g["keep"]["p"]):
                keep = min(files, key=lambda f: f["m"])
                g["keep"] = {"p": keep["p"], "m": keep["m"]}
            g["files"] = files
            g["n"] = len(files)
            g["rows"] = [f for f in files if f["p"] != g["keep"]["p"]]
            g["wasted"] = g["size"] * (len(files) - 1)
            groups.append(g)
        dup["groups"] = groups
        dup["wasted"] = sum(g["wasted"] for g in groups)
        dup["safe"] = sum(g["wasted"] for g in groups if g["risk"] != "X")
        dup["n"] = sum(g["n"] for g in groups)

    _refresh_free()
    _save()
    return len(gone)


class H(BaseHTTPRequestHandler):
    server_version = "CDiskClean/1.0"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = urlparse(self.path).path
        try:
            if p in ("/", "/index.html"):
                with open(os.path.join(BASE, "ui.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            elif p == "/api/data":
                _refresh_free()
                self._send(200, json.dumps({"result": STATE["result"],
                                            "dup": STATE["dup"],
                                            "running": STATE["running"],
                                            "error": STATE["error"]}, ensure_ascii=False))
            elif p == "/api/dupes":
                self._send(200, json.dumps({"result": STATE["dup"],
                                            "running": STATE["dup_running"],
                                            "phase": STATE["dup_phase"]}, ensure_ascii=False))
            elif p == "/api/health":
                self._send(200, json.dumps(STATE["health"] or health(), ensure_ascii=False))
            elif p == "/api/status":
                self._send(200, json.dumps({"scan": scan.STATE,
                                            "running": STATE["running"],
                                            "error": STATE["error"]}, ensure_ascii=False))
            elif p == "/api/act/status":
                self._send(200, json.dumps(act.PROG, ensure_ascii=False))
            elif p == "/api/journal":
                self._send(200, json.dumps(act.batches(), ensure_ascii=False))
            else:
                self._send(404, '{"ok":false}')
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": repr(e)}, ensure_ascii=False))

    def do_POST(self):
        p = urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            body = json.loads(raw or b"{}")
            if p == "/api/rescan":
                if STATE["running"]:
                    out = {"ok": False, "error": "正在扫描中"}
                else:
                    drv = body.get("drives")
                    if drv:
                        drv = [str(x).upper().rstrip(":") for x in drv if str(x).strip()]
                    threading.Thread(target=run_scan, args=(drv,), daemon=True).start()
                    out = {"ok": True}
            elif p == "/api/act":
                paths = [x for x in (body.get("paths") or []) if isinstance(x, str)]
                if not paths:
                    out = {"ok": False, "error": "没有选中任何东西"}
                elif body.get("op") == "delete":
                    out = act.do_delete(paths)
                    if out.get("ok"):
                        out["pruned"] = _prune(paths, moved=False)
                elif body.get("op") == "move":
                    out = act.do_move(paths, body.get("dest") or "")
                    if out.get("ok"):
                        out["pruned"] = _prune(paths, moved=True)
                else:
                    out = {"ok": False, "error": "未知操作"}
            elif p == "/api/undo":
                out = act.do_undo(body.get("batch") or "")
            elif p == "/api/dupes/start":
                if STATE["dup_running"]:
                    out = {"ok": False, "error": "正在查重"}
                elif not STATE["result"]:
                    out = {"ok": False, "error": "先扫描一次 C 盘"}
                else:
                    threading.Thread(target=run_dupes, daemon=True).start()
                    out = {"ok": True}
            elif p == "/api/trim":
                out = do_trim()
            else:
                out = {"ok": False, "error": "未知接口"}
            self._send(200, json.dumps(out, ensure_ascii=False))
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": repr(e)}, ensure_ascii=False))


def main():
    if os.path.isfile(CACHE):
        try:
            with open(CACHE, encoding="utf-8") as f:
                STATE["result"] = json.load(f)
        except Exception:  # noqa: BLE001
            pass
    if os.path.isfile(DUPCACHE):
        try:
            with open(DUPCACHE, encoding="utf-8") as f:
                STATE["dup"] = json.load(f)
        except Exception:  # noqa: BLE001
            pass

    port = PORT
    for _ in range(20):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
            break
        except OSError:
            port += 1
    else:
        print("no free port near", PORT)
        return

    url = "http://127.0.0.1:%d/" % port
    print("=" * 46)
    print(" CDiskClean  " + url)
    print(" data dir    " + DATA)
    print("=" * 46)
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
