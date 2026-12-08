# -*- coding: utf-8 -*-
"""PDF 拆分：本地网页工具。

流程：浏览器把 PDF 原始字节 POST 上来 → 服务端存到 data/up/<id>/ → 用户设定
拆分点 → 切成若干份 → 每份单独可下载，同时打一个 zip。
只监听 127.0.0.1，文件不出本机。
"""
import os
import json
import time
import shutil
import zipfile
import uuid
from urllib.parse import urlparse, unquote, quote, parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

from pypdf import PdfReader, PdfWriter

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
UPD = os.path.join(DATA, "up")
OUT = os.path.join(DATA, "out")
PORT = 8790
MAX_UP = 800 << 20          # 单文件上限 800MB
KEEP_HOURS = 24             # 超过一天的临时文件清掉

JOBS = {}                   # id -> {name, stem, pages, files:[{path,name,pages,size}]}


def _safe(name):
    for ch in '\\/:*?"<>|':
        name = name.replace(ch, "_")
    return name.strip() or "output"


def _prune_old():
    now = time.time()
    for root in (UPD, OUT):
        if not os.path.isdir(root):
            continue
        for d in os.listdir(root):
            p = os.path.join(root, d)
            try:
                if now - os.path.getmtime(p) > KEEP_HOURS * 3600:
                    shutil.rmtree(p, ignore_errors=True)
            except OSError:
                pass


def _open_pdf(path):
    """返回 (reader, pages)。加密的先试空密码，还不行就抛 ValueError。"""
    reader = PdfReader(path)
    if reader.is_encrypted:
        try:
            ok = reader.decrypt("")
        except Exception:  # noqa: BLE001
            ok = 0
        if not ok:
            raise ValueError("这个 PDF 有打开密码，先解密再拆")
    return reader, len(reader.pages)


def _cuts_to_ranges(cuts, pages):
    """[3, 7] + 共 12 页 → [(1,3), (4,7), (8,12)]"""
    pts = sorted({c for c in cuts if 1 <= c < pages})
    edges = [0] + pts + [pages]
    return [(edges[i] + 1, edges[i + 1]) for i in range(len(edges) - 1)]


def do_split(job, cuts, every=0, prefix=""):
    """按拆分点切分，返回生成的文件列表。"""
    src = job["path"]
    reader, pages = _open_pdf(src)
    if every and every > 0:
        cuts = list(range(every, pages, every))
    ranges = _cuts_to_ranges(cuts, pages)
    outdir = os.path.join(OUT, job["id"])
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)

    stem = _safe(prefix or job["stem"])
    files = []
    for i, (a, b) in enumerate(ranges, 1):
        w = PdfWriter()
        for p in range(a - 1, b):
            w.add_page(reader.pages[p])
        try:
            if reader.metadata:
                w.add_metadata({k: v for k, v in reader.metadata.items() if v})
        except Exception:  # noqa: BLE001
            pass
        name = "%s_%s.pdf" % (stem, ("%d" % i) if len(ranges) > 1 else "all")
        if len(ranges) > 1:
            name = "%s_%02d_%d-%d页.pdf" % (stem, i, a, b)
        path = os.path.join(outdir, name)
        with open(path, "wb") as f:
            w.write(f)
        files.append({"path": path, "name": name, "pages": b - a + 1,
                      "size": os.path.getsize(path), "from": a, "to": b})

    zpath = os.path.join(OUT, job["id"] + ".zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_STORED) as z:
        for f in files:
            z.write(f["path"], f["name"])

    job["files"] = files
    job["zip"] = zpath
    return files, ranges


def do_merge(jobs, name):
    """按给定顺序把多个 PDF 拼成一个。jobs 是已上传的任务列表。"""
    w = PdfWriter()
    total = 0
    for j in jobs:
        reader, pages = _open_pdf(j["path"])
        for p in range(pages):
            w.add_page(reader.pages[p])
        total += pages
    try:
        meta = _open_pdf(jobs[0]["path"])[0].metadata
        if meta:
            w.add_metadata({k: v for k, v in meta.items() if v})
    except Exception:  # noqa: BLE001
        pass

    jid = uuid.uuid4().hex[:12]
    outdir = os.path.join(OUT, jid)
    os.makedirs(outdir, exist_ok=True)
    fname = _safe(name or "合并结果")
    if not fname.lower().endswith(".pdf"):
        fname += ".pdf"
    path = os.path.join(outdir, fname)
    with open(path, "wb") as f:
        w.write(f)

    job = {"id": jid, "path": path, "name": fname,
           "stem": os.path.splitext(fname)[0], "pages": total, "zip": None,
           "files": [{"path": path, "name": fname, "pages": total,
                      "size": os.path.getsize(path), "from": 1, "to": total}]}
    JOBS[jid] = job
    return job


class H(BaseHTTPRequestHandler):
    server_version = "PDFSplit/1.0"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    # ---------------------------------------------------------------- GET
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path in ("/", "/index.html"):
                with open(os.path.join(BASE, "ui.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")

            elif u.path == "/api/file":
                job = JOBS.get(q.get("job", [""])[0])
                if not job or not job.get("files"):
                    return self._send(404, '{"ok":false,"error":"任务已过期"}')
                n = int(q.get("n", ["0"])[0])
                f = job["files"][n]
                with open(f["path"], "rb") as fh:
                    data = fh.read()
                self._send(200, data, "application/pdf", {
                    "Content-Disposition": "attachment; filename*=UTF-8''%s" % quote(f["name"])})

            elif u.path == "/api/zip":
                job = JOBS.get(q.get("job", [""])[0])
                if not job or not job.get("zip"):
                    return self._send(404, '{"ok":false,"error":"任务已过期"}')
                with open(job["zip"], "rb") as fh:
                    data = fh.read()
                nm = _safe(job["stem"]) + "_拆分.zip"
                self._send(200, data, "application/zip", {
                    "Content-Disposition": "attachment; filename*=UTF-8''%s" % quote(nm)})

            else:
                self._send(404, '{"ok":false}')
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": repr(e)}, ensure_ascii=False))

    # ---------------------------------------------------------------- POST
    def do_POST(self):
        u = urlparse(self.path)
        try:
            if u.path == "/api/upload":
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0:
                    return self._send(200, json.dumps({"ok": False, "error": "没收到文件"}, ensure_ascii=False))
                if n > MAX_UP:
                    return self._send(200, json.dumps({"ok": False, "error": "文件超过 800MB"}, ensure_ascii=False))
                name = unquote(self.headers.get("X-Filename") or "input.pdf")
                jid = uuid.uuid4().hex[:12]
                d = os.path.join(UPD, jid)
                os.makedirs(d, exist_ok=True)
                path = os.path.join(d, "in.pdf")
                left = n
                with open(path, "wb") as f:
                    while left > 0:
                        chunk = self.rfile.read(min(1 << 20, left))
                        if not chunk:
                            break
                        f.write(chunk)
                        left -= len(chunk)
                try:
                    reader, pages = _open_pdf(path)
                except ValueError as e:
                    shutil.rmtree(d, ignore_errors=True)
                    return self._send(200, json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
                except Exception as e:  # noqa: BLE001
                    shutil.rmtree(d, ignore_errors=True)
                    return self._send(200, json.dumps(
                        {"ok": False, "error": "这个文件打不开，可能不是 PDF：" + str(e)[:120]}, ensure_ascii=False))
                stem = os.path.splitext(os.path.basename(name))[0] or "output"
                JOBS[jid] = {"id": jid, "path": path, "name": name, "stem": stem,
                             "pages": pages, "files": [], "zip": None}
                return self._send(200, json.dumps(
                    {"ok": True, "id": jid, "pages": pages, "name": name,
                     "size": os.path.getsize(path)}, ensure_ascii=False))

            if u.path == "/api/split":
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                job = JOBS.get(body.get("id") or "")
                if not job:
                    return self._send(200, json.dumps({"ok": False, "error": "任务已过期，请重新上传"}, ensure_ascii=False))
                cuts = []
                for x in (body.get("cuts") or []):
                    try:
                        cuts.append(int(x))
                    except (TypeError, ValueError):
                        pass
                every = int(body.get("every") or 0)
                if not cuts and every <= 0:
                    every = 1          # 什么都不填 = 每页切一份（界面标题就是这么写的）
                files, ranges = do_split(job, cuts, every, body.get("prefix") or "")
                return self._send(200, json.dumps({
                    "ok": True,
                    "files": [{"name": f["name"], "pages": f["pages"], "size": f["size"],
                               "from": f["from"], "to": f["to"]} for f in files],
                    "zip": "/api/zip?job=" + job["id"],
                }, ensure_ascii=False))

            if u.path == "/api/merge":
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                ids = [x for x in (body.get("ids") or []) if isinstance(x, str)]
                jobs = [JOBS[i] for i in ids if i in JOBS]
                if len(jobs) < 2:
                    return self._send(200, json.dumps(
                        {"ok": False, "error": "至少要有两个文件才能合并"}, ensure_ascii=False))
                job = do_merge(jobs, body.get("name") or "")
                return self._send(200, json.dumps({
                    "ok": True, "id": job["id"], "pages": job["pages"],
                    "name": job["name"], "size": job["files"][0]["size"],
                    "url": "/api/file?job=%s&n=0" % job["id"],
                }, ensure_ascii=False))

            self._send(404, '{"ok":false}')
        except Exception as e:  # noqa: BLE001
            self._send(500, json.dumps({"ok": False, "error": repr(e)}, ensure_ascii=False))


def main():
    for d in (UPD, OUT):
        os.makedirs(d, exist_ok=True)
    _prune_old()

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
    print(" PDF 拆分  " + url)
    print(" 数据目录  " + DATA)
    print("=" * 46)
    import webbrowser
    import threading
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
