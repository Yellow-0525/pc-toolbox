# -*- coding: utf-8 -*-
"""唯一会动磁盘的模块。三个动作：删 / 搬 / 撤销。

原则：
  * 每次操作先写 journal 再动手，崩了也知道动过什么。
  * 删除是直删（不进回收站——你 C 盘只剩几个 GB，扔回收站等于没删）。
  * 搬家必须跨盘，否则不释放空间；搬完在原位置补一个链接，原路径照常访问。
  * 禁碰清单在这里再挡一次，不信任界面。
"""
import os
import json
import time
import shutil
import subprocess

BASE = os.path.dirname(os.path.abspath(__file__))
JDIR = os.path.join(BASE, "data", "journal")

REPARSE = 0x400


_RC = None


def _rules():
    global _RC
    if _RC is None:
        with open(os.path.join(BASE, "rules.json"), encoding="utf-8") as f:
            _RC = json.load(f)
    return _RC


def _blocked(path):
    """命中禁碰清单则返回那条规则，否则 None。allow_move 的规则只挡删除。"""
    low = os.path.normpath(path).lower()
    for b in _rules().get("block", []):
        for raw in b["paths"]:
            p = os.path.normpath(os.path.expandvars(raw)).lower()
            if low == p or low.startswith(p + "\\"):
                return b
    return None


def _is_link(p):
    try:
        return bool(os.lstat(p).st_file_attributes & REPARSE)
    except OSError:
        return False


def path_size(p):
    try:
        if os.path.isfile(p) or _is_link(p):
            return os.path.getsize(p) if not os.path.isdir(p) else 0
    except OSError:
        return 0
    s = 0
    for root, _, fs in os.walk(p):
        for f in fs:
            try:
                s += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return s


def _journal(batch, entry):
    os.makedirs(JDIR, exist_ok=True)
    with open(os.path.join(JDIR, batch + ".jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _batch_id():
    return time.strftime("%Y%m%d-%H%M%S")


# ---------------------------------------------------------------- 删

# 前端轮询这个字典显示进度
PROG = {"running": False, "phase": "", "done": 0, "total": 0,
        "bytes": 0, "total_bytes": 0, "cur": "", "freed": 0}


def _count(paths):
    """统计要删的文件数和字节数，按顶层路径分组。进度条的分母靠它。"""
    out = {}
    for p in paths:
        n = tot = 0
        try:
            if os.path.isdir(p) and not _is_link(p):
                stack = [p]
                while stack:
                    d = stack.pop()
                    try:
                        with os.scandir(d) as it:
                            for e in it:
                                try:
                                    st = e.stat(follow_symlinks=False)
                                except OSError:
                                    continue
                                if st.st_file_attributes & REPARSE:
                                    continue
                                if st.st_mode & 0o040000:
                                    stack.append(e.path)
                                else:
                                    n += 1
                                    tot += st.st_size
                    except OSError:
                        pass
            else:
                st = os.lstat(p)
                n, tot = 1, st.st_size
        except OSError:
            pass
        out[p] = (n, tot)
    return out


def _unlink(p):
    try:
        os.remove(p)
        return True
    except OSError:
        # 只读属性导致的失败，去掉属性重试一次
        try:
            os.chmod(p, 0o200)
            os.remove(p)
            return True
        except OSError:
            return False


def _rm_locks(paths, cap=40):
    """用 Restart Manager 查这些文件被哪些进程占着，返回去重后的名字。

    没有它的话只能笼统地说"被占用或权限不够"，用户没法知道该关谁。
    """
    if not paths:
        return []
    try:
        import ctypes
        from ctypes import wintypes

        class _UP(ctypes.Structure):
            _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

        class _PI(ctypes.Structure):
            _fields_ = [("Process", _UP), ("strAppName", wintypes.WCHAR * 256),
                        ("strServiceShortName", wintypes.WCHAR * 64),
                        ("ApplicationType", ctypes.c_uint), ("AppStatus", wintypes.ULONG),
                        ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]

        rm = ctypes.WinDLL("rstrtmgr")
        h = wintypes.DWORD(0)
        key = ctypes.create_unicode_buffer(33)
        if rm.RmStartSession(ctypes.byref(h), 0, key) != 0:
            return []
        try:
            ps = paths[:cap]
            arr = (wintypes.LPCWSTR * len(ps))(*ps)
            if rm.RmRegisterResources(h, len(ps), arr, 0, None, 0, None) != 0:
                return []
            need, cnt, reason = wintypes.UINT(0), wintypes.UINT(0), wintypes.DWORD(0)
            rm.RmGetList(h, ctypes.byref(need), ctypes.byref(cnt), None, ctypes.byref(reason))
            if need.value == 0:
                return []
            buf = (_PI * need.value)()
            cnt = wintypes.UINT(need.value)
            if rm.RmGetList(h, ctypes.byref(need), ctypes.byref(cnt), buf, ctypes.byref(reason)) != 0:
                return []
            names = []
            for i in range(cnt.value):
                pi = buf[i]
                nm = (pi.strAppName or pi.strServiceShortName or "").strip()
                nm = nm or ("PID %d" % pi.Process.dwProcessId)
                if nm not in names:
                    names.append(nm)
            return names
        finally:
            rm.RmEndSession(h)
    except Exception:  # noqa: BLE001
        return []


def _why_locked(paths):
    names = _rm_locks(paths)
    if not names:
        return "被别的进程占用，删不掉（也可能权限不足）"
    show = "、".join(names[:4])
    if len(names) > 4:
        return "被 %s 等 %d 个程序占用，关掉它们再试" % (show, len(names))
    return "被 %s 占用，关掉它们再试" % show


def _rm_tree(d, fails=None):
    """递归删除并实时更新 PROG。不用 shutil.rmtree —— 它是一次阻塞调用，
    拿不到"删到第几个文件"。自己走一遍不仅可计数，速度也一样（rmtree 内部
    本来就是 Python 递归）。删不掉的路径收集到 fails 里，后面查占用者。"""
    freed = 0
    try:
        with os.scandir(d) as it:
            entries = list(it)
    except OSError:
        return 0
    PROG["cur"] = d
    for e in entries:
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        if st.st_file_attributes & REPARSE:
            _unlink(e.path)
        elif st.st_mode & 0o040000:
            freed += _rm_tree(e.path, fails)
        elif _unlink(e.path):
            freed += st.st_size
            PROG["done"] += 1
            PROG["bytes"] += st.st_size
        elif fails is not None and len(fails) < 400:
            fails.append(e.path)
    try:
        os.rmdir(d)
    except OSError:
        pass
    return freed


def do_delete(paths):
    batch = _batch_id()
    freed, failed, skipped = 0, [], []

    todo = []
    for p in paths:
        b = _blocked(p)
        if b:
            skipped.append({"p": p, "why": b["why"]})
            continue
        if not os.path.exists(p) and not _is_link(p):
            skipped.append({"p": p, "why": "不存在"})
            continue
        todo.append(p)

    PROG.update(running=True, phase="统计文件", done=0, total=0,
                bytes=0, total_bytes=0, cur="", freed=0)
    try:
        sizes = _count(todo)
        PROG.update(phase="删除中", total=sum(v[0] for v in sizes.values()),
                    total_bytes=sum(v[1] for v in sizes.values()))
        for p in todo:
            sz = sizes.get(p, (0, 0))[1]
            _journal(batch, {"op": "delete", "p": p, "s": sz, "t": int(time.time())})
            if os.path.isdir(p) and not _is_link(p):
                fails = []
                freed += _rm_tree(p, fails)
                if os.path.exists(p):
                    failed.append({"p": p, "why": _why_locked(fails)})
            else:
                try:
                    gs = os.path.getsize(p)
                except OSError:
                    gs = sz
                if _unlink(p):
                    freed += gs
                    PROG["done"] += 1
                    PROG["bytes"] += gs
                else:
                    failed.append({"p": p, "why": _why_locked([p])})
    finally:
        PROG.update(running=False, phase="完成", cur="", freed=freed)
    drv = (os.path.splitdrive(todo[0])[0].rstrip(":") or "C") if todo else "C"
    return {"ok": True, "batch": batch, "freed": freed,
            "failed": failed, "skipped": skipped, "free": free_space(drv)}


# ---------------------------------------------------------------- 搬

def do_move(paths, dest_root):
    if not dest_root:
        return {"ok": False, "error": "没有填目标目录"}
    try:
        os.makedirs(dest_root, exist_ok=True)
    except OSError as e:
        return {"ok": False, "error": "目标目录建不出来：%s" % e}
    if not os.path.isdir(dest_root):
        return {"ok": False, "error": "目标目录不存在：" + str(dest_root)}
    batch = _batch_id()
    moved, failed, skipped = 0, [], []
    # 跨盘搬运是一整块 copy+delete，拿不到内部进度，所以只报"正在搬哪个"，
    # 前端用不确定态动画表示。
    PROG.update(running=True, phase="搬运中", done=0, total=0,
                bytes=0, total_bytes=0, cur="", freed=0)
    try:
        for p in paths:
            b = _blocked(p)
            if b and not b.get("allow_move"):
                skipped.append({"p": p, "why": b["why"]})
                continue
            if not os.path.exists(p) or _is_link(p):
                skipped.append({"p": p, "why": "不存在或已经是链接"})
                continue
            if os.path.splitdrive(p)[0].lower() == os.path.splitdrive(dest_root)[0].lower():
                skipped.append({"p": p, "why": "目标还在同一个盘，搬过去不释放空间"})
                continue
            PROG["cur"] = p
            rel = os.path.basename(p.rstrip("\\"))
            target = os.path.join(dest_root, rel)
            n = 1
            while os.path.exists(target):
                target = os.path.join(dest_root, "%s(%d)" % (rel, n))
                n += 1
            sz = path_size(p)
            try:
                shutil.move(p, target)
            except (OSError, shutil.Error) as e:
                failed.append({"p": p, "why": str(e)})
                continue
            _journal(batch, {"op": "move", "p": p, "dst": target, "s": sz, "t": int(time.time())})
            err = _make_link(p, target)
            moved += sz
            if err:
                failed.append({"p": p, "why": "已搬到 " + target + "，但原位置链接建立失败：" + err})
    finally:
        PROG.update(running=False, phase="完成", cur="", freed=moved)
    drv = (os.path.splitdrive(paths[0])[0].rstrip(":") or "C") if paths else "C"
    return {"ok": True, "batch": batch, "moved": moved,
            "failed": failed, "skipped": skipped, "free": free_space(drv)}


def _make_link(link, target):
    try:
        if os.path.isdir(target):
            r = subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                               capture_output=True, text=True)
            if r.returncode != 0:
                return (r.stdout + r.stderr).strip()[:200]
        else:
            os.symlink(target, link)
        return None
    except OSError as e:
        return str(e)


# ---------------------------------------------------------------- 撤销

def batches():
    out = []
    if not os.path.isdir(JDIR):
        return out
    for fn in sorted(os.listdir(JDIR), reverse=True):
        if not fn.endswith(".jsonl"):
            continue
        rows = [json.loads(x) for x in open(os.path.join(JDIR, fn), encoding="utf-8") if x.strip()]
        out.append({
            "batch": fn[:-6],
            "n": len(rows),
            "size": sum(r.get("s", 0) for r in rows),
            "op": "+".join(sorted({r["op"] for r in rows})),
            "rows": rows[:80],
        })
    return out[:40]


def do_undo(batch):
    fp = os.path.join(JDIR, batch + ".jsonl")
    if not os.path.isfile(fp):
        return {"ok": False, "error": "找不到记录"}
    rows = [json.loads(x) for x in open(fp, encoding="utf-8") if x.strip()]
    done, failed = 0, []
    for r in reversed(rows):
        if r["op"] != "move":
            failed.append({"p": r["p"], "why": "删除操作不可撤销（没有进回收站）"})
            continue
        try:
            if _is_link(r["p"]):
                os.rmdir(r["p"]) if os.path.isdir(r["p"]) else os.remove(r["p"])
            if os.path.exists(r["p"]):
                raise OSError("原位置已被占用")
            shutil.move(r["dst"], r["p"])
            done += 1
        except (OSError, shutil.Error) as e:
            failed.append({"p": r["p"], "why": str(e)})
    return {"ok": True, "restored": done, "failed": failed, "free": free_space()}


def free_space(letter="C"):
    try:
        return shutil.disk_usage("%s:\\" % letter).free
    except OSError:
        return 0
