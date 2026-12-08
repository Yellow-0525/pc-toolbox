# -*- coding: utf-8 -*-
"""扫描引擎：并发遍历 + 规则匹配 + 风险分类。

设计约束：
  * 只读。这个文件里不出现任何 os.remove / shutil.move。
  * 不跟随 reparse point（junction/symlink），否则会把 D/E/F/G 盘一起量进来，还会绕圈。
  * 只保留 >=1MB 的文件明细，1.28M 文件里只有几万个够格，库不会撑爆。
"""
import os
import re
import glob
import json
import time
import threading

REPARSE = 0x400
MIN_BIG = 1 << 20
BASE = os.path.dirname(os.path.abspath(__file__))

# app.py 轮询这个字典给前端报进度
STATE = {"phase": "空闲", "files": 0, "secs": 0.0, "done": True}

VRE = re.compile(r"^\d+(\.\d+)+$")

# 按扩展名汇总的"散落文件"：(扩展名, 名称, 风险, 理由)
BY_EXT = [
    (".log", "散落的日志文件", "A", "各软件自己写的运行日志，只有排障时有用。分散在 AppData 各处，按路径规则抓不全"),
    (".etl", "事件跟踪日志", "A", "Windows 和驱动的 .etl 跟踪日志，排查性能问题时才用"),
    (".tmp", "散落的临时文件", "A", "临时文件，程序异常退出时没清掉的残留"),
    (".dmp", "崩溃转储文件", "B", "程序崩溃时生成的转储。除非你要分析崩溃，否则没用"),
]


def expand(p):
    return os.path.normpath(os.path.expandvars(os.path.expanduser(p)))


def _is_dir(e, st):
    return bool(st.st_mode & 0o040000)


def walk(roots, min_big=MIN_BIG, workers=8, label="扫描"):
    """并发遍历。返回 big / total / cnt / newest / 统计。

    total[d]  是 d 及其所有子目录的字节数；cnt[d] 同理是文件数。
    newest[d] 是 d 子树里最新的那个文件的修改时间（时间戳），用来回答
    「这东西多久没动过了」——不额外扫盘，遍历时顺手取 max。
    """
    t0 = time.time()
    big, total, cnt, newest = [], {}, {}, {}
    stat = {"errors": 0, "files": 0, "dirs": 0}
    todo = [r for r in roots if os.path.isdir(r)]
    cond = threading.Condition()
    active = [0]

    def scan_one(d):
        sub, b, n, fs, mx = [], 0, 0, [], 0.0
        with os.scandir(d) as it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    stat["errors"] += 1
                    continue
                if st.st_file_attributes & REPARSE:
                    continue
                if _is_dir(e, st):
                    sub.append(e.path)
                else:
                    b += st.st_size
                    n += 1
                    if st.st_mtime > mx:
                        mx = st.st_mtime
                    if st.st_size >= min_big:
                        fs.append({"p": e.path, "s": st.st_size, "m": int(st.st_mtime)})
        return sub, b, n, fs, mx

    def worker():
        while True:
            with cond:
                while not todo and active[0] > 0:
                    cond.wait()
                if not todo and active[0] == 0:
                    cond.notify_all()
                    return
                d = todo.pop()
                active[0] += 1
            try:
                sub, b, n, fs, mx = scan_one(d)
            except OSError:
                with cond:
                    stat["errors"] += 1
                    active[0] -= 1
                    cond.notify_all()
                continue
            with cond:
                todo.extend(sub)
                total[d], cnt[d], newest[d] = b, n, mx
                stat["files"] += n
                big.extend(fs)
                active[0] -= 1
                cond.notify_all()
                STATE.update(phase=label, files=stat["files"], secs=round(time.time() - t0, 1))

    ths = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, workers))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()

    # 目录合计：父目录的反斜杠数一定少于子目录，按此倒序累加就是后序
    for d in sorted(total, key=lambda p: -p.count("\\")):
        parent = os.path.dirname(d)
        if parent in total:
            total[parent] += total[d]
            cnt[parent] += cnt[d]
            if newest.get(d, 0) > newest.get(parent, 0):
                newest[parent] = newest[d]

    stat["dirs"] = len(total)
    stat["secs"] = round(time.time() - t0, 1)
    stat["big_bytes"] = sum(f["s"] for f in big)
    return {"big": big, "total": total, "cnt": cnt, "newest": newest, "stat": stat}


# ---------------------------------------------------------------- 规则

def load_rules():
    with open(os.path.join(BASE, "rules.json"), encoding="utf-8") as f:
        return json.load(f)


def rule_paths(rule):
    """把规则里的 paths 展开成 (目录列表, 文件列表)。支持 * 通配。"""
    dirs, files = [], []
    for raw in rule.get("paths", []):
        p = expand(raw)
        if "*" in p or "?" in p:
            for hit in glob.glob(p):
                (dirs if os.path.isdir(hit) else files).append(hit)
        elif os.path.isdir(p):
            dirs.append(p)
        elif os.path.isfile(p):
            files.append(p)
    return dirs, files


def _sizes(dirs, total, files):
    s = sum(total.get(d, 0) for d in dirs)
    for f in files:
        try:
            s += os.path.getsize(f)
        except OSError:
            pass
    return s


def _newest(dirs, files, mt):
    """目录取子树里最新的文件时间，文件直接取自己的 mtime。"""
    ts = [mt.get(d, 0) for d in dirs]
    for f in files:
        try:
            ts.append(os.path.getmtime(f))
        except OSError:
            pass
    return int(max(ts)) if ts else 0


def junk_items(rules, total, mt=None):
    """按规则算出每个垃圾类别的实际体积和最近改动时间。全部来自同一次遍历。"""
    mt = mt or {}
    out = []
    for group, key in (("系统垃圾", "system"), ("软件缓存", "app_cache")):
        for r in rules.get(key, []):
            dirs, files = rule_paths(r)
            size = _sizes(dirs, total, files)
            if size <= 0:
                continue
            out.append({
                "id": r["id"], "group": group, "name": r["name"],
                "size": size, "risk": r["risk"], "why": r["why"], "act": r["act"],
                "paths": dirs + files,
                "count": sum(1 for _ in dirs) + len(files),
                "m": _newest(dirs, files, mt),
                "mkind": "newest",
            })

    # 多版本目录：只留最新，其余算可删
    for r in rules.get("version", []):
        d = r.get("detect", {})
        parent = expand(d.get("parent", ""))
        keep = int(d.get("keep_newest", 1))
        if not os.path.isdir(parent):
            continue
        subs = []
        for e in os.scandir(parent):
            # 只认「7.5.5.832」这种纯版本号目录。同级的 components/Temp/Dictionaries
            # 是程序数据，误判成旧版本删掉就是灾难。
            if e.is_dir(follow_symlinks=False) and VRE.match(e.name):
                subs.append((e.name, total.get(e.path, 0) or _du(e.path)))
        subs.sort(key=lambda kv: _vkey(kv[0]), reverse=True)
        old = subs[keep:]
        size = sum(s for _, s in old)
        if size <= 0:
            continue
        out.append({
            "id": r["id"], "group": "版本冗余", "name": r["name"] + "（" + "、".join(n for n, _ in old) + "）",
            "size": size, "risk": r["risk"], "why": r["why"], "act": r["act"],
            "paths": [os.path.join(parent, n) for n, _ in old],
            "count": len(old),
            "m": int(max((mt.get(os.path.join(parent, n), 0) for n, _ in old), default=0)),
            "mkind": "newest",
        })
    return out


def _vkey(name):
    return tuple(int(x) for x in re.findall(r"\d+", name)[:4]) or (0,)


def _du(path):
    s = 0
    for root, _, fs in os.walk(path):
        for f in fs:
            try:
                s += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return s


# ---------------------------------------------------------------- 分类

EXT_A = {".tmp", ".log", ".etl", ".dmp", ".old", ".bak", ".chk"}
EXT_B = {".msi", ".vsix", ".cab", ".zip", ".7z", ".rar", ".msix", ".appx"}
EXT_C = {".vhdx", ".vhd", ".iso", ".wim", ".esd", ".safetensors", ".ckpt", ".pt",
         ".onnx", ".bin", ".psd", ".mp4", ".mkv", ".mov", ".sql", ".db", ".bak2"}
TYPE_NAMES = {
    ".jar": "Java 包", ".dll": "动态库", ".exe": "可执行文件", ".msi": "安装包",
    ".vsix": "VS 扩展包", ".vhdx": "虚拟磁盘", ".iso": "光盘镜像", ".wim": "系统镜像",
    ".log": "日志", ".dmp": "转储", ".zip": "压缩包", ".asar": "Electron 资源包",
    ".safetensors": "模型权重", ".bin": "二进制", ".values": "索引数据", ".ipch": "预编译头",
    ".lib": "静态库", ".so": "共享库", ".webm": "视频", ".mp4": "视频", ".body": "邮件缓存",
    ".uc": "下载缓存", ".cab": "压缩包", ".dat": "数据文件", ".vhd": "虚拟磁盘",
}


def _under(path, prefix):
    return path.startswith(prefix[:-1] + "\\") if prefix.endswith("\\") else path.startswith(prefix + "\\")


def classify(path, size, rules, junk_index):
    """大文件风险判定。返回 (risk, type, why, act)。"""
    low = path.lower()
    ext = os.path.splitext(path)[1].lower()

    # 已经被垃圾规则覆盖的，沿用它自己的判断
    for prefix, item in junk_index:
        if _under(path, prefix) or path == prefix:
            return item["risk"], TYPE_NAMES.get(ext, ext.lstrip(".").upper() or "文件"), item["why"], item["act"]

    # 禁碰区：allow_move 的只挡删除，仍然可以整块搬走
    for b in rules.get("block", []):
        for raw in b["paths"]:
            p = expand(raw)
            if _under(path, p) or path == p:
                if b.get("allow_move"):
                    return "C", TYPE_NAMES.get(ext, "程序文件"), b["why"], "move"
                return "X", TYPE_NAMES.get(ext, "文件"), b["why"], "keep"

    if low.startswith("c:\\windows"):
        return "X", TYPE_NAMES.get(ext, "系统文件"), "系统目录里的文件，不要手删", "keep"

    if ext in EXT_C:
        return "C", TYPE_NAMES.get(ext, ext.lstrip(".").upper()), "可能是唯一副本（镜像/模型/数据库/视频），删了大概率找不回来。建议搬走", "move"
    if ext in EXT_B:
        return "B", TYPE_NAMES.get(ext, "安装包"), "安装包类。装完就没用了；但如果你是留着以后重装的，别删", "delete"
    if ext in EXT_A:
        return "A", TYPE_NAMES.get(ext, "临时文件"), "临时/日志/转储类，删了没有影响", "delete"
    if "\\appdata\\local\\temp" in low or low.startswith("c:\\temp"):
        return "A", TYPE_NAMES.get(ext, "临时文件"), "临时目录里的文件", "delete"
    if "\\downloads\\" in low:
        return "B", TYPE_NAMES.get(ext, "下载文件"), "下载目录的东西，通常已经从别处存过一份；删前你可以自己看一眼", "delete"
    if "\\cache\\" in low or "\\caches\\" in low:
        return "A", TYPE_NAMES.get(ext, "缓存文件"), "缓存目录，可重建", "delete"
    return "C", TYPE_NAMES.get(ext, ext.lstrip(".").upper() or "文件"), "路径上没有可靠特征，删之前需要你自己判断这是什么", "keep"


# ---------------------------------------------------------------- 总入口

APP_ROOTS = ["C:\\Program Files", "C:\\Program Files (x86)",
             expand("%LOCALAPPDATA%\\Programs")]


def _locked(path, rules):
    """命中 allow_move 类禁碰规则（Program Files / Docker / 聊天记录）就返回 True。

    这类东西 risk 也是 C、act 也是 move，但它跟「.vhdx 这种唯一副本」不同——
    前者删了程序就坏，后者是用户自己的文件、想删可以删。前端据此决定
    要不要给「直接删除」按钮。
    """
    low = path.lower()
    for b in rules.get("block", []):
        if not b.get("allow_move"):
            continue
        for raw in b["paths"]:
            p = expand(raw).lower()
            if low == p or low.startswith(p + "\\"):
                return True
    return False


def scan_all(workers=8, drives=None):
    drives = [d.upper().rstrip(':') for d in (drives or ["C"])]
    roots = ["%s:\\" % d for d in drives]
    rules = load_rules()
    label = "遍历 " + "/".join(drives)
    STATE.update(phase=label, files=0, secs=0.0, done=False)
    t0 = time.time()
    res = walk(roots, MIN_BIG, workers, label)
    total, stat, newest = res["total"], res["stat"], res["newest"]
    STATE.update(phase="分类", done=False)

    # 垃圾规则全是 C 盘路径（%TEMP% 之类），只有扫到 C 才启用
    junk = junk_items(rules, total, newest) if "C" in drives else []
    junk_index = sorted(
        [(p, it) for it in junk for p in it["paths"]],
        key=lambda kv: -len(kv[0]),
    )

    big = []
    for f in res["big"]:
        risk, typ, why, act = classify(f["p"], f["s"], rules, junk_index)
        big.append({"p": f["p"], "s": f["s"], "m": f["m"], "risk": risk,
                    "type": typ, "why": why, "act": act,
                    "locked": _locked(f["p"], rules),
                    "ext": os.path.splitext(f["p"])[1].lower()})
    big.sort(key=lambda x: -x["s"])

    # 按扩展名归类的"散落文件"（日志/转储/临时）。
    # 这类东西分散在 AppData 各处，路径规则抓不全，只能按扩展名汇总——
    # 搜狗那个"日志文件 6.5GB"就是这么来的。排除已被路径规则覆盖的，避免重复计数。
    covered = [p.rstrip("\\") for p, _ in junk_index]
    for ext, name, risk, why in BY_EXT:
        hits = [b for b in big
                if b["ext"] == ext and b["act"] == "delete"
                and not any(b["p"].lower().startswith(c.lower() + "\\") for c in covered)]
        if not hits:
            continue
        junk.append({
            "id": "byext" + ext, "group": "系统垃圾", "name": name,
            "paths": [h["p"] for h in hits],
            "size": sum(h["s"] for h in hits), "count": len(hits),
            "risk": risk, "why": why, "act": "delete",
            "m": max(h["m"] for h in hits), "mkind": "newest",
        })

    # 软件搬家：程序目录下的一级子目录（只跟 C 盘有关）
    apps = []
    for base in (APP_ROOTS if "C" in drives else []):
        if not os.path.isdir(base):
            continue
        for e in os.scandir(base):
            if not e.is_dir(follow_symlinks=False):
                continue
            s = total.get(e.path, 0)
            if s >= 200 << 20:
                apps.append({"p": e.path, "s": s, "name": e.name,
                             "where": os.path.basename(base),
                             "m": int(newest.get(e.path, 0))})
    apps.sort(key=lambda x: -x["s"])

    # 大文件夹：depth <= 3 的目录
    dirs = []
    for d, s in total.items():
        if d.count("\\") <= 3 and s >= 200 << 20:
            dirs.append({"p": d, "s": s, "depth": d.count("\\"),
                         "n": res["cnt"].get(d, 0),
                         "m": int(newest.get(d, 0))})
    dirs.sort(key=lambda x: -x["s"])

    disks = _disks(drives)
    STATE.update(phase="完成", done=True, secs=round(time.time() - t0, 1))
    return {
        "junk": junk, "big": big, "apps": apps, "dirs": dirs[:300],
        "stat": stat, "disk": disks[0] if disks else {}, "disks": disks,
        "drives": drives, "at": int(time.time()),
    }


def _disks(drives):
    import shutil
    out = []
    for d in drives:
        try:
            u = shutil.disk_usage("%s:\\" % d)
            out.append({"letter": d, "total": u.total, "used": u.used, "free": u.free})
        except OSError:
            out.append({"letter": d, "total": 0, "used": 0, "free": 0})
    return out


def free_of(letter):
    import shutil
    try:
        return shutil.disk_usage("%s:\\" % letter).free
    except OSError:
        return 0
