# -*- coding: utf-8 -*-
"""重复文件查找：大小 → 首段哈希 → 全文哈希，三级筛。

只处理 scan 已经扫出来的文件（>=1MB），不重新走盘。

三条安全规则：
  * 硬链接（st_nlink>1）一律不参与。WinSxS 和 Docker 里全是硬链接，
    不排除的话会算出一个巨大的假"可释放"。
  * 禁碰目录不参与，省得算出删不了的量。
  * 分属不同程序目录的相同文件判 X：那是各自的依赖，删哪个都会坏。
"""
import os
import re
import time
import hashlib

import act
import scan as scanmod

QCAP = 256 * 1024
MIN_SIZE = 1 << 20
COPY_RE = re.compile(r"[ _-]?\(\d+\)(\.[^.\\/]+)?$")

# 这些是程序本体/镜像，删掉一份等于让对应程序缺文件，只能整目录处理
BIN_EXT = {".exe", ".dll", ".sys", ".node", ".so", ".dylib", ".asar", ".pak",
           ".dat", ".bin", ".msi", ".cab", ".wim", ".esd", ".vhdx", ".iso",
           ".lib", ".pdb", ".msix", ".appx"}

# 用户自己的内容目录，这里的重复才算真的可以删
USER_DIRS = [r"%USERPROFILE%\Documents", r"%USERPROFILE%\Desktop",
             r"%USERPROFILE%\Downloads", r"%USERPROFILE%\Pictures",
             r"%USERPROFILE%\Videos", r"%USERPROFILE%\Music", r"%USERPROFILE%\WorkBuddy"]


def _norm(p):
    return os.path.normpath(os.path.expandvars(p)).lower()


def _excludes():
    """必须排除的树：C:\\Windows 整棵，加上所有垃圾规则已经管到的地方。

    不排除的话，同一批字节会同时出现在「系统垃圾」和「重复文件」里，
    两边各算一遍，加起来就是假的可释放量。
    """
    rules = scanmod.load_rules()
    out = [r"C:\Windows"]
    for grp in ("system", "app_cache"):
        for r in rules.get(grp, []):
            dirs, _ = scanmod.rule_paths(r)
            out.extend(dirs)
    for b in rules.get("block", []):
        out.extend(b["paths"])
    return [_norm(x) for x in out if x]


def _under_any(p, prefixes):
    low = p.lower()
    return any(low == pre or low.startswith(pre + "\\") for pre in prefixes)


USER_PREFIX = [_norm(d) for d in USER_DIRS]
EXCLUDE = _excludes()


def _quick(p):
    h = hashlib.blake2b(digest_size=16)
    with open(p, "rb") as f:
        h.update(f.read(QCAP))
    return h.digest()


def _full(p):
    h = hashlib.blake2b(digest_size=16)
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def _prog_root(p):
    low = p.lower()
    for base in (r"c:\program files", r"c:\program files (x86)",
                 os.path.expandvars(r"%localappdata%\programs").lower()):
        if low.startswith(base + "\\"):
            return base + "\\" + p[len(base) + 1:].split("\\")[0]
    return None


def _judge(paths):
    roots = {_prog_root(p) for p in paths}
    if roots and None not in roots:
        if len(roots) > 1:
            return "X", "分属不同程序目录（%s），是各自安装的一部分，删哪个都会坏" % "、".join(
                os.path.basename(r) for r in sorted(roots)[:3])
        return "X", "同一个程序目录内的重复文件，动它可能破坏程序"
    dirs = {os.path.dirname(p).lower() for p in paths}
    if len(dirs) == 1 and any(COPY_RE.search(os.path.basename(p)) for p in paths):
        return "A", "同一目录下的『(1)』副本，原件还在"
    ext = os.path.splitext(paths[0])[1].lower()
    if ext in BIN_EXT:
        return "X", "程序/镜像文件。单删一份会让对应程序缺文件；真要回收请把整个重复目录一起处理"
    if all(_under_any(p, USER_PREFIX) for p in paths):
        return "B", "都在你自己的内容目录里，内容完全相同。确认哪份是正本后删另一份"
    return "B", "内容完全相同，但不在用户内容目录里。删之前确认这份不是你特意留的备份"


def _pick_keep(files):
    return min(files, key=lambda f: (bool(COPY_RE.search(os.path.basename(f["p"]))), f["m"]))


def find(files, cb=None):
    """files: scan 阶段的大文件列表 [{'p','s','m'}]。返回分组结果。"""
    t0 = time.time()

    def tick(**kw):
        if cb:
            cb(kw)

    tick(phase="按大小分组", done=0, total=0)
    by_size = {}
    for f in files:
        try:
            st = os.stat(f["p"])
        except OSError:
            continue
        if st.st_nlink > 1 or st.st_size < MIN_SIZE:
            continue
        if act._blocked(f["p"]) or _under_any(f["p"], EXCLUDE):
            continue
        by_size.setdefault(st.st_size, []).append(
            {"p": f["p"], "m": int(st.st_mtime), "s": st.st_size})

    same = [v for v in by_size.values() if len(v) > 1]
    total = sum(len(v) for v in same)
    tick(phase="首段哈希", done=0, total=total, files=total)

    stage2 = []
    done = 0
    for grp in same:
        buckets = {}
        for it in grp:
            try:
                buckets.setdefault(_quick(it["p"]), []).append(it)
            except OSError:
                pass
            done += 1
        for sub in buckets.values():
            if len(sub) > 1:
                stage2.append(sub)
        tick(phase="首段哈希", done=done, total=total, files=total)

    flat = [it for sub in stage2 for it in sub]
    tick(phase="全文哈希", done=0, total=len(flat), files=len(flat))

    groups, done = [], 0
    for sub in stage2:
        buckets = {}
        for it in sub:
            try:
                buckets.setdefault(_full(it["p"]).hex(), []).append(it)
            except OSError:
                pass
            done += 1
        for h, same_hash in buckets.items():
            if len(same_hash) < 2:
                continue
            paths = [x["p"] for x in same_hash]
            risk, why = _judge(paths)
            keep = _pick_keep(same_hash)
            size = same_hash[0]["s"]
            groups.append({
                "size": size, "n": len(same_hash), "wasted": size * (len(same_hash) - 1),
                "risk": risk, "why": why, "hash": h,
                "keep": {"p": keep["p"], "m": keep["m"]},
                "files": sorted(same_hash, key=lambda x: x["p"]),
            })
        tick(phase="全文哈希", done=done, total=len(flat), files=len(flat))

    groups.sort(key=lambda g: -g["wasted"])
    for g in groups:
        g["rows"] = [f for f in g["files"] if f["p"] != g["keep"]["p"]]

    return {
        "groups": groups,
        "wasted": sum(g["wasted"] for g in groups),
        "safe": sum(g["wasted"] for g in groups if g["risk"] == "A"),
        "n": sum(g["n"] for g in groups),
        "scanned": total,
        "secs": round(time.time() - t0, 1),
        "at": int(time.time()),
    }
