#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#本代码使用人工和AI混合多轮调整而得出
"""
「解码器 + 字符串表」静态反虚拟化工具

安全边界：
  * 只用 ast 做结构分析，绝不 exec/eval/import 样本里的任何东西；
  * 解码算法是本地自写副本（b85 -> XOR 密钥流 -> b85 -> zlib），不调用样本代码；
  * 常量折叠只支持字面量的整数/字符串运算，遇到函数调用一律放弃（宁可不删）。
  * 无参数直接运行会询问路径（可拖拽、可连拖多个、给目录则批量），
  * 输出路径自动推断 <源名>_devirt.py（不再硬编码 unpacked/layer03_devirt.py）；
  * 六阶段进度 + ✓/✗（每步失败只跳过该步，最后再汇总，方便人工补）；
  * 密钥/解码器/字符串表/accessor 全部「结构匹配 + 多候选回退」；
  * 清理改成真正的常量折叠 + 副作用判定（原来靠 "& 1" 子串匹配，容易误删）；
  * 反调试靠 AST 结构（try 体里有 os._exit/sys.exit 且 except 全空/pass）；
  * 结果做 ast.unparse，加文件头注释、残留统计、IOC 报表（json + txt）。
"""

import argparse
import ast
import base64
import json
import os
import re
import sys
import time
import zlib

VERSION = "2.0"

USAGE_EXAMPLES = """\
用法示例
  # 0) 连参数都不用记：直接运行，然后把文件拖进终端（可连拖多个，回车开始）
  python3 devirt_sms.py
  python3 devirt_sms.py            # 粘贴路径也行，回车结束输入

  # 1) 最省事：输出自动落到样本旁边（layer03_devirt.py），IOC 同在那一层
  python3 devirt_sms.py unpacked/layer03.py

  # 1b) 一次跑一批：给目录就自动处理里面所有 .py（跳过 *_devirt.py）
  python3 devirt_sms.py unpacked/

  # 2) 指定输出与 IOC 基名（会生成 report.json / report.txt）
  python3 devirt_sms.py unpacked/layer03.py -o out/clean.py --ioc out/report

  # 3) 只看结论（脚本/CI 里用退出码判断是否有残留或失败）
  python3 devirt_sms.py unpacked/layer03.py -q

  # 4) 密钥比预想的小，放宽阈值；顺带别删任何块，先看清结构
  python3 devirt_sms.py layer03.py --min-key-bits 64 --no-clean

  # 5) 手动把 IOC 汇总到一个固定目录
  python3 devirt_sms.py layer03.py -o /tmp/l3.py --ioc /tmp/ioc/

退出码：0 = 全流程成功且无残留；1 = 有步骤失败或有残留（结果仍会产出）；2 = 致命错误
"""


# ================================================================ 终端输出

class Reporter:
    """阶段进度收集器。

    为什么单独做一层：用户要求「某一步失败不要整体退出，最后汇总」，
    所以每次 ✗ 都要同时写进 missing 列表，最后统一回显，而不是只 print 一次。
    进度走 stderr、结论走 stdout，这样 `-o` 重定向或管道时日志不会污染文件。
    """

    def __init__(self, quiet=False):
        self.quiet = quiet
        self.missing = []          # [(步骤名, 原因)]
        self.stages = []           # 给 IOC/JSON 用的结构化记录
        self.index = 0

    def begin(self, total):
        self.total = total
        if not self.quiet:
            _emit("\n── 阶段进度 ──────────────────────────────────", err=True)

    def ok(self, title, detail=""):
        self.index += 1
        self.stages.append({"step": title, "ok": True, "detail": detail})
        if not self.quiet:
            _emit(f"  ✓ [{self.index}/{self.total}] {title}：{detail}", err=True)
        # quiet 模式只留最后的汇总；成功步骤不刷屏，失败步骤仍然必须显示

    def fail(self, title, reason):
        self.index += 1
        self.stages.append({"step": title, "ok": False, "detail": reason})
        self.missing.append((title, reason))
        # 失败信息在 quiet 下也必须显示，否则「自愈」变成静默错误
        _emit(f"  ✗ [{self.index}/{self.total}] {title}：{reason}", err=True)

    def warn(self, text):
        _emit(f"  ! {text}", err=True)


def _emit(text="", err=False):
    """统一输出口：终端编码不支持 ✓/✗ 时降级成 ASCII，避免在 GBK 控制台崩掉。"""
    stream = sys.stderr if err else sys.stdout
    try:
        print(text, file=stream)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode("ascii"), file=stream)


# ================================================================ 整数表达式

class IntEvalError(ValueError):
    """整数表达式无法静态求值（不是致命错误，调用方一般直接跳过）。"""


def int_expr(node, env=None, depth=0):
    """安全求值「只含字面量」的整数表达式，额外支持 ** 幂运算与已解析的常量名。

    为什么不用 eval：样本里的表达式可能带下标/函数调用，eval 等于执行样本逻辑。
    这里白名单式递归，遇到不认识的结构就抛 IntEvalError。
    """
    env = env or {}
    if depth > 40:                      # 防御畸形深表达式
        raise IntEvalError("表达式嵌套过深")
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node.value, int):
            return node.value
        raise IntEvalError("不是整数常量")
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise IntEvalError(f"未知名字 {node.id}")
    if isinstance(node, ast.UnaryOp):
        v = int_expr(node.operand, env, depth + 1)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return +v
        if isinstance(node.op, ast.Invert):
            return ~v
        raise IntEvalError("不支持的一元运算")
    if isinstance(node, ast.BinOp):
        a = int_expr(node.left, env, depth + 1)
        b = int_expr(node.right, env, depth + 1)
        op = node.op
        try:
            if isinstance(op, ast.Add):
                return a + b
            if isinstance(op, ast.Sub):
                return a - b
            if isinstance(op, ast.Mult):
                return a * b
            if isinstance(op, ast.FloorDiv):
                return a // b
            if isinstance(op, ast.Mod):
                return a % b
            if isinstance(op, ast.BitXor):
                return a ^ b
            if isinstance(op, ast.BitAnd):
                return a & b
            if isinstance(op, ast.BitOr):
                return a | b
            if isinstance(op, ast.LShift):
                if not (0 <= b <= 8192):
                    raise IntEvalError("移位过大")
                return a << b
            if isinstance(op, ast.RShift):
                if not (0 <= b <= 8192):
                    raise IntEvalError("移位过大")
                return a >> b
            if isinstance(op, ast.Pow):     # 样本里常见 0x..**0x.. 的大密钥写法
                if not (0 <= b <= 8192):
                    raise IntEvalError("幂过大")
                return a ** b
        except ZeroDivisionError:
            raise IntEvalError("除零")
        raise IntEvalError("不支持的二元运算")
    raise IntEvalError("不支持的表达式节点 " + type(node).__name__)


def _assign_targets(node):
    """提取赋值语句里的简单名字目标（元组解包只取最外层名字）。"""
    if isinstance(node, ast.Assign):
        targets = node.targets
        value = node.value
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        targets = [node.target]
        value = node.value
    else:
        return [], None
    names = []
    for t in targets:
        if isinstance(t, ast.Name):
            names.append(t.id)
    return names, value


def build_const_env(tree):
    """收集模块级「只赋值一次」的常量名，供整数求值和常量折叠使用。

    只收一次赋值的名字：如果后面被改写，用它折叠出的条件就不可信了，
    宁可放弃折叠（保留原块）也不误删。
    """
    seen = {}
    for node in tree.body:
        names, value = _assign_targets(node)
        for n in names:
            seen.setdefault(n, []).append(value)
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            seen.setdefault(node.target.id, []).append(None)   # 记一次「被改过」
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            seen.setdefault(node.name, []).append(None)

    env = {}
    for name, values in seen.items():
        if len(values) != 1 or values[0] is None:
            continue
        node = values[0]
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, str, bool)):
            env[name] = int(node.value) if isinstance(node.value, int) else node.value
            continue
        try:
            env[name] = int_expr(node, env)
        except IntEvalError:
            continue
    return env


# ================================================================ 解码器

class DecodeError(Exception):
    pass


def make_decoder(key, shift_hint=64, mask=255):
    """自写解码器：b85 -> XOR(密钥流, 每 shift 字节循环) -> b85 -> zlib。

    多候选回退的理由：样本的作者经常换 shift（64/32/16）或省掉外层 zlib。
    这里按「zlib 能否解压成功」作为验证信号逐个尝试，成功一次就记住该组合，
    后续元素直接用缓存，避免每个字符串都重试。
    """
    attempts = [(shift_hint, "full"), (64, "full"), (32, "full"), (16, "full"),
                (128, "full"), (8, "full"),
                (shift_hint, "naked"), (64, "naked")]
    # 去重且保持顺序
    seen = set()
    tries = []
    for a in attempts:
        if a not in seen:
            seen.add(a)
            tries.append(a)

    state = {"mode": None}

    def _xor(data, shift):
        return bytes(c ^ ((key >> ((i % shift) * 8)) & mask) for i, c in enumerate(data))

    def dec(raw):
        if isinstance(raw, str):
            data = raw.encode("utf-8", "surrogateescape")
        else:
            data = bytes(raw)
        order = [t for t in tries if t == state["mode"]] + [t for t in tries if t != state["mode"]]
        last = None
        for shift, variant in order:
            try:
                mid = _xor(base64.b85decode(data), shift)
                if variant == "full":
                    out = zlib.decompress(base64.b85decode(mid))
                else:
                    # 少数变体没有外层压缩，退化成 b85 -> xor 的明文
                    out = base64.b85decode(mid)
                    out.decode("utf-8")          # 拿 utf-8 当额外校验，避免吐出乱码
                state["mode"] = (shift, variant)
                return out
            except Exception as exc:             # binascii/zlib/Unicode 全归纳为解码失败
                last = exc
        raise DecodeError(str(last) if last else "所有解码组合均失败")

    return dec


def detect_shift_mask(fn_node):
    """从解码器源码里猜 shift/mask（猜错也无所谓，make_decoder 会回退）。"""
    shift, mask = 64, 255
    if fn_node is None:
        return shift, mask
    for sub in ast.walk(fn_node):
        if (isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Mod)
                and isinstance(sub.right, ast.Constant) and isinstance(sub.right.value, int)):
            v = sub.right.value
            if 1 <= v <= 4096:
                shift = v
        if (isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitAnd)
                and isinstance(sub.right, ast.Constant) and isinstance(sub.right.value, int)):
            v = sub.right.value
            if 1 <= v <= 0xFFFF:
                mask = v
    return shift, mask


# ================================================================ 名字解析

def collect_aliases(tree):
    """收集 import 别名，把 `d1(...)` / `b64.b85decode(...)` 归一化成可比较的点号名。

    兼容样本用 `from base64 import b85decode as d1` 之类的手段躲字符串匹配。
    """
    alias = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    alias[a.asname] = a.name
                else:
                    root = a.name.split(".")[0]
                    alias[root] = root
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for a in node.names:
                if a.name == "*":
                    continue
                full = f"{mod}.{a.name}" if mod else a.name
                alias[a.asname or a.name] = full
    return alias


def canon_name(func, aliases):
    """把 Call.func 还原成 "base64.b85decode" 这样的规范名，属性访问/别名都能认。"""
    if isinstance(func, ast.Name):
        return aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        base = canon_name(func.value, aliases) if isinstance(func.value, (ast.Name, ast.Attribute)) else None
        if base is None:
            return None
        return f"{base}.{func.attr}"
    return None


def short_name(name):
    return name.rsplit(".", 1)[-1] if name else ""


# ================================================================ 阶段 1：密钥

def find_keys(tree, min_bits):
    """结构匹配出「大整数表达式」候选，按位长排序。

    返回 (best, all_candidates)：best 可能为 None，all_candidates 用于报错时给提示
    （"只找到 96 bit 的常量，建议 --min-key-bits 64"），这正是「出错能自愈」的一环。
    """
    env = {}
    cands = []
    for node in tree.body:
        names, value = _assign_targets(node)
        if value is None or not names:
            continue
        try:
            v = int_expr(value, env)
        except IntEvalError:
            continue
        # 边解析边入 env：支持 KEY = A + B、A = 1 << 512 这种分段写法
        for n in names:
            env[n] = v
            cands.append({"name": n, "value": v, "bits": v.bit_length(),
                          "line": getattr(node, "lineno", 0), "expr": value})
    cands.sort(key=lambda c: c["bits"], reverse=True)
    big = [c for c in cands if c["bits"] >= min_bits]
    if big:
        return big[0], cands
    # 阈值定太高时把「最大且像样」的常量交回去给调用方降级使用；
    # 1 bit 的 x=1 这种明显不是密钥，不参与回退（否则报错会误导人）
    return None, cands


# ================================================================ 阶段 2：解码器

def find_decoders(tree, aliases):
    """找函数体里同时出现 85 解码 与 decompress 的可调用对象（函数或 lambda）。"""
    cands = []
    seen_ids = set()

    def scan(name, node_for_body, def_node):
        hits = set()
        for call in ast.walk(node_for_body):
            if not isinstance(call, ast.Call):
                continue
            cn = canon_name(call.func, aliases)
            if not cn:
                continue
            s = short_name(cn)
            if "85decode" in s:
                hits.add("b85")
            if "decompress" in s:
                hits.add("zlib")
        if {"b85", "zlib"} <= hits and id(def_node) not in seen_ids:
            seen_ids.add(id(def_node))
            cands.append({"name": name, "node": def_node,
                          "line": getattr(def_node, "lineno", 0), "score": 2})

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan(node.name, node, node)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    scan(t.id, node.value, node.value)
    # 类内/嵌套定义的解码器也捞一遍（回退候选）
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan(node.name, node, node)
    cands.sort(key=lambda c: (-c["score"], c["line"]))
    return cands


# ================================================================ 阶段 3：字符串表 + accessor

def _is_dec_call(el, dec_names, aliases):
    if not isinstance(el, ast.Call) or not el.args:
        return False
    cn = canon_name(el.func, aliases)
    if not cn or cn not in dec_names:
        return False
    return isinstance(el.args[0], ast.Constant) and isinstance(el.args[0].value, (str, bytes))


def find_tables(tree, dec_names, aliases):
    """识别 T=[...] / T += [...] / T.extend([...]) / T = T + [...]，返回按长度排序的候选。"""
    strings = {}      # name -> [ast 元素]
    order = []        # 保持源码顺序，便于报「第几行加进来的」

    def ensure(name, line):
        if name not in strings:
            strings[name] = []
            order.append((name, line))
        return strings[name]

    for node in tree.body:
        names, value = _assign_targets(node)
        line = getattr(node, "lineno", 0)
        # 形态一：T = [] / T = [dec(..), ...]
        if value is not None and names and isinstance(value, ast.List):
            if not value.elts or all(_is_dec_call(e, dec_names, aliases) for e in value.elts):
                for n in names:
                    ensure(n, line).extend(value.elts)
            continue
        # 形态二：T += [...]
        if (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)
                and isinstance(node.target, ast.Name) and isinstance(node.value, ast.List)):
            if node.target.id in strings:
                strings[node.target.id].extend(node.value.elts)
            continue
        # 形态三：T.extend([...]) / T = T + [...]
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if (isinstance(call.func, ast.Attribute) and call.func.attr == "extend"
                    and isinstance(call.func.value, ast.Name) and call.args
                    and call.func.value.id in strings):
                arg = call.args[0]
                if isinstance(arg, ast.List):
                    strings[call.func.value.id].extend(arg.elts)
        elif (value is not None and names and isinstance(value, ast.BinOp)
              and isinstance(value.op, ast.Add)):
            for n in names:
                if isinstance(value.left, ast.Name) and value.left.id == n and isinstance(value.right, ast.List):
                    if n in strings:
                        strings[n].extend(value.right.elts)

    out = []
    for name, line in order:
        els = strings.get(name) or []
        if els:
            out.append({"name": name, "line": line, "elements": els})
    out.sort(key=lambda t: len(t["elements"]), reverse=True)
    return out


def _subscript_is_table(expr, table_name):
    """沿着 .decode()/.strip() 这类链式调用往下钻，看根是不是 T[...]。"""
    for _ in range(12):
        if isinstance(expr, ast.Subscript):
            return isinstance(expr.value, ast.Name) and expr.value.id == table_name
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            expr = expr.func.value
            continue
        if isinstance(expr, ast.Await):
            expr = expr.value
            continue
        return False
    return False


def find_accessors(tree, table_name):
    """找 `def S(i): return T[i].decode('utf-8','replace').strip()` 这类取值函数。"""
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in node.args.args]
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and sub.value is not None \
                        and _subscript_is_table(sub.value, table_name):
                    out.append({"name": node.name, "params": len(params),
                                "line": getattr(node, "lineno", 0)})
                    break
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            if _subscript_is_table(node.value.body, table_name):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        out.append({"name": t.id, "params": len(node.value.args.args),
                                    "line": getattr(node, "lineno", 0)})
    out.sort(key=lambda c: (c["params"], c["line"]))   # 单参数优先，最像 accessor
    return out


# ================================================================ 阶段 4：替换

class Devirt(ast.NodeTransformer):
    def __init__(self, dec_names, dec_fn, tables, acc_table, env, aliases=None):
        # tables: {表名: [bytes|None, ...]}；acc_table: {accessor 名: 表名}
        # 每张表保留自己的下标空间：样本里出现两张表时不会张冠李戴。
        self.aliases = aliases or {}
        self.dec_names = {n for n in dec_names if n}
        self.dec_fn = dec_fn
        self.tables = tables or {}
        self.acc_table = acc_table or {}
        self.table_names = set(self.tables)
        self.acc_names = set(self.acc_table)
        self.env = env
        self.strings = set()
        self.replaced = 0
        self.decode_fail = 0

    def _const(self, data):
        if isinstance(data, bytes):
            try:
                return ast.Constant(value=data.decode("utf-8"))
            except UnicodeDecodeError:
                return ast.Constant(value=data.decode("utf-8", "replace"))
        return ast.Constant(value=str(data))

    def visit_Call(self, node):
        self.generic_visit(node)                       # 先处理内层，支持嵌套 dec(dec(...))
        cn = canon_name(node.func, self.aliases)
        if not cn:
            return node
        # dec('...') -> 明文
        if cn in self.dec_names:
            arg = node.args[0] if len(node.args) == 1 else node.keywords[0].value if node.keywords else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes)):
                try:
                    data = self.dec_fn(arg.value)
                except Exception:
                    self.decode_fail += 1
                    return node
                s = self._const(data)
                self.strings.add(s.value)
                self.replaced += 1
                return s
            return node                              # 参数不是字面量：留给残留统计
        # T(i) / S(i) -> 明文
        if cn in self.table_names or cn in self.acc_names:
            if len(node.args) != 1 or node.keywords:
                return node
            tb = self.tables.get(cn)
            if tb is None:                               # accessor 名 -> 它读的那张表
                tb = self.tables.get(self.acc_table.get(cn))
            if tb is None:
                return node
            try:
                idx = int_expr(node.args[0], self.env)
            except IntEvalError:
                return node
            if not (0 <= idx < len(tb)) or tb[idx] is None:
                return node                              # 下标推不出/解码失败：保留原调用
            s = self._const(tb[idx])
            self.strings.add(s.value)
            self.replaced += 1
            return s
        return node


def collect_residual(tree, names, aliases, src_lines):
    """统计还活着的 dec(...)/T(...)/S(...) 调用，带原始样本行号，方便人工补。"""
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cn = canon_name(node.func, aliases)
        if not cn or cn not in names:
            continue
        line = getattr(node, "lineno", 0)
        code = src_lines[line - 1].strip() if 0 < line <= len(src_lines) else ""
        out.append({"name": cn, "line": line, "code": code[:120]})
    out.sort(key=lambda r: r["line"])
    return out


# ================================================================ 阶段 5：清理

def const_eval(node, env, depth=0):
    """保守的常量折叠：只做字面量运算，不碰任何调用。返回 (ok, value)。"""
    if depth > 40:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.Name):
        if node.id in env:
            return True, env[node.id]
        return False, None
    if isinstance(node, ast.UnaryOp):
        ok, v = const_eval(node.operand, env, depth + 1)
        if not ok:
            return False, None
        try:
            if isinstance(node.op, ast.Not):
                return True, not v
            if isinstance(node.op, ast.USub):
                return True, -v
            if isinstance(node.op, ast.UAdd):
                return True, +v
            if isinstance(node.op, ast.Invert):
                return True, ~v
        except Exception:
            return False, None
        return False, None
    if isinstance(node, ast.BoolOp):
        vals = []
        for v in node.values:
            ok, val = const_eval(v, env, depth + 1)
            if not ok:
                return False, None
            vals.append(val)
        if isinstance(node.op, ast.And):
            return True, all(vals)
        return True, any(vals)
    if isinstance(node, ast.Compare):
        ok, left = const_eval(node.left, env, depth + 1)
        if not ok:
            return False, None
        for op, comp in zip(node.ops, node.comparators):
            ok, right = const_eval(comp, env, depth + 1)
            if not ok:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    res = left == right
                elif isinstance(op, ast.NotEq):
                    res = left != right
                elif isinstance(op, ast.Lt):
                    res = left < right
                elif isinstance(op, ast.LtE):
                    res = left <= right
                elif isinstance(op, ast.Gt):
                    res = left > right
                elif isinstance(op, ast.GtE):
                    res = left >= right
                elif isinstance(op, ast.Is):
                    res = left is right
                elif isinstance(op, ast.IsNot):
                    res = left is not right
                elif isinstance(op, ast.In):
                    res = left in right
                elif isinstance(op, ast.NotIn):
                    res = left not in right
                else:
                    return False, None
            except Exception:
                return False, None
            if not res:
                return True, False
            left = right
        return True, True
    if isinstance(node, ast.BinOp):
        ok1, a = const_eval(node.left, env, depth + 1)
        ok2, b = const_eval(node.right, env, depth + 1)
        if not (ok1 and ok2):
            return False, None
        try:
            op = node.op
            if isinstance(op, ast.Add):
                return True, a + b
            if isinstance(op, ast.Sub):
                return True, a - b
            if isinstance(op, ast.Mult):
                return True, a * b
            if isinstance(op, ast.Div):
                return True, a / b
            if isinstance(op, ast.FloorDiv):
                return True, a // b
            if isinstance(op, ast.Mod):
                return True, a % b
            if isinstance(op, ast.BitXor):
                return True, a ^ b
            if isinstance(op, ast.BitAnd):
                return True, a & b
            if isinstance(op, ast.BitOr):
                return True, a | b
            if isinstance(op, ast.LShift):
                return True, a << b
            if isinstance(op, ast.RShift):
                return True, a >> b
            if isinstance(op, ast.Pow) and isinstance(b, int) and 0 <= b <= 4096:
                return True, a ** b
        except Exception:
            return False, None
        return False, None
    return False, None


def expr_has_side_effect(expr, local_funcs):
    """表达式里出现「非局部名调用」就算有副作用。

    为什么排除局部函数：样本的垃圾块常用自己模块里定义的函数当幌子，
    调用它其实不改变外部状态；真正危险的是 globals().update()、open() 这类。
    """
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            f = sub.func
            if isinstance(f, ast.Name) and f.id in local_funcs:
                continue
            return True
        if isinstance(sub, (ast.Yield, ast.YieldFrom, ast.Await)):
            return True
    return False


def is_junk(stmt, local_funcs=None):
    """单条语句是否可以安全丢弃：无副作用即可（对局部名的赋值、纯常量表达式）。"""
    return stmt_is_pure(stmt, local_funcs or set())


def stmt_is_pure(stmt, local_funcs):
    """语句是否「无副作用」：只有对局部名的赋值，或纯表达式调用。"""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Assign):
        for t in stmt.targets:
            if not _target_is_name(t):
                return False                        # 写属性/下标 => 有副作用
        return not expr_has_side_effect(stmt.value, local_funcs)
    if isinstance(stmt, ast.AugAssign):
        if not isinstance(stmt.target, ast.Name):
            return False
        return not expr_has_side_effect(stmt.value, local_funcs)
    if isinstance(stmt, ast.Expr):
        v = stmt.value
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in local_funcs:
            return not expr_has_side_effect(v, local_funcs)
        # 纯字面量表达式（docstring 之类）
        return isinstance(v, ast.Constant)
    return False


def _target_is_name(t):
    if isinstance(t, ast.Name):
        return True
    if isinstance(t, (ast.Tuple, ast.List)):
        return all(_target_is_name(e) for e in t.elts)
    if isinstance(t, ast.Starred):
        return _target_is_name(t.value)
    return False


def is_antidebug(node, aliases=None):
    """结构判定反调试 try：

    条件：try 体里出现 os._exit(...)/sys.exit(...)/quit()（别名、属性访问都认），
          且所有 except 分支都是空的或只有 pass，且没有 else/finally 代码。
    为什么不用 "gettrace" 子串：样本改个变量名就绕过，而且会误删正常日志代码。
    """
    if not isinstance(node, ast.Try):
        return False, ""
    aliases = aliases or {}
    exit_call = None
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        cn = canon_name(sub.func, aliases)
        if not cn:
            continue
        short = short_name(cn)
        root = cn.rsplit(".", 1)[0] if "." in cn else ""
        # 只认解释器/系统级退出：别的对象的 .exit() 可能是正常业务
        if short in ("_exit", "abort") and root in ("os", "posix", "sys", "builtins"):
            exit_call = cn
            break
        if short in ("exit", "quit", "_Exit") and root in ("sys", "os", "builtins", ""):
            exit_call = cn
            break
    if exit_call is None:
        return False, ""
    for h in node.handlers:
        if h.body and not all(isinstance(s, ast.Pass) for s in h.body):
            return False, ""
    for stmt in node.orelse + node.finalbody:
        if not isinstance(stmt, ast.Pass):
            return False, ""
    return True, f"try 体含 {exit_call}(...)，except 为空/pass"


def is_junk_if(node, env, local_funcs=None):
    """恒假 if 的判定，返回动作而不是 bool：

      (None, reason)            -> 不敢动（求值失败 / 有副作用），一律保留
      ("delete", reason)        -> 整块删除（test 恒假、无 else、body 无副作用）
      ("collapse", reason)      -> test 恒真或恒假带 else：把必然执行的分支提上来
    为什么用常量折叠而不是 "& 1" 子串匹配：子串匹配换个写法就漏，而且会误删真业务分支。
    """
    if not isinstance(node, ast.If):
        return None, ""
    ok, val = const_eval(node.test, env)
    if not ok:
        return None, "test 无法静态求值"
    local_funcs = local_funcs or set()
    if not val:
        if all(is_junk(s, local_funcs) for s in node.body):
            if node.orelse:
                return "collapse", "test 恒假，else 分支提上来"
            return "delete", "test 恒假且 body 无副作用"
        return None, "test 恒假但 body 有副作用"
    # 恒真：body 一定执行，orelse 永远不会执行 —— 直接展开，比留个 if 更干净
    return "collapse", "test 恒真，直接展开 body"


class Cleaner(ast.NodeTransformer):
    def __init__(self, env, local_funcs, aliases=None):
        self.env = env
        self.local_funcs = local_funcs
        self.aliases = aliases or {}
        self.removed_ad = 0
        self.removed_junk = 0
        self.spliced = 0

    def clean_body(self, body):
        out = []
        for st in body:
            if isinstance(st, ast.Try):
                hit, _why = is_antidebug(st, self.aliases)
                if hit:
                    self.removed_ad += 1
                    continue
            if isinstance(st, ast.If):
                action, _why = is_junk_if(st, self.env, self.local_funcs)
                if action == "delete":
                    self.removed_junk += 1
                    continue
                if action == "collapse":
                    keep = st.body if const_eval(st.test, self.env)[1] else st.orelse
                    self.spliced += 1
                    for s2 in keep:
                        self.visit(s2)
                        out.append(s2)
                    continue
            self.visit(st)
            out.append(st)
        return out

    def generic_visit(self, node):
        for field in ("body", "orelse", "finalbody"):
            if hasattr(node, field):
                old = getattr(node, field)
                if isinstance(old, list) and old and isinstance(old[0], ast.stmt):
                    setattr(node, field, self.clean_body(old))
        return node


# ================================================================ IOC

URL_RE = re.compile(r"https?://[^\s'\"\\<>\]\)\}]+")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|cn|ru|io|me|info|biz|xyz|top|cc|tk|pw|su|site|online|shop|club|"
    r"live|app|dev|link|pro|icu|vip|work|space|fun|host|press|store|tech|ws|onion)\b")

SUSPICIOUS_KEYWORDS = [
    "http", "cmd", "powershell", "base64", "wget", "curl", "certutil", "bitsadmin",
    "exec", "eval", "token", "bot", "telegram", "discord", "webhook", "mysql",
    "ftp", "ssh", "socket", "download", "upload", "encrypt", "decrypt", "ransom",
    "schtasks", "reg add", "chmod", ".exe", ".dll", "/bin/sh", "\\x",
]

SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://")


def _unparse(node):
    try:
        return ast.unparse(node)
    except Exception:
        return "<?>"


def _flatten_add(node):
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def _str_consts(tree):
    """收集「名字 = 字符串字面量」的赋值（任何作用域，后写覆盖）。

    用途：还原后 f"{host}/gate" 里的 host 已经是明文常量，靠这张表才能把
    f-string 拼出接近真实的 URL 预览，否则只能显示 {...}。
    """
    m = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    m[t.id] = node.value.value
    return m


def find_concat_urls(tree):
    """找「疑似拼接 URL」：字符串加法 / f-string / % 格式化 / .format。

    为什么单列：这类 C2 地址在明文里搜不到整条 URL，只看字面量会漏。
    """
    found = []
    consts = _str_consts(tree)

    def add(node, kind, preview):
        found.append({"line": getattr(node, "lineno", 0), "kind": kind,
                      "expr": _unparse(node)[:200], "preview": preview[:200]})

    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = _flatten_add(node)
            seen_const = "".join(p.value for p in parts
                                 if isinstance(p, ast.Constant) and isinstance(p.value, str))
            dynamic = any(not (isinstance(p, ast.Constant) and isinstance(p.value, str))
                          for p in parts)
            if dynamic and (SCHEME_RE.match(seen_const.lstrip()) or "://" in seen_const):
                add(node, "字符串加法", _unparse(node))
        elif isinstance(node, ast.JoinedStr):
            preview = ""
            for v in node.values:
                if isinstance(v, ast.Constant):
                    preview += str(v.value)
                else:
                    name = v.value
                    if isinstance(name, ast.Name) and name.id in consts:
                        preview += consts[name.id]      # 已还原成字面量，代入看真实形状
                    else:
                        preview += "{...}"
            if SCHEME_RE.match(preview.lstrip()) or "://" in preview:
                add(node, "f-string", preview)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                lit = node.left.value
                if "://" in lit or re.search(r"%[sdu]", lit):
                    add(node, "% 格式化", lit)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "format" \
                and isinstance(node.func.value, ast.Constant) \
                and isinstance(node.func.value.value, str):
            lit = node.func.value.value
            if "://" in lit or "{}" in lit:
                add(node, ".format", lit)
    # 去重：同一行同一表达式可能被多次遍历到；嵌套的 a+b+c 只在最外层报一次
    dedup = []
    for f in sorted(found, key=lambda x: (x["line"], -len(x["expr"]))):
        if any(g["line"] == f["line"] and g["kind"] == f["kind"]
               and f["expr"] in g["expr"] for g in dedup):
            continue
        dedup.append(f)
    return sorted(dedup, key=lambda f: f["line"])


def analyze_strings(strings):
    """把还原出的明文按「可疑关键字」和「长度」分组，方便先看最像 C2/命令的东西。"""
    suspicious = {}
    for s in strings:
        low = s.lower()
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in low:
                suspicious.setdefault(kw, []).append(s)
    long_strings = sorted({s for s in strings if len(s) >= 40}, key=len, reverse=True)
    hist = {"1-15": 0, "16-39": 0, "40-99": 0, "100+": 0}
    for s in strings:
        n = len(s)
        if n < 16:
            hist["1-15"] += 1
        elif n < 40:
            hist["16-39"] += 1
        elif n < 100:
            hist["40-99"] += 1
        else:
            hist["100+"] += 1
    return {"by_keyword": {k: sorted(set(v)) for k, v in suspicious.items()},
            "long": long_strings, "length_hist": hist}


def collect_iocs(tree, strings, code_text):
    urls = set()
    for s in strings:
        urls.update(URL_RE.findall(s))
    urls.update(URL_RE.findall(code_text))
    urls = sorted(u.strip(".,;") for u in urls if len(u) > 8)
    domains = set()
    for u in urls:
        try:
            domains.add(u.split("/")[2].split(":")[0])
        except IndexError:
            pass
    for s in strings:                       # 没有协议头的裸域名也算 IOC
        domains.update(DOMAIN_RE.findall(s))
    return {"urls": urls, "domains": sorted(d for d in domains if d),
            "concat": find_concat_urls(tree)}


# ================================================================ 输出

def build_header(src_path, residual, missing, ts):
    lines = [
        "# -*- coding: utf-8 -*-",
        f"# 本文件由 devirt_sms.py 自动反虚拟化生成，残留未解析调用 {len(residual)} 处",
        f"# 源文件: {os.path.basename(src_path)}    生成时间: {ts}",
        "# 说明: 纯静态还原（未执行样本）；字符串已内联为字面量，原字符串表保留以便对照。",
    ]
    for r in residual[:10]:
        lines.append(f"# 残留: 行 {r['line']} 处 {r['name']}(...) 未解析")
    if len(residual) > 10:
        lines.append(f"# 残留: 另有 {len(residual) - 10} 处，见 ioc.txt")
    for name, reason in missing:
        lines.append(f"# 未完成: {name} —— {reason}")
    lines.append("")
    return "\n".join(lines) + "\n"


def write_ioc(base, report, analysis, announce=True):
    json_path = base + ".json"
    txt_path = base + ".txt"
    os.makedirs(os.path.dirname(os.path.abspath(json_path)) or ".", exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)

    out = []
    out.append("IOC 摘要 —— devirt_sms.py")
    out.append(f"源文件: {report['source']}")
    out.append(f"生成时间: {report['generated_at']}")
    out.append("")
    out.append(f"URL {len(report['urls'])} 条 / 域名 {len(report['domains'])} 个 / "
               f"疑似拼接 {len(report['suspected_concat_urls'])} 处 / 残留调用 {len(report['residual'])} 处")
    out.append("")
    if report["urls"]:
        out.append("[字面量 URL]")
        out.extend("  " + u for u in report["urls"][:200])
        out.append("")
    if report["domains"]:
        out.append("[域名]")
        out.extend("  " + d for d in report["domains"][:200])
        out.append("")
    if report["suspected_concat_urls"]:
        out.append("[疑似拼接 URL]（行号为原样本行号；样本里没有整条字面量，需人工确认）")
        for c in report["suspected_concat_urls"][:100]:
            out.append(f"  行 {c['line']:<5} {c['kind']}: {c['expr']}")
            out.append(f"        预览: {c['preview']}")
        out.append("")
    if analysis["by_keyword"]:
        out.append("[含可疑关键字的还原字符串]")
        for kw in sorted(analysis["by_keyword"]):
            vals = analysis["by_keyword"][kw]
            out.append(f"  -- {kw} ({len(vals)})")
            for v in vals[:20]:
                out.append("     " + (v if len(v) <= 160 else v[:157] + "..."))
        out.append("")
    if analysis["long"]:
        out.append(f"[长字符串 ≥40 字符] {len(analysis['long'])} 条")
        for v in analysis["long"][:40]:
            out.append("  " + (v if len(v) <= 160 else v[:157] + "..."))
        out.append("")
    if report["residual"]:
        out.append("[残留未解析调用]（按原样本行号）")
        for r in report["residual"][:100]:
            out.append(f"  行 {r['line']:<5} {r['name']}(...)   {r['code']}")
        out.append("")
    out.append(f"[字符串长度分布] {analysis['length_hist']}")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    if announce:
        _emit(f"  ✓ IOC: {json_path}")
        _emit(f"  ✓ IOC: {txt_path}")
    return json_path, txt_path


# ================================================================ 参数

def build_parser():
    p = argparse.ArgumentParser(
        prog="devirt_sms.py",
        description="静态拆掉 Python 样本的「解码器 + 字符串表」虚拟化层（绝不执行样本代码）",
        epilog=USAGE_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("src", nargs="*",
                   help="待还原的样本（可给多个文件，或给一个目录批量跑）；不给则运行时询问")
    p.add_argument("-o", "--out", help="输出源码路径；默认 <源文件名>_devirt.py（与源同目录）")
    p.add_argument("--ioc", help="IOC 报表基名或目录（生成 .json/.txt）；默认与输出同目录的 ioc")
    p.add_argument("-q", "--quiet", action="store_true", help="只打印关键结果")
    p.add_argument("--min-key-bits", type=int, default=200,
                   help="XOR 密钥最小位长，默认 200；找不到时会自动降级并提示")
    p.add_argument("--no-clean", action="store_true", help="跳过清理阶段（保留反调试/垃圾块）")
    p.add_argument("--encoding", default="utf-8", help="读取样本的编码，默认 utf-8（失败回退 latin-1）")
    p.add_argument("--version", action="version", version=f"devirt_sms {VERSION}")
    return p


def default_out_path(src):
    d = os.path.dirname(os.path.abspath(src)) or "."
    stem = os.path.splitext(os.path.basename(src))[0]
    return os.path.join(d, stem + "_devirt.py")


def resolve_ioc_base(out_path, ioc_arg):
    if not ioc_arg:
        return os.path.join(os.path.dirname(os.path.abspath(out_path)) or ".", "ioc")
    low = ioc_arg.lower()
    if low.endswith(".json") or low.endswith(".txt"):
        return ioc_arg[:-5]
    if os.path.isdir(ioc_arg) or ioc_arg.endswith(os.sep) or ioc_arg.endswith("/"):
        return os.path.join(ioc_arg, "ioc")
    return ioc_arg


# ================================================================ 主流程

def fatal_result(src_path, out_path, msg):
    """致命错误也要回一份统一结构，批量循环才能继续处理别的文件。"""
    _emit(f"  ✗ {os.path.basename(src_path)}：{msg}", err=True)
    return {"src": os.path.abspath(src_path), "out": os.path.abspath(out_path),
            "ioc_json": None, "ioc_txt": None, "replaced": 0, "residual": [],
            "strings": 0, "urls": [], "domains": [], "concat": [],
            "missing": [("读入/解析", msg)], "rc": 2}


def run(args, src_path, out_path, ioc_arg=None, quiet_ioc=False):
    """处理单个样本；路径解析/批量调度都交给 main，函数只负责干活和回传统计。"""
    rep = Reporter(args.quiet)
    total = 6

    # ---------- 读源码（致命错误才会 return 2） ----------
    if not os.path.isfile(src_path):
        return fatal_result(src_path, out_path, "找不到源文件")
    raw = open(src_path, "rb").read()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    src_text = None
    for enc in (args.encoding, "utf-8", "latin-1"):
        try:
            src_text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if src_text is None:                       # latin-1 不会失败，这里只是保险
        return fatal_result(src_path, out_path, "编码无法识别（试过 utf-8 / latin-1）")
    src_lines = src_text.splitlines()

    try:
        tree = ast.parse(src_text, filename=src_path)
    except SyntaxError as exc:
        return fatal_result(src_path, out_path, f"不是合法 Python：第 {exc.lineno} 行 {exc.msg}")

    rep.begin(total)                      # 解析成功后才开阶段头，致命错误时屏幕更干净
    aliases = collect_aliases(tree)
    env = build_const_env(tree)

    # ---------- 1. 密钥 ----------
    key = key_name = None
    try:
        best, cands = find_keys(tree, args.min_key_bits)
        if best:
            key, key_name = best["value"], best["name"]
            rep.ok("找密钥", f"{key_name} = {key.bit_length()} bit（行 {best['line']}）")
        elif cands and cands[0]["bits"] >= 32:
            # 自愈：阈值定太高时退回最大的那个常量，并明确提示怎么调
            best = cands[0]
            key, key_name = best["value"], best["name"]
            rep.fail("找密钥",
                     f"没有 ≥{args.min_key_bits} bit 的大整数；已降级用最大常量 "
                     f"{key_name}（{best['bits']} bit），不对请调 --min-key-bits {best['bits']}")
        elif cands:
            rep.fail("找密钥",
                     f"最大整数常量只有 {cands[0]['bits']} bit（{cands[0]['name']}），不像 XOR 密钥")
        else:
            rep.fail("找密钥", "模块级没有可静态求值的整数赋值（可能需要 --min-key-bits 或密钥在别处）")
    except Exception as exc:
        rep.fail("找密钥", f"分析异常：{exc}")

    # ---------- 2. 解码器 ----------
    dec_fn = dec_names = dec_node = None
    dec_cands = []
    try:
        cands = find_decoders(tree, aliases)
        dec_cands = cands
        if cands:
            names = {c["name"] for c in cands}
            dec_names = names
            dec_node = cands[0]["node"]
            detail = cands[0]["name"] + (f"（另 {len(cands) - 1} 个候选）" if len(cands) > 1 else "")
            if key is None:
                rep.fail("找解码器", f"找到 {detail}，但缺密钥，无法本地解码")
            else:
                shift, mask = detect_shift_mask(dec_node)
                dec_fn = make_decoder(key, shift, mask)
                rep.ok("找解码器", f"{detail}  shift={shift} mask={mask}")
        else:
            dec_names = set()
            rep.fail("找解码器", "没有任何函数同时调用 85 解码与 decompress（可能被内联/别名过深）")
    except Exception as exc:
        dec_names = set()
        rep.fail("找解码器", f"分析异常：{exc}")

    # ---------- 3. 字符串表 + accessor ----------
    tables, table_name, acc_table, acc_name = {}, None, {}, None
    decode_fail = 0
    try:
        if dec_fn is None:
            rep.fail("解字符串表", "解码器不可用，整表跳过（下游替换也不会发生）")
        else:
            cands = find_tables(tree, dec_names, aliases)
            if not cands:
                rep.fail("解字符串表", "没找到 T=[...] / T+=[...] / T.extend([...]) 形态的表构建")
            else:
                # 多候选回退：主解码器解不动（shift 猜错/函数选错）就换下一个候选试一次，
                # 用「第一个元素能否解出 zlib」当判据，成功即切换。
                probe = next((e for c in cands for e in c["elements"]
                              if _is_dec_call(e, dec_names, aliases)), None)
                if probe is not None and key is not None:
                    try:
                        dec_fn(probe.args[0].value)
                    except Exception:
                        for c in dec_cands[1:]:
                            alt = make_decoder(key, *detect_shift_mask(c["node"]))
                            try:
                                alt(probe.args[0].value)
                            except Exception:
                                continue
                            dec_fn = alt
                            rep.warn(f"主解码器解不动，已回退到候选 {c['name']}")
                            break
                # 多候选：每张表都解一遍（互不影响），主表取元素最多的那张
                for c in cands:
                    items = []
                    for el in c["elements"]:
                        if _is_dec_call(el, dec_names, aliases):
                            try:
                                items.append(dec_fn(el.args[0].value))
                            except Exception:
                                decode_fail += 1
                                items.append(None)      # 占位，保证下标不错位
                        else:
                            items.append(None)      # 非 dec 元素：位置保留
                    tables[c["name"]] = items
                table_name = cands[0]["name"]
                for name in tables:
                    for a in find_accessors(tree, name):
                        acc_table.setdefault(a["name"], name)
                if acc_table:
                    acc_name = next(iter(acc_table))
                detail = f"{table_name} 共 {len(tables[table_name])} 条"
                if len(tables) > 1:
                    detail += f"（共 {len(tables)} 张表）"
                if decode_fail:
                    detail += f"（{decode_fail} 条解码失败）"
                if acc_name:
                    detail += f"，accessor={acc_name}"
                    if len(acc_table) > 1:
                        detail += f"（+{len(acc_table) - 1} 候选）"
                rep.ok("解字符串表", detail)
    except Exception as exc:
        rep.fail("解字符串表", f"分析异常：{exc}")

    # ---------- 4. 替换 ----------
    devirt = None
    try:
        devirt = Devirt(dec_names or set(), dec_fn, tables, acc_table, env, aliases)
        tree = devirt.visit(tree)
        ast.fix_missing_locations(tree)
        names_all = set(dec_names or set()) | set(tables) | set(acc_table)
        residual = collect_residual(tree, names_all, aliases, src_lines)
        detail = f"替换 {devirt.replaced} 处"
        if residual:
            detail += f"，残留 {len(residual)} 处未解析"
            rep.ok("替换", detail)
            rep.warn("残留位置：" + "、".join(str(r["line"]) for r in residual[:8]) +
                     ("…" if len(residual) > 8 else ""))
        else:
            rep.ok("替换", detail)
    except Exception as exc:
        residual = []
        rep.fail("替换", f"异常：{exc}")

    # ---------- 5. 清理 ----------
    cleaner = None
    if args.no_clean:
        rep.fail("清理", "按 --no-clean 跳过（结构原样保留）")
    else:
        try:
            local_funcs = {n.name for n in tree.body
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
            cleaner = Cleaner(env, local_funcs, aliases)
            tree = cleaner.visit(tree)
            ast.fix_missing_locations(tree)
            rep.ok("清理", f"反调试 {cleaner.removed_ad} 块 / 恒假块 {cleaner.removed_junk} 块"
                           f" / 条件折叠 {cleaner.spliced} 处")
        except Exception as exc:
            rep.fail("清理", f"异常：{exc}")

    # ---------- 6. 输出 ----------
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    code = None
    try:
        body = ast.unparse(tree)
        header = build_header(src_path, residual, rep.missing, ts)
        code = header + body + "\n"
        syntax_note = ""
        try:
            compile(code, "<devirt-out>", "exec")   # 只编译不执行，用来提前发现还原坏了
        except SyntaxError as exc:
            syntax_note = f"（语法自检失败：第 {exc.lineno} 行 {exc.msg}）"
            rep.warn("输出源码语法自检失败，请人工检查" + syntax_note)
        os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(code)
        rep.ok("输出", f"{out_path}  {len(code)} 字符 {syntax_note}".rstrip())
    except Exception as exc:
        rep.fail("输出", f"写文件失败：{exc}")
        code = ""

    # ---------- IOC ----------
    strings = set()
    for items in tables.values():
        for item in items:
            if item is None:
                continue
            try:
                strings.add(item.decode("utf-8") if isinstance(item, bytes) else str(item))
            except UnicodeDecodeError:
                strings.add(item.decode("utf-8", "replace"))
    if devirt is not None:
        strings |= devirt.strings
    analysis = analyze_strings(strings)
    iocs = collect_iocs(tree, strings, code or "")
    report = {
        "generated_at": ts,
        "source": os.path.abspath(src_path),
        "output": os.path.abspath(out_path),
        "key": None if key is None else {"name": key_name, "bits": key.bit_length(),
                                         "hex_head": format(key & ((1 << 64) - 1), "016x")},
        "decoder": sorted(dec_names or []),
        "table": {"name": table_name,
                  "count": len(tables.get(table_name, [])),
                  "tables": {k: len(v) for k, v in tables.items()},
                  "decode_failed": decode_fail,
                  "accessor": sorted(acc_table)},
        "strings_total": len(strings),
        "strings_by_keyword": analysis["by_keyword"],
        "strings_length_hist": analysis["length_hist"],
        "strings_long": analysis["long"][:200],
        "urls": iocs["urls"],
        "domains": iocs["domains"],
        "suspected_concat_urls": iocs["concat"],
        "residual": residual,
        "missing_steps": [{"step": n, "reason": r} for n, r in rep.missing],
        "stages": rep.stages,
        "clean": None if cleaner is None else {
            "antidebug_removed": cleaner.removed_ad,
            "junk_if_removed": cleaner.removed_junk,
            "collapsed": cleaner.spliced},
    }
    ioc_base = resolve_ioc_base(out_path, ioc_arg if ioc_arg is not None else args.ioc)
    try:
        write_ioc(ioc_base, report, analysis, announce=not quiet_ioc)
    except Exception as exc:
        rep.warn(f"IOC 报表写入失败：{exc}")

    # 回传结果，由 main 统一排版（单文件详细、批量一行一个）
    return {
        "src": os.path.abspath(src_path),
        "out": os.path.abspath(out_path),
        "ioc_json": os.path.abspath(ioc_base + ".json") if os.path.exists(ioc_base + ".json") else None,
        "ioc_txt": os.path.abspath(ioc_base + ".txt") if os.path.exists(ioc_base + ".txt") else None,
        "replaced": 0 if devirt is None else devirt.replaced,
        "residual": residual,
        "strings": len(strings),
        "urls": iocs["urls"],
        "domains": iocs["domains"],
        "concat": iocs["concat"],
        "missing": list(rep.missing),
        "rc": 2 if code == "" else (1 if (rep.missing or residual) else 0),
    }


def next_step(residual, concat, missing):
    """一行可执行的建议——比「分析完成」有用得多。"""
    parts = []
    if residual:
        lines = "/".join(str(r["line"]) for r in residual[:6])
        parts.append(f"残留 {len(residual)} 处未解析调用，建议手动看原样本第 {lines} 行"
                     + ("（列表见 ioc.txt）" if len(residual) > 6 else ""))
    if missing:
        parts.append("未完成步骤可手工补：" + "、".join(n for n, _ in missing))
    if not residual and not missing:
        parts.append("字符串调用已全部还原，可直接读源码")
    if concat:
        parts.append(f"另有 {len(concat)} 处疑似拼接 URL，优先确认 C2 域名")
    return "；".join(parts) + "。"


# ================================================================ 路径输入（开箱即用的关键）

def normalize_path(raw):
    r"""把用户粘贴/拖进来的字符串收拾成干净路径。

    拖拽常见脏数据：前后引号（含中文引号）、file:// 前缀、转义空格 `my\ file.py`。
    不处理的话「明明文件在，却报找不到」，是这类工具最劝退的地方。
    """
    s = (raw or "").strip()
    for q in ('"', "'", "“", "”", "‘", "’", "`"):
        if len(s) >= 2 and s.startswith(q) and s.endswith(q):
            s = s[1:-1]
            break
    s = s.strip()
    if s.startswith("file://"):
        s = s[7:]
    if "\\ " in s:                     # 终端里拖带空格路径会写成 /a\ b/c.py
        s = s.replace("\\ ", " ")
    return os.path.expanduser(s)


def looks_like_path(p):
    """粗筛：只有「确实存在」或「长得像脚本路径」的才当输入。

    为什么需要：stdin 里偶尔会混进日志/粘贴的多余文本，若无脑当路径处理，
    屏幕上会刷一屏「跳过（找不到）」，比报错还糟。
    """
    if not p:
        return False
    if os.path.exists(os.path.expanduser(p)):
        return True
    return p.endswith(".py") or os.sep in p or "/" in p or p.startswith("~")


def split_paths_line(line, strict=False):
    """一行里可能拖了多个文件（空格分隔），也可能是一个带空格的路径。

    strict=True（从管道/重定向读）时只认「确实存在」的路径：
    这种情况下没法给用户逐条纠错的机会，宁可丢弃杂音也不要刷屏。
    """
    line = (line or "").strip()
    if not line:
        return []
    whole = normalize_path(line)
    if os.path.exists(whole):           # 整行就是一个路径（含空格的情况）
        return [whole]
    if strict:                          # 非交互模式：一行只认一个真实存在的路径
        return []
    try:
        import shlex
        parts = shlex.split(line)       # 引号内的空格不会被拆开
    except Exception:
        parts = line.split()
    out = []
    for x in parts:
        p = normalize_path(x)
        if looks_like_path(p):
            out.append(p)
    return out


def ask_paths():
    """无参数时读路径：终端里提示并可反复拖入；从管道/重定向则一次读完。

    为什么保留循环：样本常常解出好几层（layer02/03/04），一次拖一个比反复启动省事。
    """
    interactive = sys.stdin.isatty()
    if interactive:
        _emit("\n把样本文件拖进来（可一次拖多个；回车开始处理，空行退出）", err=True)
        _emit("  路径: ", err=True)
    paths = []
    while True:
        line = sys.stdin.readline()
        if not line:                    # EOF
            break
        chunk = split_paths_line(line, strict=not interactive)
        if interactive:
            if not chunk:               # 直接回车 = 开始
                break
            paths.extend(chunk)
            _emit("  再加一个（回车=开始处理）: ", err=True)
            continue
        paths.extend(chunk)             # 非交互：读到 EOF 为止
    return paths


def expand_targets(raw_targets):
    """把用户给的路径展开成待处理文件列表；目录则批量展开成里面的 .py。"""
    targets, seen, skipped = [], set(), []
    for raw in raw_targets:
        p = normalize_path(raw)
        if os.path.isdir(p):
            files = sorted(os.path.join(p, f) for f in os.listdir(p)
                           if f.endswith(".py") and not f.endswith("_devirt.py"))
            if not files:
                _emit(f"  ! 目录里没有可处理的 .py：{p}", err=True)
            for f in files:
                if f not in seen:
                    seen.add(f)
                    targets.append(f)
        elif os.path.isfile(p):
            if p not in seen:
                seen.add(p)
                targets.append(p)
        else:
            skipped.append(p)
    for p in skipped[:5]:
        _emit(f"  ! 跳过（找不到）：{p}", err=True)
    if len(skipped) > 5:
        _emit(f"  ! 另有 {len(skipped) - 5} 个路径找不到，已忽略", err=True)
    return targets


# ================================================================ 结果排版

def print_results(results, quiet):
    """一次性把所有产物路径摊开，用户复制就能用。"""
    single = len(results) == 1
    _emit("")
    for r in results:
        mark = "✓" if r["rc"] == 0 else ("⚠" if r["rc"] == 1 else "✗")
        if r["rc"] == 2:
            _emit(f"  ✗ {os.path.basename(r['src'])}（未生成文件）")
        else:
            _emit(f"  {mark} {os.path.basename(r['src'])} → {r['out']}")
        if quiet:
            continue
        if single:
            _emit(f"      替换 {r['replaced']} 处 / 残留 {len(r['residual'])} 处 / "
                  f"明文 {r['strings']} 条 / URL {len(r['urls'])} 条 / 域名 {len(r['domains'])} 个")
            if r["missing"]:
                _emit("      未完成的步骤: " + "；".join(f"{n}（{why}）" for n, why in r["missing"]))
            _emit("      下一步建议: " + next_step(r["residual"], r["concat"], r["missing"]))
        else:
            _emit(f"      替换 {r['replaced']} / 残留 {len(r['residual'])} / "
                  f"URL {len(r['urls'])} / 域名 {len(r['domains'])}")

    files = []
    for r in results:
        for key in ("out", "ioc_json", "ioc_txt"):
            v = r.get(key)
            if v and os.path.exists(v) and v not in files:
                files.append(v)
    if files:
        _emit("")
        _emit("  生成的文件（可直接复制）:")
        for f in files:
            _emit("    " + f)


def main(argv=None):
    try:                                   # Windows/GBK 控制台也能显示 ✓/✗ 和中文
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.min_key_bits < 16:
        parser.error("--min-key-bits 至少 16（太小的常量基本不可能是密钥）")

    raw_targets = list(args.src or [])
    if not raw_targets:                    # 没给参数：问路径，而不是打印帮助就退出
        raw_targets = ask_paths()
    targets = expand_targets(raw_targets)
    if not targets:
        if raw_targets:                 # 给了路径但一个都没找到：明确报错，别假装成功
            _emit("没有可处理的文件（上面列出了找不到的路径）。", err=True)
            return 2
        _emit(USAGE_EXAMPLES)
        return 0

    # 批量模式下 -o / --ioc 一律当目录（不存在就建），省得用户先 mkdir
    multi = len(targets) > 1
    out_dir = None
    if args.out and multi:
        if os.path.isfile(args.out):
            _emit(f"-o 指向的是已存在的文件，批量模式需要目录：{args.out}", err=True)
            return 2
        out_dir = args.out
        os.makedirs(out_dir, exist_ok=True)
    ioc_dir = None
    if args.ioc and multi:
        ioc_dir = args.ioc
        os.makedirs(ioc_dir, exist_ok=True)

    results = []
    for src in targets:
        if out_dir:
            out = os.path.join(out_dir, os.path.basename(default_out_path(src)))
        else:
            out = args.out or default_out_path(src)
            if os.path.isdir(out) or out.endswith(("/", os.sep)):
                # -o 给的是目录：自动补 <源名>_devirt.py
                out = os.path.join(out, os.path.basename(default_out_path(src)))
        ioc_arg = args.ioc
        if multi and ioc_dir:
            stem = os.path.splitext(os.path.basename(src))[0]
            ioc_arg = os.path.join(ioc_dir, stem + "_ioc")
        elif multi:
            # 每份样本一份 IOC：<输出目录>/<源名>_ioc.json/txt，否则会互相覆盖
            stem = os.path.splitext(os.path.basename(src))[0]
            ioc_arg = os.path.join(os.path.dirname(os.path.abspath(out)) or ".", stem + "_ioc")
        try:
            results.append(run(args, src, out, ioc_arg, quiet_ioc=multi))
        except KeyboardInterrupt:
            _emit("\n已中断。", err=True)
            return 130
        except Exception as exc:    # 单个文件炸了不要拖累整批
            _emit(f"  ✗ {os.path.basename(src)}：{type(exc).__name__}: {exc}", err=True)
            results.append({"src": os.path.abspath(src), "out": os.path.abspath(out),
                            "ioc_json": None, "ioc_txt": None, "replaced": 0, "residual": [],
                            "strings": 0, "urls": [], "domains": [], "concat": [],
                            "missing": [("处理", f"{type(exc).__name__}: {exc}")], "rc": 2})

    print_results(results, args.quiet)
    if multi:
        bad = [r for r in results if r["rc"] != 0]
        if bad:
            _emit("")
            _emit(f"  注意: {len(bad)}/{len(results)} 个文件有残留或有步骤失败，详见各自 ioc.txt")
    rc = max((r["rc"] for r in results), default=0)
    return rc


if __name__ == "__main__":
    sys.exit(main())
