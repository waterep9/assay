"""沙箱策略：Profile 规格校验、资源上限裁剪、静态 AST 检查。

安全模型是「静态白名单 + 运行时审计钩子」的双层纵深防御，不是内核级隔离：
- 静态层在受理时拒绝非标准库导入、危险模块、危险调用、双下划线属性与动态属性访问；
- 运行时层在隔离子进程中通过 ``sys.addaudithook`` 拦截越界读写、网络、子进程与动态 import；
- 生产部署应把 worker 放进无特权容器，并配合 seccomp/AppArmor/gVisor 收窄系统调用面。
"""

from __future__ import annotations

import ast
import hashlib
import json
import sys
from dataclasses import dataclass
from typing import Any

from .errors import SyntaxRejected

# 大小护栏（与 Profile 无关的硬上限）
MAX_CODE_BYTES = 131072
MAX_STDIN_BYTES = 65536
MAX_INPUT_FILES = 16
MAX_INPUT_BYTES = 262144
MAX_ARGS = 32
MAX_ARG_LEN = 256

MANDATORY_BLOCKED_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "subprocess",
        "multiprocessing",
        "ctypes",
        "_ctypes",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "webbrowser",
        "pty",
        "tty",
        "termios",
        "fcntl",
        "importlib",
        "runpy",
        "code",
        "codeop",
        "pdb",
        "bdb",
        "ensurepip",
        "venv",
        "pip",
        "nt",
        "posix",
        "_winapi",
        "winreg",
        "msvcrt",
    }
)

BLOCKED_CALL_NAMES = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})

DANGEROUS_CALL_ATTRS = frozenset(
    {
        "system",
        "popen",
        "execv",
        "execve",
        "execl",
        "execlp",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "fork",
        "forkpty",
        "kill",
        "killpg",
        "startfile",
        "_exit",
    }
)

FORBIDDEN_ATTRS_EXACT = frozenset(
    {
        "_exit",
        "_getframe",
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_back",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "tb_frame",
        "mro",
    }
)

FORBIDDEN_NAMES = frozenset({"__builtins__", "__loader__", "__spec__", "__package__"})

SPEC_DEFAULTS: dict[str, Any] = {
    "max_timeout_ms": 5000,
    "default_timeout_ms": 1000,
    "max_memory_mb": 256,
    "default_memory_mb": 128,
    "max_output_bytes": 65536,
    "default_output_bytes": 16384,
    "max_artifacts": 8,
    "max_artifact_bytes": 1048576,
    "max_attempts": 2,
    "extra_blocked_modules": [],
    "network": False,
}

# (最小值, 最大值) 对 max_* 字段的校验
_INT_BOUNDS = {
    "max_timeout_ms": (100, 60000),
    "max_memory_mb": (32, 2048),
    "max_output_bytes": (1024, 1048576),
    "max_artifacts": (1, 64),
    "max_artifact_bytes": (1024, 16777216),
    "max_attempts": (1, 5),
}


class ProfileSpecError(ValueError):
    def __init__(self, details: list[str]) -> None:
        super().__init__("; ".join(details))
        self.details = details


@dataclass(frozen=True)
class Limits:
    timeout_ms: int
    memory_mb: int
    max_output_bytes: int
    max_artifacts: int
    max_artifact_bytes: int
    max_attempts: int


@dataclass(frozen=True)
class Submission:
    profile: str
    code: str
    stdin: str = ""
    args: tuple[str, ...] = ()
    files: tuple[dict[str, str], ...] = ()
    timeout_ms: int | None = None
    memory_mb: int | None = None
    max_output_bytes: int | None = None
    max_artifacts: int | None = None
    max_artifact_bytes: int | None = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def normalize_spec(raw: Any) -> dict[str, Any]:
    """校验并规范化 Profile 规格，fail-closed：未知字段直接拒绝。"""
    if not isinstance(raw, dict):
        raise ProfileSpecError(["spec 必须是 JSON 对象"])
    errors: list[str] = []
    unknown = sorted(set(raw) - set(SPEC_DEFAULTS))
    if unknown:
        errors.append(f"未知字段: {', '.join(unknown)}")
    merged: dict[str, Any] = dict(SPEC_DEFAULTS)
    for key in SPEC_DEFAULTS:
        if key in raw:
            merged[key] = raw[key]

    for key, (lo, hi) in _INT_BOUNDS.items():
        val = merged[key]
        if not _is_int(val) or not (lo <= val <= hi):
            errors.append(f"{key} 必须是 {lo}..{hi} 的整数")

    if _is_int(merged["max_timeout_ms"]):
        default_t = merged["default_timeout_ms"]
        if not _is_int(default_t) or not (10 <= default_t <= merged["max_timeout_ms"]):
            errors.append("default_timeout_ms 必须是 10..max_timeout_ms 的整数")
    if _is_int(merged["max_memory_mb"]):
        default_m = merged["default_memory_mb"]
        if not _is_int(default_m) or not (32 <= default_m <= merged["max_memory_mb"]):
            errors.append("default_memory_mb 必须是 32..max_memory_mb 的整数")
    if _is_int(merged["max_output_bytes"]):
        default_o = merged["default_output_bytes"]
        if not _is_int(default_o) or not (64 <= default_o <= merged["max_output_bytes"]):
            errors.append("default_output_bytes 必须是 64..max_output_bytes 的整数")

    net = merged["network"]
    if not isinstance(net, bool):
        errors.append("network 必须是布尔值")
    elif net:
        errors.append("network=true 不支持：本平台默认且仅支持无外网执行")

    extra = merged["extra_blocked_modules"]
    if not isinstance(extra, list) or any(not isinstance(m, str) for m in extra):
        errors.append("extra_blocked_modules 必须是字符串数组")
    else:
        cleaned: list[str] = []
        for m in extra:
            if not m or not m.replace("_", "a").isalnum() or not m[0].isalpha() and m[0] != "_":
                errors.append(f"非法模块名: {m!r}")
            elif m not in cleaned:
                cleaned.append(m)
        if len(cleaned) > 64:
            errors.append("extra_blocked_modules 最多 64 项")
        merged["extra_blocked_modules"] = sorted(cleaned)

    if errors:
        raise ProfileSpecError(errors)

    # 规范化输出（固定键序）
    return {key: merged[key] for key in SPEC_DEFAULTS}


def spec_sha256(spec: dict[str, Any]) -> str:
    canonical = json.dumps(spec, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def effective_blocked_modules(spec: dict[str, Any]) -> list[str]:
    extra = spec.get("extra_blocked_modules") or []
    return sorted(set(MANDATORY_BLOCKED_MODULES) | set(extra))


def resolve_limits(spec: dict[str, Any], sub: Submission) -> Limits:
    """把提交里的覆盖值裁剪到 Profile 上限之内（不是拒绝，而是钳制并记录生效值）。"""

    def clamp(value: int | None, default: int, lo: int, hi: int) -> int:
        if value is None:
            return default
        return max(lo, min(hi, int(value)))

    return Limits(
        timeout_ms=clamp(sub.timeout_ms, spec["default_timeout_ms"], 10, spec["max_timeout_ms"]),
        memory_mb=clamp(sub.memory_mb, spec["default_memory_mb"], 32, spec["max_memory_mb"]),
        max_output_bytes=clamp(sub.max_output_bytes, spec["default_output_bytes"], 64, spec["max_output_bytes"]),
        max_artifacts=clamp(sub.max_artifacts, min(4, spec["max_artifacts"]), 1, spec["max_artifacts"]),
        max_artifact_bytes=clamp(sub.max_artifact_bytes, spec["max_artifact_bytes"], 1024, spec["max_artifact_bytes"]),
        max_attempts=int(spec["max_attempts"]),
    )


def _is_dunder(name: str) -> bool:
    return len(name) >= 4 and name.startswith("__") and name.endswith("__")


def _dangerous_attr(name: str) -> bool:
    return _is_dunder(name) or name in FORBIDDEN_ATTRS_EXACT


class _StaticAnalysis(ast.NodeVisitor):
    def __init__(self, blocked: set[str]) -> None:
        self.blocked = blocked
        self.findings: list[dict[str, Any]] = []

    def _add(self, rule: str, message: str, node: ast.AST) -> None:
        self.findings.append(
            {
                "rule": rule,
                "message": message,
                "line": getattr(node, "lineno", 0) or 0,
                "column": getattr(node, "col_offset", 0) or 0,
            }
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module(alias.name, node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level and node.level > 0:
            self._add("relative_import", "禁止相对导入", node)
        elif node.module:
            self._check_module(node.module, node)
        self.generic_visit(node)

    def _check_module(self, module: str, node: ast.AST) -> None:
        root = module.split(".")[0]
        if root in self.blocked:
            self._add("blocked_import", f"禁止导入模块 {module}", node)
        elif root not in sys.stdlib_module_names:
            self._add("non_stdlib_import", f"仅允许 Python 标准库，禁止导入 {module}", node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in FORBIDDEN_NAMES:
            self._add("forbidden_name", f"禁止访问名称 {node.id}", node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if _dangerous_attr(node.attr):
            self._add("dunder_access", f"禁止访问危险属性 {node.attr}", node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in BLOCKED_CALL_NAMES:
                self._add("blocked_call", f"禁止调用 {func.id}()", node)
            elif func.id in {"getattr", "setattr", "delattr", "hasattr"} and len(node.args) >= 2:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                    if _dangerous_attr(attr_arg.value):
                        self._add("dunder_access", f"禁止通过 {func.id} 访问危险属性 {attr_arg.value}", node)
                else:
                    self._add("dynamic_attribute_access", f"禁止 {func.id} 使用动态属性名", node)
        elif isinstance(func, ast.Attribute):
            if func.attr in DANGEROUS_CALL_ATTRS:
                self._add("dangerous_call", f"禁止调用危险方法 {func.attr}()", node)
        self.generic_visit(node)


def analyze_code(code: str, blocked_modules: list[str] | set[str]) -> list[dict[str, Any]]:
    """语法解析 + 静态策略检查。语法错误抛 SyntaxRejected；返回排序后的 findings。"""
    try:
        tree = ast.parse(code, filename="<submission>", mode="exec")
    except SyntaxError as exc:
        raise SyntaxRejected(
            f"语法错误：{exc.msg}",
            extra={"line": exc.lineno or 0, "column": exc.offset or 0},
        ) from None
    blocked = set(blocked_modules) | set(MANDATORY_BLOCKED_MODULES)
    visitor = _StaticAnalysis(blocked)
    visitor.visit(tree)
    findings = sorted(visitor.findings, key=lambda f: (f["line"], f["column"], f["rule"]))
    return findings[:50]
