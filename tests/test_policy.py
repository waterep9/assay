"""策略层单元测试：Profile 规格校验、上限裁剪、静态 AST 检查。"""

from __future__ import annotations

import pytest

from assay.errors import SyntaxRejected
from assay.policy import (
    MANDATORY_BLOCKED_MODULES,
    Limits,
    ProfileSpecError,
    Submission,
    analyze_code,
    effective_blocked_modules,
    normalize_spec,
    resolve_limits,
    spec_sha256,
)


# --------------------------------------------------------------------- normalize_spec
def test_normalize_fills_all_defaults():
    spec = normalize_spec({})
    assert spec["max_timeout_ms"] == 5000
    assert spec["default_timeout_ms"] == 1000
    assert spec["max_memory_mb"] == 256
    assert spec["default_memory_mb"] == 128
    assert spec["max_output_bytes"] == 65536
    assert spec["default_output_bytes"] == 16384
    assert spec["max_artifacts"] == 8
    assert spec["max_artifact_bytes"] == 1048576
    assert spec["max_attempts"] == 2
    assert spec["extra_blocked_modules"] == []
    assert spec["network"] is False


def test_normalize_rejects_unknown_field():
    with pytest.raises(ProfileSpecError) as ei:
        normalize_spec({"max_timeout_ms": 1000, "allow_network": True})
    assert any("allow_network" in d for d in ei.value.details)


def test_normalize_rejects_non_dict():
    for bad in ([], "x", None, 3):
        with pytest.raises(ProfileSpecError):
            normalize_spec(bad)


def test_normalize_rejects_bool_as_int():
    with pytest.raises(ProfileSpecError) as ei:
        normalize_spec({"max_timeout_ms": True})
    assert any("max_timeout_ms" in d for d in ei.value.details)


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_timeout_ms", 99),
        ("max_timeout_ms", 60001),
        ("max_memory_mb", 31),
        ("max_memory_mb", 2049),
        ("max_output_bytes", 1023),
        ("max_output_bytes", 1048577),
        ("max_artifacts", 0),
        ("max_artifacts", 65),
        ("max_artifact_bytes", 1023),
        ("max_artifact_bytes", 16777217),
        ("max_attempts", 0),
        ("max_attempts", 6),
    ],
)
def test_normalize_bounds(field, value):
    with pytest.raises(ProfileSpecError) as ei:
        normalize_spec({field: value})
    assert any(field in d for d in ei.value.details)


def test_normalize_rejects_default_over_max():
    with pytest.raises(ProfileSpecError) as ei:
        normalize_spec({"max_timeout_ms": 100, "default_timeout_ms": 500})
    assert any("default_timeout_ms" in d for d in ei.value.details)

    with pytest.raises(ProfileSpecError) as ei2:
        normalize_spec({"max_memory_mb": 64, "default_memory_mb": 128})
    assert any("default_memory_mb" in d for d in ei2.value.details)

    with pytest.raises(ProfileSpecError) as ei3:
        normalize_spec({"max_output_bytes": 1024, "default_output_bytes": 2048})
    assert any("default_output_bytes" in d for d in ei3.value.details)


def test_normalize_rejects_default_below_min():
    with pytest.raises(ProfileSpecError):
        normalize_spec({"default_timeout_ms": 5})
    with pytest.raises(ProfileSpecError):
        normalize_spec({"default_memory_mb": 16})
    with pytest.raises(ProfileSpecError):
        normalize_spec({"default_output_bytes": 32})


def test_normalize_network_true_rejected():
    with pytest.raises(ProfileSpecError) as ei:
        normalize_spec({"network": True})
    assert any("network" in d for d in ei.value.details)
    with pytest.raises(ProfileSpecError):
        normalize_spec({"network": "false"})


def test_normalize_extra_blocked_modules_cleanup():
    spec = normalize_spec({"extra_blocked_modules": ["zzz", "aaa", "zzz", "mod_1"]})
    assert spec["extra_blocked_modules"] == ["aaa", "mod_1", "zzz"]


@pytest.mark.parametrize("bad", [["1abc"], ["a-b"], [""], [123], "socket", ["a" * 10 + "-x"]])
def test_normalize_extra_blocked_modules_invalid(bad):
    with pytest.raises(ProfileSpecError):
        normalize_spec({"extra_blocked_modules": bad})


def test_normalize_extra_blocked_modules_too_many():
    with pytest.raises(ProfileSpecError):
        normalize_spec({"extra_blocked_modules": [f"m{i}" for i in range(65)]})


def test_spec_sha256_is_order_independent_and_stable():
    a = normalize_spec({"max_timeout_ms": 2000, "extra_blocked_modules": ["x", "y"]})
    b = normalize_spec({"extra_blocked_modules": ["y", "x"], "max_timeout_ms": 2000})
    assert spec_sha256(a) == spec_sha256(b)
    assert len(spec_sha256(a)) == 64


def test_effective_blocked_merges_mandatory_and_extra():
    spec = normalize_spec({"extra_blocked_modules": ["foo"]})
    blocked = effective_blocked_modules(spec)
    assert "foo" in blocked
    for mod in ("socket", "subprocess", "ctypes", "multiprocessing"):
        assert mod in blocked
    assert set(MANDATORY_BLOCKED_MODULES).issubset(set(blocked))


# --------------------------------------------------------------------- resolve_limits
def test_resolve_limits_uses_defaults():
    spec = normalize_spec({"max_timeout_ms": 3000, "default_timeout_ms": 800, "max_memory_mb": 128, "default_memory_mb": 48,
                           "max_output_bytes": 4096, "default_output_bytes": 1024, "max_artifacts": 2, "max_artifact_bytes": 4096})
    lim = resolve_limits(spec, Submission(profile="strict", code="print(1)"))
    assert lim == Limits(timeout_ms=800, memory_mb=48, max_output_bytes=1024, max_artifacts=2, max_artifact_bytes=4096, max_attempts=2)


def test_resolve_limits_clamps_overrides():
    spec = normalize_spec({})
    sub = Submission(
        profile="strict", code="x", timeout_ms=999999, memory_mb=99999,
        max_output_bytes=9999999, max_artifacts=999, max_artifact_bytes=99999999,
    )
    lim = resolve_limits(spec, sub)
    assert lim.timeout_ms == 5000
    assert lim.memory_mb == 256
    assert lim.max_output_bytes == 65536
    assert lim.max_artifacts == 8
    assert lim.max_artifact_bytes == 1048576


def test_resolve_limits_clamps_below_minimums():
    spec = normalize_spec({})
    lim = resolve_limits(spec, Submission(profile="strict", code="x", timeout_ms=1, memory_mb=1, max_output_bytes=1, max_artifacts=1, max_artifact_bytes=1))
    assert lim.timeout_ms == 10
    assert lim.memory_mb == 32
    assert lim.max_output_bytes == 64
    assert lim.max_artifacts == 1
    assert lim.max_artifact_bytes == 1024


def test_resolve_limits_override_inside_range():
    spec = normalize_spec({})
    lim = resolve_limits(spec, Submission(profile="strict", code="x", timeout_ms=2500, memory_mb=200, max_output_bytes=2048, max_artifacts=3, max_artifact_bytes=2048))
    assert (lim.timeout_ms, lim.memory_mb, lim.max_output_bytes, lim.max_artifacts, lim.max_artifact_bytes) == (2500, 200, 2048, 3, 2048)


# --------------------------------------------------------------------- analyze_code
def _rules(code: str, blocked=None):
    return [f["rule"] for f in analyze_code(code, blocked or [])]


def test_analyze_valid_code_no_findings():
    code = (
        "import json, math\n"
        "from statistics import mean\n"
        "from __future__ import annotations\n"
        "def fib(n):\n"
        "    a, b = 0, 1\n"
        "    for _ in range(n):\n"
        "        a, b = b, a + b\n"
        "    return a\n"
        "print(json.dumps({'v': fib(10), 'm': mean([1, 2, 3]), 's': math.sqrt(4)}))\n"
        "arr = [x * x for x in range(5) if x % 2 == 0]\n"
        "print(f'{arr=}')\n"
    )
    assert analyze_code(code, []) == []


def test_analyze_syntax_error_raises_with_position():
    with pytest.raises(SyntaxRejected) as ei:
        analyze_code("x = 1\nif True\n    pass\n", [])
    err = ei.value
    assert err.status == 422
    assert err.extra["line"] == 2
    assert "语法错误" in err.message


@pytest.mark.parametrize("code", ["import socket", "from socket import socket", "import http.client", "import subprocess as sp", "from multiprocessing import Process", "import ctypes"])
def test_analyze_blocked_imports(code):
    rules = _rules(code)
    assert "blocked_import" in rules


def test_analyze_module_root_is_check_for_submodules():
    findings = analyze_code("import urllib.request\n", [])
    assert findings[0]["rule"] == "blocked_import"
    assert "urllib.request" in findings[0]["message"]


@pytest.mark.parametrize("code", ["import requests", "import fastapi", "from numpy import array", "import assay"])
def test_analyze_non_stdlib_imports(code):
    assert "non_stdlib_import" in _rules(code)


def test_analyze_relative_import():
    assert "relative_import" in _rules("from . import x\n")


def test_analyze_profile_extra_blocked():
    assert analyze_code("import random\n", []) == []
    rules = _rules("import random\n", ["random"])
    assert rules == ["blocked_import"]


@pytest.mark.parametrize("code", [
    "eval('1+1')", "exec('x=1')", "compile('1', 'x', 'eval')", "__import__('os')", "breakpoint()",
])
def test_analyze_blocked_calls(code):
    assert "blocked_call" in _rules(code)


@pytest.mark.parametrize("code", [
    "import os\nos.system('echo hi')",
    "import os\nos.popen('ls')",
    "import os\nos.fork()",
    "import os\nos._exit(0)",
    "import os\nos.execv('/bin/sh', ['sh'])",
    "import os\nos.spawnl(os.P_WAIT, 'x')",
    "import os\nos.kill(1, 9)",
    "x = object()\nx.popen('ls')",
])
def test_analyze_dangerous_calls(code):
    assert "dangerous_call" in _rules(code)


@pytest.mark.parametrize("code", [
    "x = ().__class__",
    "x = (1).__class__.__base__.__subclasses__()",
    "def f():\n    return f.__globals__",
    "import sys\nx = sys._getframe()",
    "getattr((), '__class__')",
    "hasattr(1, '__class__')",
    "setattr(object(), '__class__', 1)",
    "x = (lambda: 0).__code__",
])
def test_analyze_dunder_and_frame_access(code):
    assert "dunder_access" in _rules(code)


def test_analyze_dynamic_getattr_rejected():
    assert "dynamic_attribute_access" in _rules("name = 'x'\ngetattr(obj, name)")
    assert "dynamic_attribute_access" in _rules("getattr(obj, 'ab' + 'c')")
    assert _rules("getattr(obj, 'real')") == []
    assert _rules("getattr(obj, 'real', None)") == []


@pytest.mark.parametrize("code", [
    "x = __builtins__", "x = __loader__", "x = __spec__", "x = __package__",
])
def test_analyze_forbidden_names(code):
    assert "forbidden_name" in _rules(code)


def test_analyze_module_name_is_allowed():
    assert _rules("if __name__ == '__main__':\n    print('hi')\n") == []


def test_analyze_class_and_methods_allowed():
    code = (
        "class Point:\n"
        "    def __init__(self, x):\n"
        "        self.x = x\n"
        "    def double(self):\n"
        "        return self.x * 2\n"
        "p = Point(3)\n"
        "print(p.double())\n"
    )
    assert analyze_code(code, []) == []


def test_analyze_findings_sorted_and_capped():
    code = "\n".join("eval('1')" for _ in range(80))
    findings = analyze_code(code, [])
    assert len(findings) == 50
    lines = [f["line"] for f in findings]
    assert lines == sorted(lines)
    assert findings[0]["line"] == 1
    assert findings[0]["column"] == 0


def test_analyze_reports_multiple_rules():
    findings = analyze_code("import socket\neval('1')\n", [])
    rules = {f["rule"] for f in findings}
    assert rules == {"blocked_import", "blocked_call"}
    assert findings[0]["line"] == 1 and findings[1]["line"] == 2


def test_analyze_dangerous_attr_exact_names():
    assert "dunder_access" in _rules("attempt = ().gi_frame")
    assert "dunder_access" in _rules("x = type.mro")
