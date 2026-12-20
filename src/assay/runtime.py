"""本地隔离执行器：拉起隔离子进程、看门狗（超时/内存/产物/取消/租约心跳）、
读取受限输出、收集产物并给出确定性判定。

边界说明：这是「进程内纵深防御」而非内核级沙箱；生产部署应把 worker 放进受限容器
（rootless、只读根文件系统、seccomp/AppArmor 或 gVisor），并关闭 worker 容器的出网。
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .policy import Limits

EXIT_POLICY = 86
EXIT_MEMORY = 87


class ExecutorError(RuntimeError):
    pass


@dataclass
class ArtifactData:
    name: str
    data: bytes
    sha256: str
    content_type: str


@dataclass
class RunOutcome:
    status: str
    verdict_reason: str
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    duration_ms: float = 0.0
    peak_memory_bytes: int | None = None
    violations: list[dict] = field(default_factory=list)
    artifacts: list[ArtifactData] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 峰值内存采样：Windows 用 GetProcessMemoryInfo，POSIX 读 /proc/<pid>/status
# ---------------------------------------------------------------------------

_WIN = os.name == "nt"

if _WIN:  # pragma: no cover - 平台分支
    import ctypes
    from ctypes import wintypes

    class _PMC(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _OpenProcess = _kernel32.OpenProcess
    _OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _OpenProcess.restype = wintypes.HANDLE
    _CloseHandle = _kernel32.CloseHandle
    _CloseHandle.argtypes = [wintypes.HANDLE]
    _CloseHandle.restype = wintypes.BOOL
    _GetProcessMemoryInfo = getattr(_psapi, "GetProcessMemoryInfo", None)
    if _GetProcessMemoryInfo is None:  # pragma: no cover
        _GetProcessMemoryInfo = _kernel32.K32GetProcessMemoryInfo
    _GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
    _GetProcessMemoryInfo.restype = wintypes.BOOL


def sample_peak_memory(pid: int) -> int | None:
    if _WIN:  # pragma: no cover - 平台分支
        handle = _OpenProcess(0x0400 | 0x0010, False, int(pid))
        if not handle:
            return None
        try:
            counters = _PMC()
            counters.cb = ctypes.sizeof(_PMC)
            if not _GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return None
            return int(counters.PeakWorkingSetSize)
        finally:
            _CloseHandle(handle)
    try:
        peak = None
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        value = int(parts[1]) * 1024
                        peak = value if peak is None else max(peak, value)
        return peak
    except OSError:
        return None


def safe_relative_path(name: str) -> str | None:
    """校验用户提供的相对路径，拒绝绝对路径、盘符、.. 与反斜杠。"""
    if not name or len(name) > 128:
        return None
    if "\\" in name or ":" in name or name.startswith("/") or "\x00" in name:
        return None
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    if any(ord(ch) < 32 for ch in name):
        return None
    return "/".join(parts)


class LocalExecutor:
    def __init__(
        self,
        work_root: Path,
        *,
        heartbeat_interval_s: float = 0.15,
        keep_workdirs: bool = False,
    ) -> None:
        # 子进程 cwd 会切到工作目录，因此这里必须把路径解析成绝对路径，
        # 否则默认相对数据目录（data/）会让 bootstrap/spec 等路径在子进程里二次拼接。
        self.work_root = Path(work_root).resolve()
        self.work_root.mkdir(parents=True, exist_ok=True)
        self.heartbeat_interval_s = heartbeat_interval_s
        self.keep_workdirs = keep_workdirs
        self._bootstrap_src = Path(__file__).with_name("bootstrap.py").resolve()

    # -- 目录准备 ---------------------------------------------------------
    def _prepare(self, job_id: str, code: str, stdin: str, argv: list[str], inputs: list[dict], limits: Limits, blocked_modules: list[str]):
        run_dir = self.work_root / f"{job_id}-{uuid.uuid4().hex[:8]}"
        workdir = run_dir / "work"
        out_dir = workdir / "out"
        tmp_dir = workdir / "tmp"
        inputs_dir = workdir / "inputs"
        for path in (run_dir, workdir, out_dir, tmp_dir, inputs_dir):
            path.mkdir(parents=True, exist_ok=True)

        for item in inputs:
            rel = safe_relative_path(str(item.get("name", "")))
            if rel is None:
                raise ExecutorError("invalid_input_path")
            target = inputs_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(str(item.get("content", "")).encode("utf-8"))

        bootstrap_dst = run_dir / "bootstrap.py"
        shutil.copyfile(self._bootstrap_src, bootstrap_dst)
        spec_path = run_dir / "spec.json"
        result_path = run_dir / "result.json"
        violation_path = run_dir / "violations.jsonl"
        spec = {
            "code": code,
            "stdin": stdin,
            "argv": list(argv),
            "workdir": str(workdir.resolve()),
            "limits": {
                "timeout_ms": limits.timeout_ms,
                "memory_mb": limits.memory_mb,
                "max_output_bytes": limits.max_output_bytes,
                "max_artifacts": limits.max_artifacts,
                "max_artifact_bytes": limits.max_artifact_bytes,
            },
            "blocked_modules": list(blocked_modules),
            "result_path": str(result_path.resolve()),
            "violation_path": str(violation_path.resolve()),
        }
        spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
        return run_dir, workdir, out_dir, tmp_dir, bootstrap_dst, spec_path, result_path, violation_path

    # -- 进程控制 ---------------------------------------------------------
    @staticmethod
    def _kill_tree(proc: subprocess.Popen) -> None:
        if proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                # 子进程在运行用户代码前已装上审计钩子（禁止创建子进程），直接终止根进程即可，
                # 比 taskkill /T 快一个数量级；若仍存活再退回 taskkill 清理潜在进程树。
                try:
                    proc.kill()
                except Exception:
                    pass
                time.sleep(0.02)
                if proc.poll() is None:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=False,
                    )
            else:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass

    @staticmethod
    def _dir_stats(directory: Path) -> tuple[int, int, bool]:
        """(文件数, 总字节, 是否含符号链接或特殊文件)"""
        count = 0
        total = 0
        invalid = False
        try:
            for root, dirs, files in os.walk(directory, followlinks=False):
                for d in dirs:
                    if os.path.islink(os.path.join(root, d)):
                        invalid = True
                for f in files:
                    full = os.path.join(root, f)
                    if os.path.islink(full) or not os.path.isfile(full):
                        invalid = True
                        continue
                    try:
                        total += os.path.getsize(full)
                    except OSError:
                        return count, total, True
                    count += 1
        except OSError:
            return count, total, True
        return count, total, invalid

    def _collect_artifacts(self, out_dir: Path, limits: Limits) -> tuple[list[ArtifactData], str | None]:
        artifacts: list[ArtifactData] = []
        seen = 0
        for root, dirs, files in os.walk(out_dir, followlinks=False):
            for d in dirs:
                if os.path.islink(os.path.join(root, d)):
                    return [], "artifact_symlink"
            for f in sorted(files):
                full = os.path.join(root, f)
                if os.path.islink(full) or not os.path.isfile(full):
                    return [], "artifact_invalid"
                seen += 1
                if seen > limits.max_artifacts:
                    return [], "too_many_artifacts"
                try:
                    size = os.path.getsize(full)
                except OSError:
                    return [], "artifact_invalid"
                if size > limits.max_artifact_bytes:
                    return [], "artifact_too_large"
                rel = os.path.relpath(full, out_dir).replace(os.sep, "/")
                if safe_relative_path(rel) is None:
                    return [], "artifact_invalid"
                try:
                    data = Path(full).read_bytes()
                except OSError:
                    return [], "artifact_invalid"
                digest = hashlib.sha256(data).hexdigest()
                ctype = mimetypes.guess_type(rel)[0] or "application/octet-stream"
                artifacts.append(ArtifactData(name=rel, data=data, sha256=digest, content_type=ctype))
        artifacts.sort(key=lambda a: a.name)
        return artifacts, None

    # -- 主流程 -----------------------------------------------------------
    def execute(
        self,
        job_id: str,
        code: str,
        stdin: str,
        argv: list[str],
        inputs: list[dict],
        limits: Limits,
        blocked_modules: list[str],
        on_tick: Callable[[], str] | None = None,
    ) -> RunOutcome:
        prepared = self._prepare(job_id, code, stdin, argv, inputs, limits, blocked_modules)
        run_dir, workdir, out_dir, tmp_dir, bootstrap, spec_path, result_path, violation_path = prepared
        try:
            return self._run_prepared(
                job_id,
                workdir,
                out_dir,
                bootstrap,
                spec_path,
                result_path,
                violation_path,
                limits,
                on_tick,
            )
        finally:
            if not self.keep_workdirs:
                for _ in range(2):
                    try:
                        shutil.rmtree(run_dir, ignore_errors=True)
                    except (Exception, SystemExit):
                        # 清理工作目录失败绝不能终止 worker（例如受限环境拒绝批量删除）
                        pass
                    if not run_dir.exists():
                        break
                    time.sleep(0.05)

    def _run_prepared(
        self,
        job_id: str,
        workdir: Path,
        out_dir: Path,
        bootstrap: Path,
        spec_path: Path,
        result_path: Path,
        violation_path: Path,
        limits: Limits,
        on_tick: Callable[[], str] | None,
    ) -> RunOutcome:
        env = {
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "WINDIR": os.environ.get("WINDIR", ""),
            "PATH": os.environ.get("PATH", ""),
            "TEMP": str(workdir / "tmp"),
            "TMP": str(workdir / "tmp"),
            "HOME": str(workdir),
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1",
        }
        popen_kwargs: dict = dict(
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(workdir),
            env=env,
        )
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(
                subprocess, "CREATE_NO_WINDOW", 0
            )
        else:
            popen_kwargs["start_new_session"] = True

        # 优先使用基础解释器：venv 的 python.exe 在 Windows 上是启动器（会再拉起一个真实
        # 子进程），直接读它的内存/终止它会拿错 PID 并留下孤儿；沙箱只需要标准库，无需 venv。
        python_exe = getattr(sys, "_base_executable", None) or sys.executable
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                [python_exe, "-I", "-S", "-B", str(bootstrap), str(spec_path)],
                **popen_kwargs,
            )
        except OSError as exc:
            raise ExecutorError(f"spawn_failed: {exc}") from exc

        cap = int(limits.max_output_bytes)
        buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        totals: dict[str, int] = {"stdout": 0, "stderr": 0}
        truncated: dict[str, bool] = {"stdout": False, "stderr": False}
        buf_lock = threading.Lock()
        kill_lock = threading.Lock()
        reason_lock = threading.Lock()
        kill_reason: list[str | None] = [None]

        def trigger(reason: str) -> None:
            with reason_lock:
                if kill_reason[0] is None:
                    kill_reason[0] = reason
            with kill_lock:
                self._kill_tree(proc)

        def reader(stream, key: str) -> None:
            fd = stream.fileno()
            while True:
                try:
                    chunk = os.read(fd, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                hit_cap = False
                with buf_lock:
                    old = totals[key]
                    new = old + len(chunk)
                    totals[key] = new
                    if old < cap:
                        buffers[key].extend(chunk[: cap - old])
                    if new > cap and not truncated[key]:
                        truncated[key] = True
                        hit_cap = True
                if hit_cap:
                    trigger("output_exceeded")

        t_out = threading.Thread(target=reader, args=(proc.stdout, "stdout"), daemon=True, name=f"assay-out-{job_id}")
        t_err = threading.Thread(target=reader, args=(proc.stderr, "stderr"), daemon=True, name=f"assay-err-{job_id}")
        t_out.start()
        t_err.start()

        mem_limit_bytes = int(limits.memory_mb) * 1024 * 1024
        peak_mem: int | None = None
        timeout_s = limits.timeout_ms / 1000.0
        last_tick = start
        next_mem = start
        next_fs = start
        killed_at: float | None = None

        try:
            while True:
                rc = proc.poll()
                if rc is not None:
                    break
                now = time.monotonic()
                elapsed = now - start
                if elapsed > timeout_s:
                    trigger("timeout")
                if killed_at is None and kill_reason[0] is not None:
                    killed_at = now
                if killed_at is not None and now - killed_at > 4.0:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                if now >= next_mem:
                    sample = sample_peak_memory(proc.pid)
                    if sample is not None:
                        if peak_mem is None or sample > peak_mem:
                            peak_mem = sample
                        if sample > mem_limit_bytes:
                            trigger("memory_exceeded")
                    next_mem = now + 0.02
                if now - last_tick >= self.heartbeat_interval_s:
                    last_tick = now
                    if on_tick is not None:
                        try:
                            state = on_tick()
                        except Exception:
                            state = "ok"
                        if state == "cancel":
                            trigger("canceled")
                        elif state == "lease_lost":
                            trigger("lease_lost")
                    # 产物目录体积/数量看门狗（防止写爆磁盘）
                    if now >= next_fs:
                        next_fs = now + 0.15
                        if not out_dir.exists() or out_dir.is_symlink():
                            trigger("artifact_limit")
                        else:
                            count, total, invalid = self._dir_stats(out_dir)
                            if (
                                invalid
                                or count > limits.max_artifacts
                                or total > limits.max_artifacts * limits.max_artifact_bytes
                            ):
                                trigger("artifact_limit")
                time.sleep(0.01)

            duration_ms = (time.monotonic() - start) * 1000.0
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
            rc = proc.returncode
        finally:
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
            if proc.poll() is None:
                with kill_lock:
                    self._kill_tree(proc)
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
                rc = proc.returncode

        with buf_lock:
            stdout_bytes = bytes(buffers["stdout"])
            stderr_bytes = bytes(buffers["stderr"])
            out_trunc = truncated["stdout"]
            err_trunc = truncated["stderr"]
        stdout = stdout_bytes.decode("utf-8", errors="replace")
        stderr = stderr_bytes.decode("utf-8", errors="replace")

        violations: list[dict] = []
        if violation_path.exists():
            for line in violation_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        violations.append(item)
                except ValueError:
                    continue
        envelope = None
        if result_path.exists():
            try:
                envelope = json.loads(result_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                envelope = None

        with reason_lock:
            reason = kill_reason[0]

        status: str
        verdict_reason: str
        if reason == "canceled":
            status, verdict_reason = "canceled", "canceled"
        elif violations:
            status = "policy_violation"
            verdict_reason = "policy:" + str(violations[0].get("rule", "violation"))
        elif reason == "timeout":
            status, verdict_reason = "timeout", "timeout"
        elif reason == "memory_exceeded" or (envelope and envelope.get("memory_exceeded")) or rc == EXIT_MEMORY:
            status, verdict_reason = "memory_exceeded", "memory_limit"
        elif reason == "output_exceeded":
            status, verdict_reason = "output_exceeded", "output_limit"
        elif reason == "artifact_limit":
            status, verdict_reason = "artifact_limit_exceeded", "artifact_limit"
        elif reason == "lease_lost":
            status, verdict_reason = "internal_error", "lease_lost"
        elif rc == EXIT_POLICY or (envelope and envelope.get("tripped")):
            status, verdict_reason = "policy_violation", "policy:runtime"
        elif rc == 0:
            status, verdict_reason = "succeeded", "ok"
        else:
            status = "failed"
            verdict_reason = "nonzero_exit" if envelope is not None else "process_crashed"

        artifacts: list[ArtifactData] = []
        if status in ("succeeded", "failed"):
            artifacts, err = self._collect_artifacts(out_dir, limits)
            if err is not None:
                status, verdict_reason, artifacts = "artifact_limit_exceeded", err, []

        return RunOutcome(
            status=status,
            verdict_reason=verdict_reason,
            exit_code=rc,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=out_trunc,
            stderr_truncated=err_trunc,
            duration_ms=round(duration_ms, 3),
            peak_memory_bytes=peak_mem,
            violations=violations,
            artifacts=artifacts,
        )
