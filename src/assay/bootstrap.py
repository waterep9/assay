"""隔离子进程引导脚本（仅依赖标准库，由父进程以 ``python -I -S -B bootstrap.py spec.json`` 启动）。

职责：
1. 在安装审计钩子之前读取 spec、编译用户代码、创建 out/tmp 目录；
2. 安装 ``sys.addaudithook`` 运行时防护：写文件只允许 out/ 与 tmp/，读文件只允许工作目录与
   标准库路径，禁止网络、子进程、动态 exec/compile、危险 import 与敏感属性访问；
3. 执行用户代码、捕获 SystemExit / PolicyViolation / MemoryError / 其他异常；
4. 把结果信封写到受保护的 run_dir（用户写不进去），以约定退出码结束。

退出码约定：用户 exit code 原样返回；策略违规 86；内存超限 87。
"""

import io
import json
import os
import sys
import traceback

EXIT_POLICY = 86
EXIT_MEMORY = 87


def main():
    spec_path = sys.argv[1]
    with open(spec_path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)

    workdir = os.path.realpath(spec["workdir"])
    out_dir = os.path.join(workdir, "out")
    tmp_dir = os.path.join(workdir, "tmp")
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(tmp_dir, exist_ok=True)

    # 标准流统一 UTF-8；stdin 由 spec 提供（父进程不通过管道传输入，避免死锁）
    sys.stdin = io.TextIOWrapper(io.BytesIO(str(spec.get("stdin", "")).encode("utf-8")), encoding="utf-8", newline=None)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    sys.argv = ["submission"] + list(spec.get("argv") or [])
    os.chdir(workdir)

    # ---- 资源上限（POSIX；Windows 由父进程看门狗轮询内存） ----
    try:
        import resource

        limits = spec["limits"]
        # 名义内存上限由父进程按 RSS/WorkingSet 轮询强制；RLIMIT_AS 作为兜底并给解释器
        # 自身映射预留 32MiB 余量，避免低上限档位在 Linux 上因虚拟地址基线直接失败。
        mem_bytes = int(limits["memory_mb"]) * 1024 * 1024 + 32 * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except (ValueError, OSError):
            pass
        cpu_seconds = max(1, int(limits["timeout_ms"] / 1000.0) + 2)
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        except (ValueError, OSError):
            pass
    except ImportError:
        pass

    code = spec["code"]
    compiled = compile(code, "<submission>", "exec")

    # ---- 路径归一与根集合 ----
    normcase = os.path.normcase

    def norm(path):
        return normcase(os.path.realpath(os.path.abspath(path)))

    write_roots = [norm(out_dir), norm(tmp_dir)]
    read_roots = [norm(workdir)]
    for base in (sys.prefix, sys.base_prefix):
        if base:
            p = norm(base)
            if p not in read_roots:
                read_roots.append(p)
    for entry in sys.path:
        if entry:
            try:
                p = norm(entry)
            except (OSError, ValueError):
                continue
            if p not in read_roots:
                read_roots.append(p)

    def within(path, roots):
        for root in roots:
            try:
                if os.path.commonpath([path, root]) == root:
                    return True
            except ValueError:
                continue
        return False

    blocked_modules = set(spec.get("blocked_modules") or [])
    state = {"finalizing": False, "in_hook": False, "tripped": False, "seen": set(), "violations": []}
    violation_fd = os.open(spec["violation_path"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

    # 预先取常量，避免钩子内部再触发属性访问
    O_WRONLY = getattr(os, "O_WRONLY", 1)
    O_RDWR = getattr(os, "O_RDWR", 2)
    O_CREAT = getattr(os, "O_CREAT", 0)
    O_TRUNC = getattr(os, "O_TRUNC", 0)
    O_APPEND = getattr(os, "O_APPEND", 0)

    class PolicyViolation(Exception):
        pass

    def record(rule, event, detail=""):
        state["tripped"] = True
        if rule in state["seen"]:
            return
        state["seen"].add(rule)
        item = {"rule": rule, "event": event, "detail": str(detail)[:160]}
        state["violations"].append(item)
        try:
            os.write(violation_fd, (json.dumps(item, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass

    def trip(rule, event, detail=""):
        record(rule, event, detail)
        raise PolicyViolation("%s (%s)" % (rule, event))

    def caller_is_user():
        # 辅助函数自身 -> hook -> 实际调用者
        try:
            frame = sys._getframe(1).f_back
        except ValueError:
            return False
        return frame is not None and frame.f_code.co_filename == "<submission>"

    PROCESS_EVENTS = {
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "subprocess.Popen",
        "pty.spawn",
        "os.kill",
        "os.killpg",
        "os.startfile",
    }
    NETWORK_EVENTS = {
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "urllib.Request",
        "http.client.connect",
        "ftplib.connect",
        "smtplib.connect",
        "imaplib.open",
        "poplib.open",
        "telnetlib.open",
        "webbrowser.open",
    }
    NATIVE_EVENTS = {"ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"}

    def check_write_event(event, args, indexes):
        for idx in indexes:
            if idx >= len(args):
                continue
            raw = args[idx]
            if raw is None or isinstance(raw, int):
                continue
            try:
                text = os.fsdecode(raw)
            except Exception:
                continue
            full = norm(text)
            if not within(full, write_roots):
                trip("fs_write", event, text)

    def _handle(event, args):
        if event == "open":
            path, mode, flags = args
            if path is None or isinstance(path, int):
                return
            try:
                text = os.fsdecode(path)
            except Exception:
                return
            full = norm(text)
            writing = False
            if isinstance(mode, str):
                for ch in mode:
                    if ch in "wax+":
                        writing = True
                        break
            elif isinstance(flags, int):
                if (flags & (O_WRONLY | O_RDWR)) or (flags & (O_CREAT | O_TRUNC | O_APPEND)):
                    writing = True
            if writing:
                if not within(full, write_roots):
                    trip("fs_write", "open", text)
            else:
                if not (within(full, read_roots) or within(full, write_roots)):
                    trip("fs_read", "open", text)
            return
        if event in ("os.listdir", "os.scandir"):
            raw = args[0] if args else None
            if raw is None or isinstance(raw, int):
                return
            try:
                text = os.fsdecode(raw)
            except Exception:
                return
            full = norm(text)
            if not (within(full, read_roots) or within(full, write_roots)):
                trip("fs_read", event, text)
            return
        if event == "os.chdir":
            raw = args[0] if args else None
            if raw is not None and not isinstance(raw, int):
                try:
                    text = os.fsdecode(raw)
                except Exception:
                    return
                if not within(norm(text), read_roots):
                    trip("fs_read", event, text)
            return
        if event == "os.remove" or event == "os.rmdir":
            check_write_event(event, args, (0,))
            return
        if event == "os.mkdir":
            check_write_event(event, args, (0,))
            return
        if event == "os.rename":
            check_write_event(event, args, (0, 1))
            return
        if event in ("os.link",):
            check_write_event(event, args, (0, 1))
            return
        if event == "os.symlink":
            trip("symlink", event, "symbolic links are disabled")
        if event in ("os.chmod", "os.chown", "os.truncate", "os.utime"):
            check_write_event(event, args, (0,))
            return
        if event in PROCESS_EVENTS:
            trip("process_spawn", event, event)
        if event in NETWORK_EVENTS:
            trip("network", event, event)
        if event in NATIVE_EVENTS:
            trip("native_call", event, event)
        if event == "object.__getattr__":
            # 仅拦截用户代码直接发起的敏感属性访问（traceback 等标准库内部遍历帧是合法的）
            if caller_is_user():
                detail = args[1] if len(args) > 1 else ""
                trip("dunder_access", event, detail)
            return
        if event == "exec":
            if caller_is_user():
                trip("blocked_call", "exec", "exec()")
            return
        if event == "compile":
            if caller_is_user():
                trip("blocked_call", "compile", "compile()")
            return
        if event == "import":
            if caller_is_user() and args:
                name = str(args[0])
                if name.split(".")[0] in blocked_modules:
                    trip("blocked_import", "import", name)
            return
        return

    def hook(event, args):
        # 钩子内部会访问 frame.f_code 等属性，会再次触发审计事件；用重入标志隔离，
        # 同时确保抛出的 PolicyViolation 被用户捕获后钩子仍然生效。
        if state["finalizing"] or state["in_hook"]:
            return
        state["in_hook"] = True
        try:
            _handle(event, args)
        finally:
            state["in_hook"] = False

    sys.addaudithook(hook)

    user_globals = {
        "__name__": "__main__",
        "__doc__": None,
        "__package__": None,
        "__spec__": None,
        "__loader__": None,
    }

    user_exit = None
    memory_hit = False
    try:
        exec(compiled, user_globals)
    except SystemExit as exc:
        code_val = exc.code
        if code_val is None:
            user_exit = 0
        elif isinstance(code_val, int):
            user_exit = code_val
        else:
            sys.stderr.write(str(code_val) + "\n")
            user_exit = 1
    except PolicyViolation as exc:
        user_exit = EXIT_POLICY
        sys.stderr.write("PolicyViolation: %s\n" % exc)
    except MemoryError:
        memory_hit = True
        user_exit = EXIT_MEMORY
        sys.stderr.write("MemoryError: memory limit exceeded\n")
    except BaseException:
        # 格式化回溯会读取本引导脚本源码（位于受保护的 run_dir），短暂暂停审计钩子
        state["finalizing"] = True
        try:
            traceback.print_exc()
        finally:
            state["finalizing"] = False
        user_exit = 1
    finally:
        state["finalizing"] = True
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        try:
            with open(spec["result_path"], "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "tripped": state["tripped"],
                        "violations": state["violations"],
                        "memory_exceeded": memory_hit,
                        "user_exit_code": user_exit,
                    },
                    fh,
                    ensure_ascii=False,
                )
        except Exception:
            pass
        try:
            os.close(violation_fd)
        except OSError:
            pass

    if state["tripped"]:
        sys.exit(EXIT_POLICY)
    sys.exit(user_exit if user_exit is not None else 0)


if __name__ == "__main__":
    main()
