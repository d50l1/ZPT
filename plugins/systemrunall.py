# plugins/systemrunall.py
from __future__ import annotations

import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

from plugins._common import parse_int, worker_executor


class Plugin:
    name = "systemrunall"
    description = "Check system.run availability and deep config audit (AllowKey, UserParameter, UnsafeUserParameters, order rules)"
    usage = """Usage:
  systemrunall [workers=<1-100>] [timeout=<10-600>] [deep=yes]

  Without 'deep': checks system.run availability on all hosts.
  With 'deep=yes': also reads and analyzes agent config for:
    - AllowKey/DenyKey order and bypasses
    - UnsafeUserParameters=1
    - Dangerous UserParameter definitions (shell, positional args, injection via newline)
    - Command execution via find -exec, xargs, awk, sed, perl, python, etc.
    - AllowRoot=1

Examples:
  systemrunall                    # Quick check
  systemrunall deep=yes           # Deep config analysis
  systemrunall workers=10 deep=yes timeout=120
"""

    DEFAULT_WORKERS = 20
    DEFAULT_TIMEOUT = 60

    # Расширенные пути к конфигам агента (Windows + Linux)
    CONFIG_PATHS = [
        # Windows (Zabbix Agent 2)
        r"C:\Program Files\Zabbix Agent 2\zabbix_agent2.conf",
        r"C:\ProgramData\Zabbix\zabbix_agent2.conf",
        r"C:\zabbix\zabbix_agent2.conf",
        # Windows (Zabbix Agent)
        r"C:\Program Files\Zabbix Agent\zabbix_agentd.conf",
        r"C:\ProgramData\Zabbix\zabbix_agentd.conf",
        r"C:\zabbix\zabbix_agentd.conf",
        # Linux
        "/etc/zabbix/zabbix_agent2.conf",
        "/etc/zabbix/zabbix_agentd.conf",
        "/usr/local/etc/zabbix_agentd.conf",
    ]

    # Опасные паттерны (без vfs.file, registry, wmi, smartctl)
    DANGEROUS_PATTERNS = {
        # 1. AllowKey=system.run[*] (критично)
        "allowkey_system_run_wildcard": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*\*\s*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "CRITICAL",
            "description": "AllowKey=system.run[*] allows execution of ANY command via system.run"
        },
        # 2. AllowKey=system.run[<command>,*] — конкретная команда с любыми аргументами
        "allowkey_system_run_command_wildcard": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*([^,]+),\s*\*\s*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey=system.run[<command>,*] allows arbitrary arguments to the command, may lead to command injection via ; | && etc."
        },
        # 3. AllowKey=system.run[find ... -exec ...]
        "allowkey_system_run_find_exec": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*find\s+[^\]]*\-exec\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows find -exec which can execute arbitrary commands via file search"
        },
        # 4. AllowKey=system.run[xargs ...]
        "allowkey_system_run_xargs": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*xargs\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows xargs which can execute arbitrary commands"
        },
        # 5. AllowKey=system.run[awk ... system() ...]
        "allowkey_system_run_awk": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*awk\s+[^\]]*system\([^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows awk with system() call, can execute arbitrary commands"
        },
        # 6. AllowKey=system.run[sed ... e ...]
        "allowkey_system_run_sed": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*sed\s+[^\]]*e\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows sed with 'e' flag (execute command)"
        },
        # 7. AllowKey=system.run[perl ... -e ...]
        "allowkey_system_run_perl": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*perl\s+[^\]]*\-e\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows perl -e (execute arbitrary code)"
        },
        # 8. AllowKey=system.run[python ... -c ...]
        "allowkey_system_run_python": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*python\s+[^\]]*\-c\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows python -c (execute arbitrary code)"
        },
        # 9. AllowKey=system.run[ruby ... -e ...]
        "allowkey_system_run_ruby": {
            "pattern": re.compile(r"^AllowKey\s*=\s*system\.run\[\s*ruby\s+[^\]]*\-e\s+[^\]]*\]", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowKey allows ruby -e (execute arbitrary code)"
        },
        # 10. UnsafeUserParameters=1
        "unsafe_user_parameters": {
            "pattern": re.compile(r"^UnsafeUserParameters\s*=\s*1\b", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UnsafeUserParameters=1 enables dangerous parameter expansion in UserParameter (command injection via $1..$9)"
        },
        # 11. UserParameter with flexible key and positional args
        "userparameter_flexible": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+\[\*\]\s*,\s*.+\$[0-9].*", re.IGNORECASE | re.MULTILINE),
            "severity": "MEDIUM",
            "description": "UserParameter with flexible key and positional arguments ($1..$9) may allow command injection"
        },
        # 12. UserParameter directly invoking shell
        "userparameter_shell": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*(?:cmd\.exe|powershell|sh|bash|zsh|ksh|dash|eval|system\(|`|\$\(|\.\s*\/)", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter executes commands via shell interpreter (cmd, powershell, sh, bash, eval, etc.)"
        },
        # 13. UserParameter with relative path
        "userparameter_relative_path": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*[^/\\]*(?:\./|[^/\\]+\s)", re.IGNORECASE | re.MULTILINE),
            "severity": "MEDIUM",
            "description": "UserParameter uses relative path, may execute unexpected binaries from PATH"
        },
        # 14. UserParameter with newline injection
        "userparameter_newline_injection": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+%0a.*", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter may allow newline injection (%0a) to execute arbitrary commands"
        },
        # 15. AllowRoot=1
        "allowroot": {
            "pattern": re.compile(r"^AllowRoot\s*=\s*1\b", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "AllowRoot=1 allows agent to run as root (privilege escalation risk)"
        },
        # 16. UserParameter with find -exec
        "userparameter_find_exec": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+find\s+[^;]*\-exec\s+[^;]*;", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses find -exec to execute commands"
        },
        # 17. UserParameter with xargs
        "userparameter_xargs": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+xargs\s+[^;]*;", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses xargs to execute commands"
        },
        # 18. UserParameter with awk system()
        "userparameter_awk_system": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+awk\s+.*system\(.*\)", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses awk system() to execute commands"
        },
        # 19. UserParameter with sed 'e'
        "userparameter_sed_e": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+sed\s+.*e\s+.*", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses sed with 'e' flag (execute command)"
        },
        # 20. UserParameter with perl -e
        "userparameter_perl_e": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+perl\s+.*\-e\s+.*", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses perl -e to execute code"
        },
        # 21. UserParameter with python -c
        "userparameter_python_c": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+python\s+.*\-c\s+.*", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses python -c to execute code"
        },
        # 22. UserParameter with ruby -e
        "userparameter_ruby_e": {
            "pattern": re.compile(r"^UserParameter\s*=\s*[^,]+,\s*.+ruby\s+.*\-e\s+.*", re.IGNORECASE | re.MULTILINE),
            "severity": "HIGH",
            "description": "UserParameter uses ruby -e to execute code"
        },
        # 23. Порядок AllowKey/DenyKey (обрабатывается отдельно)
        "order_issue": {
            "pattern": re.compile(r".*"),  # будет анализироваться отдельно
            "severity": "MEDIUM",
            "description": "Potential order issue: AllowKey before DenyKey may bypass restrictions"
        },
    }

    def execute(self, args, session):
        options = self._parse_args(args)
        if options is None:
            print(self.usage)
            return

        deep = options.get("deep", False)

        hosts, skipped = self._get_hosts(session)
        if not hosts:
            print("No monitored hosts with a Zabbix agent interface.")
            return

        marker = "ZBX_SYSTEM_RUN_CHECK_" + secrets.token_hex(8).upper()
        key = f"system.run[echo {marker},wait]"
        workers = min(options["workers"], len(hosts))

        print(f"\n[*] Checking system.run on {len(hosts)} host(s) using {workers} worker(s)...")
        if deep:
            print("[*] DEEP mode enabled: analyzing agent configurations for vulnerabilities...")
        print()

        results = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="systemrunall") as pool:
            futures = {
                pool.submit(
                    self._check_host,
                    session,
                    host,
                    key,
                    marker,
                    options["timeout"],
                    deep
                ): host
                for host in hosts
            }
            for future in as_completed(futures):
                host = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as error:
                    results.append(self._error_result(host, error))

        self._print_results(results, skipped, deep)

    def _parse_args(self, args):
        values = {
            "workers": self.DEFAULT_WORKERS,
            "timeout": self.DEFAULT_TIMEOUT,
            "deep": False,
        }
        limits = {
            "workers": (1, 100),
            "timeout": (10, 600),
        }
        for argument in args:
            if "=" not in str(argument):
                print(f"Unknown argument: {argument}")
                return None
            key, value = str(argument).split("=", 1)
            key = key.strip().lower()
            if key in limits:
                parsed = parse_int(value.strip(), key, *limits[key])
                if parsed is None:
                    return None
                values[key] = parsed
            elif key == "deep":
                values["deep"] = value.strip().lower() in {"yes", "y", "true", "1"}
            else:
                print(f"Unknown argument: {argument}")
                return None
        return values

    def _get_hosts(self, session):
        hosts, skipped = [], []
        for selected in session.hosts.list():
            if selected.status != "0":
                continue
            host = session.hosts.to_api_dict(selected)
            interfaces = [
                item for item in host.get("interfaces", [])
                if str(item.get("type")) == "1"
            ]
            if not interfaces:
                skipped.append({
                    "host": selected.technical_name,
                    "reason": "Zabbix agent interface not found",
                })
                continue
            hosts.append(host)
        return hosts, skipped

    def _check_host(self, session, host, key, marker, timeout, deep):
        started = time.monotonic()
        hostname = host.get("host", "unknown")
        hostid = host.get("hostid", "")
        result = {
            "host": hostname,
            "name": host.get("name") or hostname,
            "hostid": hostid,
            "status": "UNKNOWN",
            "detail": "",
            "elapsed": 0.0,
            "config_analysis": None,
        }

        try:
            with worker_executor(session) as executor:
                # 1. Проверка system.run
                try:
                    value = str(executor.execute(
                        hostid=hostid,
                        key=key,
                        interval=1,
                        timeout=timeout
                    ))
                    if marker in value:
                        result["status"] = "ALLOWED"
                        result["detail"] = "system.run test command executed successfully"
                    else:
                        result["status"] = "UNEXPECTED"
                        result["detail"] = "system.run returned output without expected marker"
                except Exception as e:
                    result["status"], result["detail"] = self._classify_error(e)

                # 2. Глубокий анализ конфигурации (ВСЕГДА, если deep=yes)
                if deep:
                    result["config_analysis"] = self._analyze_config(session, hostid, timeout, executor)

        except Exception as e:
            result["status"] = "ERROR"
            result["detail"] = str(e)

        result["elapsed"] = time.monotonic() - started
        return result

    def _analyze_config(self, session, hostid, timeout, executor) -> Dict:
        """Читает и анализирует конфигурацию агента, используя несколько методов."""
        analysis = {
            "config_found": False,
            "config_path": None,
            "findings": [],
            "raw_config": None,
            "read_method": None,
        }

        # Пробуем прочитать конфиг разными способами
        for path in self.CONFIG_PATHS:
            # Способ 1: vfs.file.contents
            try:
                safe_path = path.replace('"', r'\"')
                value = executor.execute(
                    hostid=hostid,
                    key=f'vfs.file.contents["{safe_path}"]',
                    interval=1,
                    timeout=timeout,
                )
                if value:
                    analysis["config_found"] = True
                    analysis["config_path"] = path
                    analysis["raw_config"] = str(value)
                    analysis["read_method"] = "vfs.file.contents"
                    break
            except Exception:
                pass

            # Способ 2: system.run (если разрешён и доступен)
            if not analysis["config_found"]:
                try:
                    # Пытаемся прочитать через type (Windows) или cat (Linux)
                    if path.startswith("C:"):
                        cmd = f'type "{path}"'
                    else:
                        cmd = f'cat "{path}"'
                    # Проверяем, доступен ли system.run (делаем тестовый вызов)
                    try:
                        executor.execute(
                            hostid=hostid,
                            key=f'system.run[echo test,wait]',
                            interval=1,
                            timeout=5
                        )
                        # Если system.run доступен, читаем конфиг
                        value = executor.execute(
                            hostid=hostid,
                            key=f'system.run["{cmd}",wait]',
                            interval=1,
                            timeout=timeout,
                        )
                        if value:
                            analysis["config_found"] = True
                            analysis["config_path"] = path
                            analysis["raw_config"] = str(value)
                            analysis["read_method"] = "system.run"
                            break
                    except Exception:
                        pass
                except Exception:
                    pass

        if not analysis["config_found"]:
            analysis["findings"].append({
                "severity": "INFO",
                "description": "Agent configuration file not found or not readable via vfs.file.contents or system.run"
            })
            return analysis

        config = analysis["raw_config"]

        # Проверка порядка AllowKey/DenyKey
        order_issue = self._check_order_issue(config)
        if order_issue:
            analysis["findings"].append(order_issue)

        # Проверка всех опасных паттернов
        for key, info in self.DANGEROUS_PATTERNS.items():
            if key == "order_issue":
                continue
            if info["pattern"].search(config):
                analysis["findings"].append({
                    "severity": info["severity"],
                    "description": info["description"],
                })

        return analysis

    def _check_order_issue(self, config: str) -> Optional[Dict]:
        """Проверяет, не стоит ли AllowKey перед DenyKey, что может обойти запрет."""
        lines = config.splitlines()
        last_allow_idx = -1
        last_deny_idx = -1
        for i, line in enumerate(lines):
            stripped = line.strip()
            if re.match(r"^AllowKey\s*=", stripped, re.IGNORECASE):
                last_allow_idx = i
            elif re.match(r"^DenyKey\s*=", stripped, re.IGNORECASE):
                last_deny_idx = i
        if last_allow_idx > last_deny_idx:
            return {
                "severity": "MEDIUM",
                "description": "AllowKey appears after last DenyKey - may override DenyKey and allow dangerous keys"
            }
        return None

    @staticmethod
    def _classify_error(error):
        message = str(error).strip()
        lowered = message.lower()
        blocked = (
            "unsupported item key", "unknown metric system.run",
            "remote commands are not enabled", "not allowed", "is not allowed",
            "denied by", "access denied", "key access denied",
        )
        if isinstance(error, TimeoutError) or "timeout" in lowered:
            return "TIMEOUT", message or "timeout while waiting for agent data"
        if any(marker in lowered for marker in blocked):
            return "BLOCKED", message or "system.run test key was rejected"
        return "ERROR", message or type(error).__name__

    @staticmethod
    def _error_result(host, error):
        return {
            "host": host.get("host", "<unknown>"),
            "name": host.get("name") or host.get("host") or "<unknown>",
            "hostid": host.get("hostid", ""),
            "status": "ERROR",
            "detail": str(error),
            "elapsed": 0.0,
            "config_analysis": None,
        }

    def _print_results(self, results, skipped, deep):
        results = sorted(results, key=lambda item: item["host"].lower())
        counts = {name: 0 for name in ("ALLOWED", "BLOCKED", "TIMEOUT", "UNEXPECTED", "ERROR")}

        print("=" * 76)
        print("SYSTEM.RUN CHECK" + (" + DEEP CONFIG ANALYSIS" if deep else ""))
        print("=" * 76)
        print()

        for result in results:
            status = result["status"]
            counts[status] = counts.get(status, 0) + 1

            host = result["host"]
            display = f"{host} ({result['name']})" if result["name"] != host else host

            print(f"[{status}] {display} ({result['elapsed']:.1f}s)")
            if result["detail"]:
                print(f"  {result['detail']}")

            if deep and result.get("config_analysis"):
                analysis = result["config_analysis"]
                if analysis.get("config_found"):
                    print(f"  Config: {analysis['config_path']} (read via {analysis.get('read_method', 'unknown')})")
                    if analysis["findings"]:
                        print("  [DANGEROUS CONFIGURATIONS FOUND]")
                        for finding in analysis["findings"]:
                            print(f"    [{finding['severity']}] {finding['description']}")
                    else:
                        print("  [OK] No dangerous configurations found")
                else:
                    print("  [WARN] Config file not found or not readable")

        if skipped:
            print("\nSKIPPED HOSTS\n" + "-" * 76)
            for item in sorted(skipped, key=lambda value: value["host"].lower()):
                print(f"{item['host']}: {item['reason']}")

        print("\n" + "=" * 76)
        print(
            f"Allowed: {counts['ALLOWED']}; blocked: {counts['BLOCKED']}; "
            f"timeout: {counts['TIMEOUT']}; unexpected: {counts['UNEXPECTED']}; "
            f"errors: {counts['ERROR']}; skipped: {len(skipped)}"
        )
        print("=" * 76)

        if counts["ALLOWED"] > 0:
            print("\n[!] ALLOWED means that the exact harmless test command was permitted.")
            print("    It does not prove that every possible system.run command is allowed.")
            print("    Use 'systemrunall deep=yes' for detailed config analysis.")
        print()
