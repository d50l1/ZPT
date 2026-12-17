import json
import ntpath
import posixpath
import re

from concurrent.futures import (
    ThreadPoolExecutor,
    as_completed,
)

from threading import Lock

from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Optional,
    Set,
    Tuple,
)


class Plugin:

    name = "userparams"

    description = (
        "Audit UserParameter and UnsafeUserParameters configuration"
    )

    # =========================================================
    # ПУТИ КОНФИГУРАЦИЯМ ПО УМОЛЧАНИЮ
    # =========================================================

    DEFAULT_CONFIGS = [

        # Windows Zabbix Agent 2
        (
            r"C:\Program Files\Zabbix Agent 2"
            r"\zabbix_agent2.conf"
        ),

        (
            r"C:\Program Files\Zabbix Agent 2"
            r"\zabbix_agent2.d"
        ),

        (
            r"C:\Program Files\Zabbix Agent 2"
            r"\zabbix_agent2.d\plugins.d"
        ),

        # Windows classic agent
        (
            r"C:\Program Files\Zabbix Agent"
            r"\zabbix_agentd.conf"
        ),

        (
            r"C:\Program Files\Zabbix Agent"
            r"\zabbix_agentd.d"
        ),

        # Пользовательские установки
        r"C:\zabbix\zabbix_agent2.conf",
        r"C:\zabbix\zabbix_agentd.conf",
        r"C:\zabbix\zabbix_agent2.d",
        r"C:\zabbix\zabbix_agentd.d",

        # Linux
        "/etc/zabbix/zabbix_agent2.conf",
        "/etc/zabbix/zabbix_agentd.conf",
        "/etc/zabbix/zabbix_agent2.d",
        "/etc/zabbix/zabbix_agentd.d",
    ]

    # =========================================================
    # СПРАВКА
    # =========================================================

    HELP = r"""
userparams — аудит UserParameter и UnsafeUserParameters


Использование:

  userparams

  userparams host=all

  userparams host=HOST1,HOST2

  userparams path=<файл или каталог>

  userparams host=all workers=4

  userparams host=all json=true

  userparams debug=true

  userparams help


Параметры:


host=
-----
Определяет проверяемые агенты.


Текущий выбранный агент:

  userparams


Все доступные агенты:

  userparams host=all


Несколько агентов:

  userparams host=HOST1,HOST2



path=
-----
Конфигурационный файл или каталог с файлами *.conf.


Примеры:

  userparams path=C:\zabbix\zabbix_agent2.conf

  userparams path=C:\zabbix\zabbix_agent2.d

  userparams path=/etc/zabbix/zabbix_agent2.conf


Можно передать несколько путей через запятую:

  userparams path=C:\zabbix\zabbix_agent2.conf,C:\zabbix\zabbix_agent2.d



workers=
--------
Количество агентов, проверяемых параллельно.

По умолчанию:

  workers=4

Максимальное значение:

  workers=32


Пример:

  userparams host=all workers=8



json=true
---------
Вывести полный результат в JSON.


Пример:

  userparams host=all json=true



debug=true
----------
Показать выполняемые Zabbix item keys и ошибки чтения.


Пример:

  userparams host=all debug=true



Что проверяется:

  - UnsafeUserParameters=1;

  - AllowRoot=1;

  - запуск агента от привилегированной учётной записи;

  - гибкие UserParameter с ключом вида key[*];

  - позиционные аргументы $1 ... $9;

  - передача аргументов в cmd.exe;

  - передача аргументов в PowerShell;

  - передача аргументов в sh, bash и другие оболочки;

  - использование eval;

  - использование Invoke-Expression;

  - использование shell-операторов;

  - незакавыченные позиционные аргументы;

  - использование относительных путей;

  - запуск скриптов из потенциально доступных на запись каталогов;

  - дублирующиеся UserParameter;

  - дополнительные конфигурации из Include=.


Модуль не выполняет найденные UserParameter и не отправляет
специальные значения в их аргументы.
"""

    # =========================================================
    # РИСКОВАННЫЕ КАТАЛОГИ
    # =========================================================

    WRITABLE_PATH_PATTERNS = [

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"(?:[a-z]:\\temp(?:\\|$))"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"(?:[a-z]:\\tmp(?:\\|$))"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"(?:[a-z]:\\users\\)"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"(?:[a-z]:\\public(?:\\|$))"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"(?:[a-z]:\\programdata\\)"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"%temp%(?:\\|[\s\"'])"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"%tmp%(?:\\|[\s\"'])"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"/tmp(?:/|[\s\"'])"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"/var/tmp(?:/|[\s\"'])"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"/dev/shm(?:/|[\s\"'])"
        ),

        re.compile(
            r"(?i)(?:^|[\s\"'])"
            r"/home/[^/\s]+/"
        ),
    ]

    # =========================================================
    # КОМАНДНЫЕ ИНТЕРПРЕТАТОРЫ
    # =========================================================

    INTERPRETER_PATTERNS = [

        (
            "cmd.exe",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"cmd(?:\.exe)?\s+/[ck]\b"
            ),
        ),

        (
            "PowerShell",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"(?:powershell|pwsh)(?:\.exe)?\b"
            ),
        ),

        (
            "shell",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"(?:/bin/)?(?:ba|da|a|k|z)?sh\s+-c\b"
            ),
        ),

        (
            "Python",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"python(?:2|3)?(?:\.exe)?\s+-c\b"
            ),
        ),

        (
            "Perl",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"perl(?:\.exe)?\s+-e\b"
            ),
        ),

        (
            "Ruby",
            re.compile(
                r"(?i)(?:^|[\s\"'])"
                r"ruby(?:\.exe)?\s+-e\b"
            ),
        ),
    ]

    # =========================================================
    # ДИНАМИЧЕСКОЕ ВЫПОЛНЕНИЕ
    # =========================================================

    DANGEROUS_COMMAND_PATTERNS = [

        (
            "PowerShell Invoke-Expression",
            re.compile(
                r"(?i)\b(?:Invoke-Expression|iex)\b"
            ),
        ),

        (
            "shell eval",
            re.compile(
                r"(?i)(?:^|[;&|]\s*|\s)eval\s"
            ),
        ),

        (
            "динамический запуск процесса",
            re.compile(
                r"(?i)\b"
                r"(?:Start-Process|ProcessStartInfo)"
                r"\b"
            ),
        ),
    ]

    # =========================================================
    # СКРЫТИЕ СЕКРЕТОВ
    # =========================================================

    SECRET_PATTERNS = [

        re.compile(
            r"(?i)"
            r"(password|passwd|token|secret|apikey|api_key)"
            r"\s*[=:]\s*([^\s,;]+)"
        ),
    ]

    # =========================================================
    # ENTRY POINT
    # =========================================================

    def execute(
        self,
        args,
        session
    ):

        if args and args[0].lower() == "help":

            print(
                self.HELP.strip()
            )

            return

        params = self.parse_args(
            args
        )

        debug = self.as_bool(
            params.get(
                "debug",
                "false"
            )
        )

        json_output = self.as_bool(
            params.get(
                "json",
                "false"
            )
        )

        try:

            workers = int(
                params.get(
                    "workers",
                    4
                )
            )

        except ValueError:

            print(
                "Invalid workers value. "
                "Expected an integer."
            )

            return

        workers = max(
            1,
            min(
                workers,
                32
            )
        )

        configured_paths = self.parse_paths(
            params.get(
                "path"
            )
        )

        initial_paths = (

            configured_paths

            if configured_paths

            else self.DEFAULT_CONFIGS.copy()
        )

        try:

            hosts = self.resolve_hosts(
                session=session,
                host_value=params.get(
                    "host"
                ),
            )

        except Exception as error:

            print(
                f"Cannot resolve hosts: {error}"
            )

            return

        if not hosts:

            print(
                "No hosts selected"
            )

            print(
                "Use: use <host> "
                "or userparams host=all"
            )

            return

        reports = self.audit_hosts(
            session=session,
            hosts=hosts,
            initial_paths=initial_paths,
            workers=workers,
            debug=debug,
        )

        if json_output:

            output = {

                "summary": self.make_global_summary(
                    reports
                ),

                "hosts": reports,
            }

            print(
                json.dumps(
                    output,
                    indent=4,
                    ensure_ascii=False,
                )
            )

            return

        if len(reports) == 1:

            report = next(
                iter(
                    reports.values()
                )
            )

            self.print_report(
                report
            )

            return

        self.print_global_report(
            reports
        )

    # =========================================================
    # ПОИСК ХОСТОВ
    # =========================================================

    def resolve_hosts(
        self,
        session,
        host_value: Optional[str],
    ) -> List[str]:

        if not host_value:

            if session.current_host:

                return [
                    self.host_name(
                        session.current_host
                    )
                ]

            return []

        host_value = host_value.strip()

        if not host_value:

            return []

        if host_value.lower() == "all":

            return self.get_all_hosts(
                session
            )

        requested = [

            item.strip()

            for item in host_value.split(",")

            if item.strip()
        ]

        available = self.get_all_hosts(
            session,
            allow_empty=True,
        )

        if not available:

            return self.unique_host_names(
                requested
            )

        lookup = {

            host.lower(): host

            for host in available
        }

        resolved = []
        missing = []

        for requested_host in requested:

            host = lookup.get(
                requested_host.lower()
            )

            if host:

                resolved.append(
                    host
                )

            else:

                missing.append(
                    requested_host
                )

        if missing:

            print(
                "Hosts not found: "
                + ", ".join(
                    missing
                )
            )

        return self.unique_host_names(
            resolved
        )

    def get_all_hosts(
        self,
        session,
        allow_empty: bool = False,
    ) -> List[str]:

        hosts = []

        # Попытка получить хосты из Session
        for attribute_name in (

            "hosts",
            "available_hosts",
            "host_list",

        ):

            value = getattr(
                session,
                attribute_name,
                None,
            )

            if not value:

                continue

            hosts.extend(
                self.extract_host_names(
                    value
                )
            )

        if hosts:

            return self.unique_host_names(
                hosts
            )

        # Попытка получить через session.client
        client = getattr(
            session,
            "client",
            None,
        )

        if client is not None:

            api_hosts = self.get_hosts_from_client(
                client
            )

            if api_hosts:

                return self.unique_host_names(
                    api_hosts
                )

        # Попытка получить client из executor
        executor = getattr(
            session,
            "executor",
            None,
        )

        executor_client = getattr(
            executor,
            "client",
            None,
        )

        if executor_client is not None:

            api_hosts = self.get_hosts_from_client(
                executor_client
            )

            if api_hosts:

                return self.unique_host_names(
                    api_hosts
                )

        if session.current_host:

            return [
                self.host_name(
                    session.current_host
                )
            ]

        if allow_empty:

            return []

        raise RuntimeError(
            "Session does not expose the host list "
            "and the Zabbix client method was not found."
        )

    def get_hosts_from_client(
        self,
        client,
    ) -> List[str]:

        params = {

            "output": [
                "hostid",
                "host",
                "name",
                "status",
            ],

            "filter": {
                "status": 0,
            },

            "selectInterfaces": [
                "type",
                "useip",
                "ip",
                "dns",
                "available",
                "error",
            ],
        }

        result = None

        for method_name in (

            "call",
            "request",
            "api_call",
            "send_request",

        ):

            method = getattr(
                client,
                method_name,
                None,
            )

            if not callable(
                method
            ):

                continue

            try:

                result = method(
                    "host.get",
                    params,
                )

                break

            except TypeError:

                try:

                    result = method(
                        method="host.get",
                        params=params,
                    )

                    break

                except Exception:

                    continue

            except Exception:

                continue

        if result is None:

            return []

        if isinstance(
            result,
            dict
        ):

            if isinstance(
                result.get(
                    "result"
                ),
                list,
            ):

                result = result[
                    "result"
                ]

            elif isinstance(
                result.get(
                    "data"
                ),
                list,
            ):

                result = result[
                    "data"
                ]

        if not isinstance(
            result,
            list
        ):

            return []

        hosts = []

        for entry in result:

            if not isinstance(
                entry,
                dict
            ):

                continue

            if str(
                entry.get(
                    "status",
                    "0"
                )
            ) == "1":

                continue

            interfaces = entry.get(
                "interfaces",
                entry.get(
                    "selectInterfaces",
                    [],
                ),
            )

            if interfaces and not self.has_agent_interface(
                interfaces
            ):

                continue

            host = (

                entry.get(
                    "host"
                )

                or entry.get(
                    "name"
                )
            )

            if host:

                hosts.append(
                    str(host)
                )

        return hosts

    def has_agent_interface(
        self,
        interfaces,
    ) -> bool:

        if not isinstance(
            interfaces,
            list
        ):

            return True

        if not interfaces:

            return True

        for interface in interfaces:

            if not isinstance(
                interface,
                dict
            ):

                continue

            interface_type = str(
                interface.get(
                    "type",
                    "1"
                )
            )

            # type=1 — Zabbix Agent
            if interface_type == "1":

                return True

        return False

    def extract_host_names(
        self,
        value,
    ) -> List[str]:

        hosts = []

        if isinstance(
            value,
            dict
        ):

            for key, item in value.items():

                if isinstance(
                    item,
                    dict
                ):

                    host = (

                        item.get(
                            "host"
                        )

                        or item.get(
                            "name"
                        )

                        or item.get(
                            "hostname"
                        )
                    )

                    if host:

                        hosts.append(
                            str(host)
                        )

                elif isinstance(
                    item,
                    str
                ):

                    hosts.append(
                        item
                    )

                elif isinstance(
                    key,
                    str
                ):

                    hosts.append(
                        key
                    )

            return hosts

        if isinstance(
            value,
            (
                list,
                tuple,
                set,
            )
        ):

            for item in value:

                if isinstance(
                    item,
                    str
                ):

                    hosts.append(
                        item
                    )

                elif isinstance(
                    item,
                    dict
                ):

                    host = (

                        item.get(
                            "host"
                        )

                        or item.get(
                            "name"
                        )

                        or item.get(
                            "hostname"
                        )
                    )

                    if host:

                        hosts.append(
                            str(host)
                        )

                else:

                    host = self.host_name(
                        item
                    )

                    if host:

                        hosts.append(
                            host
                        )

        return hosts

    def host_name(
        self,
        value,
    ) -> str:

        if value is None:

            return ""

        if isinstance(
            value,
            str
        ):

            return value

        if isinstance(
            value,
            dict
        ):

            return str(

                value.get(
                    "host"
                )

                or value.get(
                    "name"
                )

                or value.get(
                    "hostname"
                )

                or ""
            )

        for attribute in (

            "host",
            "name",
            "hostname",

        ):

            result = getattr(
                value,
                attribute,
                None,
            )

            if result:

                return str(
                    result
                )

        return str(
            value
        )

    def unique_host_names(
        self,
        hosts: Iterable[str],
    ) -> List[str]:

        result = []
        seen = set()

        for host in hosts:

            host = self.host_name(
                host
            ).strip()

            if not host:

                continue

            normalized = host.lower()

            if normalized in seen:

                continue

            seen.add(
                normalized
            )

            result.append(
                host
            )

        return result

    # =========================================================
    # ПАРАЛЛЕЛЬНЫЙ АУДИТ
    # =========================================================

    def audit_hosts(
        self,
        session,
        hosts: List[str],
        initial_paths: List[str],
        workers: int,
        debug: bool,
    ) -> Dict[str, Dict[str, Any]]:

        reports = {}
        output_lock = Lock()

        if len(hosts) == 1:

            host = hosts[0]

            reports[host] = self.audit_host_safe(
                session=session,
                host=host,
                initial_paths=initial_paths,
                debug=debug,
            )

            return reports

        max_workers = min(
            workers,
            len(hosts),
        )

        with ThreadPoolExecutor(
            max_workers=max_workers
        ) as executor:

            futures = {}

            for host in hosts:

                future = executor.submit(
                    self.audit_host_safe,
                    session,
                    host,
                    initial_paths,
                    debug,
                )

                futures[future] = host

            completed = 0

            for future in as_completed(
                futures
            ):

                host = futures[
                    future
                ]

                completed += 1

                try:

                    report = future.result()

                except Exception as error:

                    report = self.failed_host_report(
                        host=host,
                        error=str(error),
                    )

                reports[host] = report

                if not debug:

                    summary = report[
                        "summary"
                    ]

                    status = (

                        "ERROR"

                        if summary.get(
                            "host_error"
                        )

                        else self.report_status(
                            summary
                        )
                    )

                    with output_lock:

                        print(
                            f"[{completed}/{len(hosts)}] "
                            f"{host}: {status}"
                        )

        return {

            host: reports[host]

            for host in hosts

            if host in reports
        }

    def audit_host_safe(
        self,
        session,
        host: str,
        initial_paths: List[str],
        debug: bool,
    ) -> Dict[str, Any]:

        try:

            return self.audit(
                session=session,
                host=host,
                initial_paths=initial_paths.copy(),
                debug=debug,
            )

        except Exception as error:

            return self.failed_host_report(
                host=host,
                error=str(error),
            )

    def failed_host_report(
        self,
        host: str,
        error: str,
    ) -> Dict[str, Any]:

        return {

            "host": host,

            "summary": {

                "files_read": 0,

                "user_parameters": 0,

                "flexible_parameters": 0,

                "unsafe_user_parameters": False,

                "read_errors": 1,

                "critical": 0,

                "high": 0,

                "medium": 0,

                "low": 0,

                "info": 0,

                "host_error": error,
            },

            "settings": {

                "effective_unsafe_user_parameters": False,

                "unsafe_user_parameters_entries": [],

                "effective_allow_root": False,

                "allow_root_entries": [],

                "effective_user": None,

                "user_entries": [],
            },

            "files": [],

            "user_parameters": [],

            "findings": [],

            "errors": [

                {
                    "path": "",
                    "error": error,
                }
            ],
        }

    # =========================================================
    # ОСНОВНОЙ АУДИТ ХОСТА
    # =========================================================

    def audit(
        self,
        session,
        host: str,
        initial_paths: List[str],
        debug: bool,
    ) -> Dict[str, Any]:

        files: Dict[str, str] = {}

        errors: List[
            Dict[str, str]
        ] = []

        queued: List[str] = []

        processed_paths: Set[str] = set()

        for path in initial_paths:

            self.enqueue_path(
                path=path,
                queued=queued,
                processed_paths=processed_paths,
            )

        index = 0

        while index < len(
            queued
        ):

            path = queued[
                index
            ]

            index += 1

            normalized = self.normalize_path(
                path
            )

            if normalized in processed_paths:

                continue

            processed_paths.add(
                normalized
            )

            if self.looks_like_config_file(
                path
            ):

                content, error = self.read_file(
                    session=session,
                    host=host,
                    path=path,
                    debug=debug,
                )

                if error:

                    errors.append(
                        {
                            "path": path,
                            "error": error,
                        }
                    )

                    continue

                if content is None:

                    continue

                files[path] = content

                includes = self.extract_includes(
                    content=content,
                    source_path=path,
                )

                for include_path in includes:

                    self.enqueue_path(
                        path=include_path,
                        queued=queued,
                        processed_paths=processed_paths,
                    )

                continue

            discovered, error = self.list_config_files(
                session=session,
                host=host,
                directory=path,
                debug=debug,
            )

            if error:

                errors.append(
                    {
                        "path": path,
                        "error": error,
                    }
                )

                continue

            for discovered_path in discovered:

                self.enqueue_path(
                    path=discovered_path,
                    queued=queued,
                    processed_paths=processed_paths,
                )

        settings = self.collect_settings(
            files
        )

        parameters = self.collect_user_parameters(
            files
        )

        duplicate_keys = self.find_duplicate_keys(
            parameters
        )

        findings: List[
            Dict[str, Any]
        ] = []

        findings.extend(
            self.analyse_global_settings(
                settings
            )
        )

        for parameter in parameters:

            findings.extend(
                self.analyse_parameter(
                    parameter=parameter,
                    unsafe_enabled=settings[
                        "effective_unsafe_user_parameters"
                    ],
                )
            )

        findings.extend(
            self.analyse_duplicates(
                duplicate_keys
            )
        )

        findings.sort(
            key=lambda item: (

                self.severity_order(
                    item.get(
                        "severity",
                        "info"
                    )
                ),

                item.get(
                    "file",
                    ""
                ),

                item.get(
                    "line",
                    0
                ),
            )
        )

        summary = self.make_summary(
            files=files,
            parameters=parameters,
            findings=findings,
            errors=errors,
            settings=settings,
        )

        return {

            "host": host,

            "summary": summary,

            "settings": settings,

            "files": sorted(
                files.keys()
            ),

            "user_parameters": parameters,

            "findings": findings,

            "errors": errors,
        }

    # =========================================================
    # ЧТЕНИЕ ФАЙЛОВ
    # =========================================================

    def read_file(
        self,
        session,
        host: str,
        path: str,
        debug: bool,
    ) -> Tuple[
        Optional[str],
        Optional[str],
    ]:

        safe_path = self.escape_key_string(
            path
        )

        key = (
            f'vfs.file.contents["{safe_path}"]'
        )

        if debug:

            print(
                f"[{host}] DEBUG KEY: {key}"
            )

        try:

            result = session.executor.execute(
                host=host,
                key=key,
            )

        except Exception as error:

            return None, str(
                error
            )

        if result is None:

            return None, "Empty response"

        if isinstance(
            result,
            bytes
        ):

            result = result.decode(
                "utf-8",
                errors="replace",
            )

        if not isinstance(
            result,
            str
        ):

            result = str(
                result
            )

        error_markers = (

            "Cannot open file",

            "Cannot obtain information",

            "No such file or directory",

            "The system cannot find",

            "Access is denied",

            "Permission denied",

            "Unsupported item key",

            "ZBX_NOTSUPPORTED",
        )

        for marker in error_markers:

            if marker.lower() in result.lower():

                return None, result.strip()

        return result, None

    def list_config_files(
        self,
        session,
        host: str,
        directory: str,
        debug: bool,
    ) -> Tuple[
        List[str],
        Optional[str],
    ]:

        directory = directory.rstrip(
            "\\/"
        )

        safe_directory = self.escape_key_string(
            directory
        )

        regex = r"(?i)^.+\.conf$"

        key = (
            f'vfs.dir.get["{safe_directory}",'
            f'{regex}]'
        )

        if debug:

            print(
                f"[{host}] DEBUG KEY: {key}"
            )

        try:

            result = session.executor.execute(
                host=host,
                key=key,
            )

        except Exception as error:

            return [], str(
                error
            )

        try:

            entries = self.decode_directory_result(
                result
            )

        except Exception as error:

            return [], (
                "Invalid vfs.dir.get response: "
                f"{error}"
            )

        paths: List[str] = []

        for entry in entries:

            if isinstance(
                entry,
                str
            ):

                candidate = entry

            elif isinstance(
                entry,
                dict
            ):

                candidate = self.dict_value(
                    entry,
                    "PATHNAME",
                    "pathname",
                    "path",
                    "name",
                )

            else:

                continue

            if not candidate:

                continue

            if self.looks_like_config_file(
                candidate
            ):

                paths.append(
                    candidate
                )

        return self.unique_paths(
            paths
        ), None

    def decode_directory_result(
        self,
        result: Any,
    ) -> List[Any]:

        if result is None:

            return []

        if isinstance(
            result,
            list
        ):

            return result

        if isinstance(
            result,
            dict
        ):

            return [
                result
            ]

        if isinstance(
            result,
            bytes
        ):

            result = result.decode(
                "utf-8",
                errors="replace",
            )

        if isinstance(
            result,
            str
        ):

            stripped = result.strip()

            if not stripped:

                return []

            decoded = json.loads(
                stripped
            )

            if isinstance(
                decoded,
                list
            ):

                return decoded

            if isinstance(
                decoded,
                dict
            ):

                return [
                    decoded
                ]

        raise ValueError(
            "Unsupported result type: "
            f"{type(result).__name__}"
        )

    # =========================================================
    # РАЗБОР КОНФИГУРАЦИИ
    # =========================================================

    def collect_settings(
        self,
        files: Dict[str, str],
    ) -> Dict[str, Any]:

        unsafe_entries = []
        allow_root_entries = []
        user_entries = []

        for path, content in files.items():

            for line_number, line in self.config_lines(
                content
            ):

                key, value = self.split_directive(
                    line
                )

                if key is None:

                    continue

                lowered = key.lower()

                entry = {

                    "file": path,

                    "line": line_number,

                    "value": value.strip(),
                }

                if lowered == "unsafeuserparameters":

                    unsafe_entries.append(
                        entry
                    )

                elif lowered == "allowroot":

                    allow_root_entries.append(
                        entry
                    )

                elif lowered == "user":

                    user_entries.append(
                        entry
                    )

        unsafe_effective = False

        if unsafe_entries:

            unsafe_effective = self.as_bool(
                unsafe_entries[-1][
                    "value"
                ]
            )

        allow_root_effective = False

        if allow_root_entries:

            allow_root_effective = self.as_bool(
                allow_root_entries[-1][
                    "value"
                ]
            )

        effective_user = None

        if user_entries:

            effective_user = user_entries[-1][
                "value"
            ]

        return {

            "effective_unsafe_user_parameters": (
                unsafe_effective
            ),

            "unsafe_user_parameters_entries": (
                unsafe_entries
            ),

            "effective_allow_root": (
                allow_root_effective
            ),

            "allow_root_entries": (
                allow_root_entries
            ),

            "effective_user": (
                effective_user
            ),

            "user_entries": (
                user_entries
            ),
        }

    def collect_user_parameters(
        self,
        files: Dict[str, str],
    ) -> List[Dict[str, Any]]:

        result = []

        for path, content in files.items():

            for line_number, line in self.config_lines(
                content
            ):

                key, value = self.split_directive(
                    line
                )

                if key is None:

                    continue

                if key.lower() != "userparameter":

                    continue

                item_key, command = self.split_user_parameter(
                    value
                )

                if item_key is None:

                    result.append(
                        {
                            "file": path,

                            "line": line_number,

                            "key": "",

                            "command": self.redact(
                                value
                            ),

                            "flexible": False,

                            "arguments": [],

                            "parse_error": (
                                "Не удалось разделить "
                                "ключ и команду"
                            ),
                        }
                    )

                    continue

                arguments = sorted(
                    set(
                        re.findall(
                            r"\$([1-9])",
                            command,
                        )
                    )
                )

                result.append(
                    {
                        "file": path,

                        "line": line_number,

                        "key": item_key,

                        "command": self.redact(
                            command
                        ),

                        "flexible": (
                            "[*]" in item_key
                        ),

                        "arguments": arguments,

                        "parse_error": None,
                    }
                )

        return result

    def extract_includes(
        self,
        content: str,
        source_path: str,
    ) -> List[str]:

        includes = []

        for _, line in self.config_lines(
            content
        ):

            key, value = self.split_directive(
                line
            )

            if key is None:

                continue

            if key.lower() != "include":

                continue

            include_value = (
                value.strip()
                .strip('"')
                .strip("'")
            )

            if not include_value:

                continue

            include_value = self.resolve_relative_include(
                source_path=source_path,
                include_path=include_value,
            )

            if (
                "*" in include_value
                or "?" in include_value
            ):

                directory = self.dirname(
                    include_value
                )

                if directory:

                    includes.append(
                        directory
                    )

                continue

            includes.append(
                include_value
            )

        return self.unique_paths(
            includes
        )

    # =========================================================
    # АНАЛИЗ ГЛОБАЛЬНЫХ НАСТРОЕК
    # =========================================================

    def analyse_global_settings(
        self,
        settings: Dict[str, Any],
    ) -> List[Dict[str, Any]]:

        findings = []

        if settings[
            "effective_unsafe_user_parameters"
        ]:

            entries = settings[
                "unsafe_user_parameters_entries"
            ]

            effective_entry = (

                entries[-1]

                if entries

                else {}
            )

            findings.append(
                self.finding(
                    severity="high",

                    category="unsafe_arguments",

                    title=(
                        "UnsafeUserParameters включён"
                    ),

                    description=(
                        "Агент разрешает передавать в "
                        "аргументах гибких UserParameter "
                        "символы, которые по умолчанию "
                        "блокируются. При небезопасной "
                        "подстановке $1…$9 это повышает "
                        "риск изменения выполняемой команды."
                    ),

                    recommendation=(
                        "Установить "
                        "UnsafeUserParameters=0. "
                        "Допустимые значения проверять "
                        "внутри скрипта по строгому allowlist."
                    ),

                    file=effective_entry.get(
                        "file",
                        ""
                    ),

                    line=effective_entry.get(
                        "line",
                        0
                    ),
                )
            )

        if settings[
            "effective_allow_root"
        ]:

            entries = settings[
                "allow_root_entries"
            ]

            effective_entry = (

                entries[-1]

                if entries

                else {}
            )

            findings.append(
                self.finding(
                    severity="critical",

                    category="privileges",

                    title=(
                        "Zabbix Agent может работать от root"
                    ),

                    description=(
                        "AllowRoot=1 допускает запуск "
                        "агента с правами root. Ошибка в "
                        "UserParameter в таком случае может "
                        "привести к выполнению команды с "
                        "максимальными привилегиями."
                    ),

                    recommendation=(
                        "Запускать агент от отдельной "
                        "непривилегированной учётной записи."
                    ),

                    file=effective_entry.get(
                        "file",
                        ""
                    ),

                    line=effective_entry.get(
                        "line",
                        0
                    ),
                )
            )

        user = settings.get(
            "effective_user"
        )

        if user and user.strip().lower() in {

            "root",
            "administrator",
            "system",
            "localsystem",
            "nt authority\\system",

        }:

            findings.append(
                self.finding(
                    severity="critical",

                    category="privileges",

                    title=(
                        "Указана привилегированная "
                        "учётная запись"
                    ),

                    description=(
                        "Параметр User указывает на "
                        "привилегированную учётную запись: "
                        f"{user}."
                    ),

                    recommendation=(
                        "Использовать отдельную сервисную "
                        "учётную запись с минимальными правами."
                    ),
                )
            )

        return findings

    # =========================================================
    # АНАЛИЗ USERPARAMETER
    # =========================================================

    def analyse_parameter(
        self,
        parameter: Dict[str, Any],
        unsafe_enabled: bool,
    ) -> List[Dict[str, Any]]:

        findings = []

        file = parameter.get(
            "file",
            ""
        )

        line = parameter.get(
            "line",
            0
        )

        item_key = parameter.get(
            "key",
            ""
        )

        command = parameter.get(
            "command",
            ""
        )

        flexible = parameter.get(
            "flexible",
            False
        )

        arguments = parameter.get(
            "arguments",
            []
        )

        if parameter.get(
            "parse_error"
        ):

            findings.append(
                self.finding(
                    severity="medium",

                    category="configuration",

                    title=(
                        "Некорректная директива "
                        "UserParameter"
                    ),

                    description=parameter[
                        "parse_error"
                    ],

                    recommendation=(
                        "Проверить формат "
                        "UserParameter=<key>,<command>."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

            return findings

        if flexible:

            severity = (

                "high"

                if unsafe_enabled and arguments

                else "medium"
            )

            argument_text = (

                ", ".join(
                    "$" + value

                    for value in arguments
                )

                if arguments

                else "не обнаружены"
            )

            findings.append(
                self.finding(
                    severity=severity,

                    category="flexible_parameter",

                    title=(
                        "Обнаружен гибкий UserParameter"
                    ),

                    description=(
                        f"Ключ {item_key} принимает "
                        "значения из item key. "
                        "Позиционные подстановки: "
                        f"{argument_text}."
                    ),

                    recommendation=(
                        "Каждый аргумент проверять по "
                        "allowlist: ожидаемый тип, длина "
                        "и допустимый набор символов."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        interpreter = self.detect_interpreter(
            command
        )

        if interpreter and arguments:

            severity = (

                "critical"

                if unsafe_enabled

                else "high"
            )

            findings.append(
                self.finding(
                    severity=severity,

                    category="command_interpreter",

                    title=(
                        "Аргументы передаются в "
                        "командный интерпретатор"
                    ),

                    description=(
                        f"Команда использует интерпретатор "
                        f"{interpreter} и содержит "
                        "позиционные аргументы. Ошибка "
                        "валидации или quoting может "
                        "изменить выполняемую команду."
                    ),

                    recommendation=(
                        "Не передавать внешние аргументы "
                        "напрямую в cmd /c, "
                        "PowerShell -Command, sh -c "
                        "или eval. Использовать фиксированный "
                        "wrapper-скрипт с allowlist."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        dangerous_features = self.detect_dangerous_features(
            command
        )

        for feature in dangerous_features:

            findings.append(
                self.finding(
                    severity=(

                        "critical"

                        if arguments

                        else "high"
                    ),

                    category="dynamic_execution",

                    title=(
                        f"Динамическое выполнение: "
                        f"{feature}"
                    ),

                    description=(
                        "Команда содержит механизм "
                        "динамического выполнения. При "
                        "попадании внешнего значения в "
                        "командную строку риск значительно "
                        "возрастает."
                    ),

                    recommendation=(
                        "Удалить динамическое выполнение. "
                        "Использовать фиксированные операции "
                        "и типизированные аргументы."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        unquoted = self.find_unquoted_arguments(
            command
        )

        if unquoted:

            findings.append(
                self.finding(
                    severity=(

                        "critical"

                        if unsafe_enabled

                        else "high"
                    ),

                    category="quoting",

                    title=(
                        "Позиционные параметры "
                        "не заключены в кавычки"
                    ),

                    description=(
                        "Без корректного quoting значение "
                        "может быть разделено на несколько "
                        "аргументов или интерпретировано "
                        "оболочкой. Параметры: "
                        f"{', '.join(unquoted)}."
                    ),

                    recommendation=(
                        "Не собирать командную строку через "
                        "простую подстановку. Проверять "
                        "аргументы внутри отдельного скрипта."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        if arguments and self.has_shell_operators(
            command
        ):

            findings.append(
                self.finding(
                    severity=(

                        "critical"

                        if unsafe_enabled

                        else "high"
                    ),

                    category="shell_operators",

                    title=(
                        "Shell-операторы и внешние параметры"
                    ),

                    description=(
                        "Команда одновременно содержит "
                        "позиционные параметры и операторы "
                        "конвейера, перенаправления либо "
                        "последовательного выполнения."
                    ),

                    recommendation=(
                        "Вынести логику в отдельный "
                        "скрипт с жёсткой проверкой "
                        "аргументов."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        if self.uses_writable_path(
            command
        ):

            findings.append(
                self.finding(
                    severity="high",

                    category="writable_path",

                    title=(
                        "Исполняемый файл расположен "
                        "в рискованном каталоге"
                    ),

                    description=(
                        "Команда ссылается на путь, "
                        "который часто доступен на запись "
                        "обычным пользователям или "
                        "приложениям."
                    ),

                    recommendation=(
                        "Размещать скрипты в каталоге, "
                        "доступном на запись только "
                        "администраторам или root. "
                        "Проверить владельца и ACL."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        executable = self.first_executable(
            command
        )

        if executable and self.is_relative_executable(
            executable
        ):

            findings.append(
                self.finding(
                    severity="medium",

                    category="path_resolution",

                    title=(
                        "Используется относительный путь"
                    ),

                    description=(
                        "Исполняемый файл указан без "
                        "абсолютного пути: "
                        f"{executable}. Результат зависит "
                        "от PATH и рабочего каталога службы."
                    ),

                    recommendation=(
                        "Указать абсолютный путь к "
                        "доверенному исполняемому файлу."
                    ),

                    file=file,

                    line=line,

                    item_key=item_key,
                )
            )

        return self.deduplicate_findings(
            findings
        )

    def analyse_duplicates(
        self,
        duplicates: Dict[
            str,
            List[Dict[str, Any]],
        ],
    ) -> List[Dict[str, Any]]:

        findings = []

        for key, entries in duplicates.items():

            locations = ", ".join(

                f"{entry['file']}:{entry['line']}"

                for entry in entries
            )

            findings.append(
                self.finding(
                    severity="medium",

                    category="duplicate_key",

                    title=(
                        "Дублирующийся UserParameter"
                    ),

                    description=(
                        f"Ключ {key} определён "
                        f"несколько раз: {locations}."
                    ),

                    recommendation=(
                        "Оставить одно однозначное "
                        "определение ключа."
                    ),

                    item_key=key,
                )
            )

        return findings

    # =========================================================
    # ДЕТЕКТИРОВАНИЕ КОНСТРУКЦИЙ
    # =========================================================

    def detect_interpreter(
        self,
        command: str,
    ) -> Optional[str]:

        for name, pattern in self.INTERPRETER_PATTERNS:

            if pattern.search(
                command
            ):

                return name

        return None

    def detect_dangerous_features(
        self,
        command: str,
    ) -> List[str]:

        result = []

        for name, pattern in self.DANGEROUS_COMMAND_PATTERNS:

            if pattern.search(
                command
            ):

                result.append(
                    name
                )

        return result

    def has_shell_operators(
        self,
        command: str,
    ) -> bool:

        cleaned = self.remove_quoted_text(
            command
        )

        return bool(
            re.search(
                r"(?:&&|\|\||[|;<>`])",
                cleaned,
            )
        )

    def find_unquoted_arguments(
        self,
        command: str,
    ) -> List[str]:

        result = []

        for match in re.finditer(
            r"\$[1-9]",
            command
        ):

            position = match.start()

            if not self.position_is_quoted(
                command,
                position,
            ):

                result.append(
                    match.group(0)
                )

        return sorted(
            set(
                result
            )
        )

    def position_is_quoted(
        self,
        text: str,
        position: int,
    ) -> bool:

        single = False
        double = False
        escaped = False

        for character in text[
            :position
        ]:

            if escaped:

                escaped = False

                continue

            if character == "\\":

                escaped = True

                continue

            if (
                character == "'"
                and not double
            ):

                single = not single

            elif (
                character == '"'
                and not single
            ):

                double = not double

        return single or double

    def remove_quoted_text(
        self,
        text: str,
    ) -> str:

        output = []

        single = False
        double = False
        escaped = False

        for character in text:

            if escaped:

                escaped = False

                output.append(
                    " "
                )

                continue

            if character == "\\":

                escaped = True

                output.append(
                    " "
                )

                continue

            if (
                character == "'"
                and not double
            ):

                single = not single

                output.append(
                    " "
                )

                continue

            if (
                character == '"'
                and not single
            ):

                double = not double

                output.append(
                    " "
                )

                continue

            output.append(

                " "

                if single or double

                else character
            )

        return "".join(
            output
        )

    def uses_writable_path(
        self,
        command: str,
    ) -> bool:

        return any(

            pattern.search(
                command
            )

            for pattern in self.WRITABLE_PATH_PATTERNS
        )

    def first_executable(
        self,
        command: str,
    ) -> Optional[str]:

        stripped = command.strip()

        if not stripped:

            return None

        if stripped[0] in {

            '"',
            "'",

        }:

            quote = stripped[0]

            end = stripped.find(
                quote,
                1
            )

            if end > 1:

                return stripped[
                    1:end
                ]

        return stripped.split()[0]

    def is_relative_executable(
        self,
        executable: str,
    ) -> bool:

        lowered = executable.lower()

        builtins = {

            "cmd",
            "cmd.exe",

            "powershell",
            "powershell.exe",

            "pwsh",
            "pwsh.exe",

            "sh",
            "bash",

            "python",
            "python3",

            "perl",
            "ruby",
        }

        if lowered in builtins:

            return True

        if re.match(
            r"^[a-zA-Z]:[\\/]",
            executable
        ):

            return False

        if executable.startswith(
            (
                "/",
                "\\",
            )
        ):

            return False

        if executable.startswith(
            (
                "%",
                "$",
            )
        ):

            return False

        return True

    # =========================================================
    # ВЫВОД ОДНОГО АГЕНТА
    # =========================================================

    def print_report(
        self,
        report: Dict[str, Any],
    ) -> None:

        summary = report.get(
            "summary",
            {}
        )

        settings = report.get(
            "settings",
            {}
        )

        parameters = report.get(
            "user_parameters",
            []
        )

        findings = report.get(
            "findings",
            []
        )

        self.print_header(
            f"USER PARAMETERS AUDIT — "
            f"{report.get('host', '')}"
        )

        host_error = summary.get(
            "host_error"
        )

        if host_error:

            print(
                "[ERROR] Не удалось проверить агент"
            )

            print(
                f"Причина: {host_error}"
            )

            self.print_host_errors(
                report
            )

            return

        unsafe_enabled = settings.get(
            "effective_unsafe_user_parameters",
            False,
        )

        print(
            "UnsafeUserParameters: "
            + (
                "ENABLED"

                if unsafe_enabled

                else "disabled"
            )
        )

        print(
            f"Прочитано файлов: "
            f"{summary.get('files_read', 0)}"
        )

        print(
            f"Найдено UserParameter: "
            f"{len(parameters)}"
        )

        if not parameters:

            print()

            print(
                "UserParameter не обнаружены."
            )

            self.print_global_host_findings(
                report=report,
                parameters=parameters,
            )

            self.print_host_errors(
                report
            )

            return

        self.print_parameters(
            parameters=parameters,
            findings=findings,
            unsafe_enabled=unsafe_enabled,
        )

        self.print_global_host_findings(
            report=report,
            parameters=parameters,
        )

        self.print_host_errors(
            report
        )

        print()

    # =========================================================
    # ВЫВОД ВСЕХ АГЕНТОВ
    # =========================================================

    def print_global_report(
        self,
        reports: Dict[str, Dict[str, Any]],
    ) -> None:

        global_summary = self.make_global_summary(
            reports
        )

        self.print_header(
            "USER PARAMETERS AUDIT — ALL AGENTS"
        )

        print(
            f"Агентов проверено:         "
            f"{global_summary['hosts_total']}"
        )

        print(
            f"Успешно:                   "
            f"{global_summary['hosts_successful']}"
        )

        print(
            f"С ошибкой:                 "
            f"{global_summary['hosts_failed']}"
        )

        print(
            f"UnsafeUserParameters=1:    "
            f"{global_summary['hosts_unsafe_enabled']}"
        )

        print(
            f"Найдено UserParameter:     "
            f"{global_summary['user_parameters']}"
        )

        print(
            f"Критических:               "
            f"{global_summary['critical']}"
        )

        print(
            f"Высоких:                   "
            f"{global_summary['high']}"
        )

        print(
            f"Средних:                   "
            f"{global_summary['medium']}"
        )

        for host, report in reports.items():

            summary = report.get(
                "summary",
                {}
            )

            settings = report.get(
                "settings",
                {}
            )

            parameters = report.get(
                "user_parameters",
                []
            )

            findings = report.get(
                "findings",
                []
            )

            self.print_header(
                host
            )

            host_error = summary.get(
                "host_error"
            )

            if host_error:

                print(
                    "[ERROR] Не удалось проверить агент"
                )

                print(
                    f"Причина: {host_error}"
                )

                self.print_host_errors(
                    report
                )

                continue

            unsafe_enabled = settings.get(
                "effective_unsafe_user_parameters",
                False,
            )

            print(
                "UnsafeUserParameters: "
                + (
                    "ENABLED"

                    if unsafe_enabled

                    else "disabled"
                )
            )

            print(
                f"Найдено UserParameter: "
                f"{len(parameters)}"
            )

            if not parameters:

                print()

                if summary.get(
                    "read_errors",
                    0
                ):

                    print(
                        "[WARNING] UserParameter не найдены, "
                        "но не все конфигурации удалось прочитать."
                    )

                else:

                    print(
                        "UserParameter не обнаружены."
                    )

                self.print_global_host_findings(
                    report=report,
                    parameters=parameters,
                )

                self.print_host_errors(
                    report
                )

                continue

            self.print_parameters(
                parameters=parameters,
                findings=findings,
                unsafe_enabled=unsafe_enabled,
            )

            self.print_global_host_findings(
                report=report,
                parameters=parameters,
            )

            self.print_host_errors(
                report
            )

        print()

    # =========================================================
    # ВЫВОД USERPARAMETER
    # =========================================================

    def print_parameters(
        self,
        parameters: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        unsafe_enabled: bool,
    ) -> None:

        for number, parameter in enumerate(
            parameters,
            start=1,
        ):

            item_key = parameter.get(
                "key",
                ""
            )

            command = parameter.get(
                "command",
                ""
            )

            parameter_findings = self.get_parameter_findings(
                parameter=parameter,
                findings=findings,
            )

            severity = self.get_parameter_severity(
                parameter=parameter,
                parameter_findings=parameter_findings,
                unsafe_enabled=unsafe_enabled,
            )

            severity_label = self.severity_label(
                severity
            )

            print()
            print(
                "-" * 70
            )

            print(
                f"[{number}] "
                f"[{severity.upper()}] "
                f"{severity_label}"
            )

            print(
                "-" * 70
            )

            print()
            print(
                "Параметр:"
            )

            print(
                f"  UserParameter="
                f"{item_key},{command}"
            )

            print()
            print(
                "Ключ:"
            )

            print(
                f"  {item_key or '<не определён>'}"
            )

            print()
            print(
                "Команда:"
            )

            print(
                f"  {command or '<не определена>'}"
            )

            print()
            print(
                "Тип:"
            )

            print(
                "  "
                + (
                    "гибкий UserParameter"

                    if parameter.get(
                        "flexible"
                    )

                    else "фиксированный UserParameter"
                )
            )

            arguments = parameter.get(
                "arguments",
                []
            )

            if arguments:

                print()
                print(
                    "Позиционные аргументы:"
                )

                print(
                    "  "
                    + ", ".join(

                        "$" + value

                        for value in arguments
                    )
                )

            source_file = parameter.get(
                "file",
                ""
            )

            source_line = parameter.get(
                "line",
                0
            )

            if source_file:

                location = source_file

                if source_line:

                    location += (
                        f":{source_line}"
                    )

                print()
                print(
                    "Расположение:"
                )

                print(
                    f"  {location}"
                )

            if parameter_findings:

                print()
                print(
                    "Обнаруженные риски:"
                )

                for finding_number, finding in enumerate(
                    parameter_findings,
                    start=1,
                ):

                    finding_severity = finding.get(
                        "severity",
                        "info"
                    )

                    print(
                        f"  {finding_number}. "
                        f"[{finding_severity.upper()}] "
                        f"{finding.get('title', '')}"
                    )

                    description = finding.get(
                        "description",
                        ""
                    )

                    if description:

                        print(
                            f"     {description}"
                        )

                    recommendation = finding.get(
                        "recommendation",
                        ""
                    )

                    if recommendation:

                        print(
                            f"     Рекомендация: "
                            f"{recommendation}"
                        )

            else:

                print()
                print(
                    "Обнаруженные риски:"
                )

                print(
                    "  Явные опасные конструкции "
                    "не обнаружены."
                )

    # =========================================================
    # ПРИВЯЗКА FINDINGS К USERPARAMETER
    # =========================================================

    def get_parameter_findings(
        self,
        parameter: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:

        parameter_key = (
            parameter.get(
                "key",
                ""
            )
            .strip()
            .lower()
        )

        parameter_file = self.normalize_path(
            parameter.get(
                "file",
                ""
            )
        )

        parameter_line = parameter.get(
            "line",
            0
        )

        result = []

        for finding in findings:

            finding_key = (
                finding.get(
                    "item_key",
                    ""
                )
                .strip()
                .lower()
            )

            finding_file = self.normalize_path(
                finding.get(
                    "file",
                    ""
                )
            )

            finding_line = finding.get(
                "line",
                0
            )

            key_matches = (
                bool(parameter_key)
                and finding_key == parameter_key
            )

            location_matches = (
                bool(parameter_file)
                and finding_file == parameter_file
                and (
                    not parameter_line
                    or not finding_line
                    or parameter_line == finding_line
                )
            )

            if key_matches or location_matches:

                result.append(
                    finding
                )

        return self.deduplicate_findings(
            result
        )

    def get_parameter_severity(
        self,
        parameter: Dict[str, Any],
        parameter_findings: List[Dict[str, Any]],
        unsafe_enabled: bool,
    ) -> str:

        severities = [

            finding.get(
                "severity",
                "info"
            )

            for finding in parameter_findings
        ]

        if severities:

            return min(
                severities,
                key=self.severity_order,
            )

        if (
            unsafe_enabled
            and parameter.get(
                "flexible"
            )
            and parameter.get(
                "arguments"
            )
        ):

            return "high"

        if parameter.get(
            "flexible"
        ):

            return "medium"

        return "info"

    def severity_label(
        self,
        severity: str,
    ) -> str:

        labels = {

            "critical": (
                "КРИТИЧЕСКИЙ УРОВЕНЬ"
            ),

            "high": (
                "ВЫСОКИЙ УРОВЕНЬ"
            ),

            "medium": (
                "СРЕДНИЙ УРОВЕНЬ"
            ),

            "low": (
                "НИЗКИЙ УРОВЕНЬ"
            ),

            "info": (
                "ИНФОРМАЦИОННЫЙ УРОВЕНЬ"
            ),
        }

        return labels.get(
            severity,
            severity.upper()
        )

    # =========================================================
    # ОБЩИЕ FINDINGS ХОСТА
    # =========================================================

    def print_global_host_findings(
        self,
        report: Dict[str, Any],
        parameters: List[Dict[str, Any]],
    ) -> None:

        findings = report.get(
            "findings",
            []
        )

        parameter_keys = {

            parameter.get(
                "key",
                ""
            ).strip().lower()

            for parameter in parameters

            if parameter.get(
                "key"
            )
        }

        parameter_locations = {

            (
                self.normalize_path(
                    parameter.get(
                        "file",
                        ""
                    )
                ),

                parameter.get(
                    "line",
                    0
                ),
            )

            for parameter in parameters
        }

        global_findings = []

        for finding in findings:

            item_key = (
                finding.get(
                    "item_key",
                    ""
                )
                .strip()
                .lower()
            )

            finding_location = (

                self.normalize_path(
                    finding.get(
                        "file",
                        ""
                    )
                ),

                finding.get(
                    "line",
                    0
                ),
            )

            if (
                item_key
                and item_key in parameter_keys
            ):

                continue

            if finding_location in parameter_locations:

                continue

            global_findings.append(
                finding
            )

        if not global_findings:

            return

        print()
        print(
            "-" * 70
        )

        print(
            "ОБЩИЕ ЗАМЕЧАНИЯ КОНФИГУРАЦИИ"
        )

        print(
            "-" * 70
        )

        for number, finding in enumerate(
            global_findings,
            start=1,
        ):

            severity = finding.get(
                "severity",
                "info"
            )

            print(
                f"[{number}] "
                f"[{severity.upper()}] "
                f"{finding.get('title', '')}"
            )

            description = finding.get(
                "description",
                ""
            )

            if description:

                print(
                    f"    Риск: {description}"
                )

            recommendation = finding.get(
                "recommendation",
                ""
            )

            if recommendation:

                print(
                    f"    Исправление: "
                    f"{recommendation}"
                )

            location = finding.get(
                "file",
                ""
            )

            if location:

                if finding.get(
                    "line"
                ):

                    location += (
                        f":{finding['line']}"
                    )

                print(
                    f"    Файл: {location}"
                )

            print()

    def print_host_errors(
        self,
        report: Dict[str, Any],
    ) -> None:

        errors = report.get(
            "errors",
            []
        )

        if not errors:

            return

        print()
        print(
            "-" * 70
        )

        print(
            "ОШИБКИ ЧТЕНИЯ"
        )

        print(
            "-" * 70
        )

        for error in errors:

            path = error.get(
                "path",
                ""
            )

            message = error.get(
                "error",
                ""
            )

            if path:

                print(
                    f"  {path}: {message}"
                )

            else:

                print(
                    f"  {message}"
                )

    # =========================================================
    # СВОДКА
    # =========================================================

    def make_global_summary(
        self,
        reports: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:

        summary = {

            "hosts_total": len(
                reports
            ),

            "hosts_successful": 0,

            "hosts_failed": 0,

            "hosts_with_findings": 0,

            "hosts_unsafe_enabled": 0,

            "files_read": 0,

            "user_parameters": 0,

            "flexible_parameters": 0,

            "critical": 0,

            "high": 0,

            "medium": 0,

            "low": 0,

            "info": 0,

            "read_errors": 0,
        }

        for report in reports.values():

            host_summary = report.get(
                "summary",
                {}
            )

            if host_summary.get(
                "host_error"
            ):

                summary[
                    "hosts_failed"
                ] += 1

            else:

                summary[
                    "hosts_successful"
                ] += 1

            if (
                host_summary.get(
                    "critical",
                    0
                )
                or host_summary.get(
                    "high",
                    0
                )
                or host_summary.get(
                    "medium",
                    0
                )
            ):

                summary[
                    "hosts_with_findings"
                ] += 1

            if host_summary.get(
                "unsafe_user_parameters"
            ):

                summary[
                    "hosts_unsafe_enabled"
                ] += 1

            for field in (

                "files_read",

                "user_parameters",

                "flexible_parameters",

                "critical",

                "high",

                "medium",

                "low",

                "info",

                "read_errors",

            ):

                summary[field] += int(
                    host_summary.get(
                        field,
                        0
                    )
                )

        return summary

    def make_summary(
        self,
        files: Dict[str, str],
        parameters: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        errors: List[Dict[str, str]],
        settings: Dict[str, Any],
    ) -> Dict[str, Any]:

        counts = {

            "critical": 0,

            "high": 0,

            "medium": 0,

            "low": 0,

            "info": 0,
        }

        for finding in findings:

            severity = finding.get(
                "severity",
                "info"
            )

            counts[severity] = (
                counts.get(
                    severity,
                    0
                )
                + 1
            )

        return {

            "files_read": len(
                files
            ),

            "user_parameters": len(
                parameters
            ),

            "flexible_parameters": sum(

                1

                for parameter in parameters

                if parameter.get(
                    "flexible"
                )
            ),

            "unsafe_user_parameters": settings[
                "effective_unsafe_user_parameters"
            ],

            "read_errors": len(
                errors
            ),

            **counts,
        }

    def report_status(
        self,
        summary: Dict[str, Any],
    ) -> str:

        if summary.get(
            "critical",
            0
        ):

            return (
                "CRITICAL "
                f"({summary['critical']})"
            )

        if summary.get(
            "high",
            0
        ):

            return (
                "HIGH "
                f"({summary['high']})"
            )

        if summary.get(
            "medium",
            0
        ):

            return (
                "MEDIUM "
                f"({summary['medium']})"
            )

        if summary.get(
            "read_errors",
            0
        ):

            return (
                "READ ERRORS "
                f"({summary['read_errors']})"
            )

        return "OK"

    # =========================================================
    # FINDING HELPERS
    # =========================================================

    def finding(
        self,
        severity: str,
        category: str,
        title: str,
        description: str,
        recommendation: str,
        file: str = "",
        line: int = 0,
        item_key: str = "",
    ) -> Dict[str, Any]:

        return {

            "severity": severity,

            "category": category,

            "title": title,

            "description": description,

            "recommendation": recommendation,

            "file": file,

            "line": line,

            "item_key": item_key,
        }

    def deduplicate_findings(
        self,
        findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:

        result = []
        seen = set()

        for finding in findings:

            identity = (

                finding.get(
                    "severity"
                ),

                finding.get(
                    "category"
                ),

                finding.get(
                    "title"
                ),

                finding.get(
                    "file"
                ),

                finding.get(
                    "line"
                ),

                finding.get(
                    "item_key"
                ),
            )

            if identity in seen:

                continue

            seen.add(
                identity
            )

            result.append(
                finding
            )

        return result

    def severity_order(
        self,
        severity: str,
    ) -> int:

        return {

            "critical": 0,

            "high": 1,

            "medium": 2,

            "low": 3,

            "info": 4,

        }.get(
            severity,
            5
        )

    # =========================================================
    # РАЗБОР АРГУМЕНТОВ
    # =========================================================

    def parse_args(
        self,
        args: Iterable[str],
    ) -> Dict[str, str]:

        result = {}

        for argument in args:

            if "=" not in argument:

                continue

            key, value = argument.split(
                "=",
                1,
            )

            result[
                key.strip().lower()
            ] = value.strip()

        return result

    def parse_paths(
        self,
        value: Optional[str],
    ) -> List[str]:

        if not value:

            return []

        return [

            item.strip()
            .strip('"')
            .strip("'")

            for item in value.split(",")

            if item.strip()
        ]

    # =========================================================
    # РАЗБОР СТРОК КОНФИГУРАЦИИ
    # =========================================================

    def config_lines(
        self,
        content: str,
    ) -> Iterable[
        Tuple[int, str]
    ]:

        for number, raw_line in enumerate(
            content.splitlines(),
            start=1,
        ):

            line = raw_line.strip()

            if not line:

                continue

            if line.startswith(
                "#"
            ):

                continue

            yield number, line

    def split_directive(
        self,
        line: str,
    ) -> Tuple[
        Optional[str],
        str,
    ]:

        if "=" not in line:

            return None, ""

        key, value = line.split(
            "=",
            1,
        )

        return (
            key.strip(),
            value.strip(),
        )

    def split_user_parameter(
        self,
        value: str,
    ) -> Tuple[
        Optional[str],
        str,
    ]:

        if "," not in value:

            return None, value

        key, command = value.split(
            ",",
            1,
        )

        key = key.strip()
        command = command.strip()

        if not key or not command:

            return None, value

        return key, command

    def find_duplicate_keys(
        self,
        parameters: List[Dict[str, Any]],
    ) -> Dict[
        str,
        List[Dict[str, Any]],
    ]:

        grouped = {}

        for parameter in parameters:

            key = parameter.get(
                "key"
            )

            if not key:

                continue

            grouped.setdefault(
                key.lower(),
                [],
            ).append(
                parameter
            )

        return {

            entries[0]["key"]: entries

            for entries in grouped.values()

            if len(entries) > 1
        }

    # =========================================================
    # PATH HELPERS
    # =========================================================

    def resolve_relative_include(
        self,
        source_path: str,
        include_path: str,
    ) -> str:

        if self.is_absolute_path(
            include_path
        ):

            return include_path

        parent = self.dirname(
            source_path
        )

        if not parent:

            return include_path

        return self.join_path(
            parent,
            include_path,
        )

    def enqueue_path(
        self,
        path: str,
        queued: List[str],
        processed_paths: Set[str],
    ) -> None:

        cleaned = (
            path.strip()
            .strip('"')
            .strip("'")
        )

        if not cleaned:

            return

        normalized = self.normalize_path(
            cleaned
        )

        if normalized in processed_paths:

            return

        if any(

            self.normalize_path(
                existing
            ) == normalized

            for existing in queued
        ):

            return

        queued.append(
            cleaned
        )

    def looks_like_config_file(
        self,
        path: str,
    ) -> bool:

        lowered = path.lower()

        return (
            lowered.endswith(
                ".conf"
            )
            or lowered.endswith(
                ".cfg"
            )
        )

    def normalize_path(
        self,
        path: str,
    ) -> str:

        return str(
            path or ""
        ).rstrip(
            "\\/"
        ).lower()

    def unique_paths(
        self,
        paths: Iterable[str],
    ) -> List[str]:

        result = []
        seen = set()

        for path in paths:

            normalized = self.normalize_path(
                path
            )

            if normalized in seen:

                continue

            seen.add(
                normalized
            )

            result.append(
                path
            )

        return result

    def escape_key_string(
        self,
        value: str,
    ) -> str:

        return value.replace(
            '"',
            '\\"',
        )

    def dirname(
        self,
        path: str,
    ) -> str:

        if re.match(
            r"^[a-zA-Z]:[\\/]",
            path
        ):

            return ntpath.dirname(
                path
            )

        return posixpath.dirname(
            path
        )

    def join_path(
        self,
        parent: str,
        child: str,
    ) -> str:

        if re.match(
            r"^[a-zA-Z]:[\\/]",
            parent
        ):

            return ntpath.normpath(
                ntpath.join(
                    parent,
                    child,
                )
            )

        return posixpath.normpath(
            posixpath.join(
                parent,
                child,
            )
        )

    def is_absolute_path(
        self,
        path: str,
    ) -> bool:

        return bool(

            re.match(
                r"^[a-zA-Z]:[\\/]",
                path
            )

            or path.startswith(
                "/"
            )

            or path.startswith(
                "\\\\"
            )
        )

    # =========================================================
    # ПРОЧИЕ HELPERS
    # =========================================================

    def dict_value(
        self,
        item: Dict[str, Any],
        *names: str,
    ) -> Any:

        lowered = {

            str(key).lower(): value

            for key, value in item.items()
        }

        for name in names:

            if name in item:

                return item[
                    name
                ]

            if name.lower() in lowered:

                return lowered[
                    name.lower()
                ]

        return None

    def as_bool(
        self,
        value: Any,
    ) -> bool:

        return str(
            value
        ).strip().lower() in {

            "1",
            "true",
            "yes",
            "on",
            "enabled",
        }

    def redact(
        self,
        value: str,
    ) -> str:

        result = value

        for pattern in self.SECRET_PATTERNS:

            result = pattern.sub(

                lambda match: (
                    f"{match.group(1)}=<redacted>"
                ),

                result,
            )

        if len(result) > 500:

            result = (
                result[:497]
                + "..."
            )

        return result

    def print_header(
        self,
        title: str,
    ) -> None:

        print()
        print(
            "=" * 70
        )
        print(
            title
        )
        print(
            "=" * 70
        )
