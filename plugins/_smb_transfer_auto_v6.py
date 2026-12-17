from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional, Tuple

from core.paths import (
    DOWNLOADS_DIR, SMB_AUDIT_LOG, SMB_STAGE_DIR, ensure_directories,
)

MODULE_VERSION = "2026.07.14-auto-smb-v6"

class TransferError(RuntimeError):
    pass

@dataclass(frozen=True)
class TransferOptions:
    timeout: int = 300
    overwrite: bool = False

@dataclass(frozen=True)
class HostTarget:
    hostid: str
    technical_name: str
    visible_name: str
    address: str

class ProjectPaths:
    """Compatibility facade backed by writable per-user application paths."""

    RUNTIME = SMB_STAGE_DIR
    DOWNLOADS = DOWNLOADS_DIR
    AUDIT_LOG = SMB_AUDIT_LOG

    @classmethod
    def prepare(cls) -> None:
        ensure_directories()

class TemporarySMBShare:
    """Start an authenticated temporary Impacket SMB2 share on TCP/445."""

    def __init__(self, directory: Path, bind_ip: str):
        self.directory = Path(directory).resolve()
        self.bind_ip = str(bind_ip)
        token = secrets.token_hex(4).upper()
        self.share_name = f"ZBX{token}"
        self.username = f"zbx{secrets.token_hex(4)}"
        self.password = secrets.token_urlsafe(18).replace("-", "A").replace("_", "B")
        self.process: Optional[subprocess.Popen] = None
        self._log_handle = None
        self._server_log = self.directory / ".smbserver.log"

    @property
    def unc_root(self) -> str:
        return rf"\\{self.bind_ip}\{self.share_name}"

    @property
    def smb_url(self) -> str:
        return f"//{self.bind_ip}/{self.share_name}"

    def __enter__(self) -> "TemporarySMBShare":
        self.directory.mkdir(parents=True, exist_ok=True)
        self._ensure_port_available()
        command = self._build_server_command()

        self._log_handle = self._server_log.open("w", encoding="utf-8", errors="replace")
        try:
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=self._log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                text=True,
            )
        except PermissionError as error:
            self._close_log()
            raise TransferError(
                "Cannot start SMB server on TCP/445. Run the tool as root "
                "or grant Python permission to bind privileged ports."
            ) from error
        except OSError as error:
            self._close_log()
            raise TransferError(f"Unable to start Impacket SMB server: {error}") from error

        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                details = self._read_server_log()
                self.stop()
                raise TransferError(
                    "Temporary SMB server exited during startup."
                    + (f" Details: {details}" if details else "")
                )
            if self._port_is_open():
                return self
            time.sleep(0.2)

        details = self._read_server_log()
        self.stop()
        raise TransferError(
            "Temporary SMB server did not start on TCP/445."
            + (f" Details: {details}" if details else "")
        )

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.stop()

    def stop(self) -> None:
        process = self.process
        self.process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        self._close_log()

    def _ensure_port_available(self) -> None:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((self.bind_ip, 445))
        except PermissionError as error:
            raise TransferError(
                f"Permission denied while binding {self.bind_ip}:445. "
                "Run the tool as root."
            ) from error
        except OSError as error:
            if getattr(error, "errno", None) == 98:
                raise TransferError(
                    f"TCP/445 on {self.bind_ip} is already in use. Stop the existing "
                    "SMB/Samba service before running upload/download."
                ) from error
            raise TransferError(f"Cannot bind temporary SMB server: {error}") from error
        finally:
            probe.close()

    def _port_is_open(self) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        try:
            return sock.connect_ex((self.bind_ip, 445)) == 0
        finally:
            sock.close()

    def _build_server_command(self) -> list[str]:
        prefix = self._find_impacket_launcher()
        return prefix + [
            "-smb2support",
            "-username",
            self.username,
            "-password",
            self.password,
            "-ip",
            self.bind_ip,
            self.share_name,
            str(self.directory),
        ]

    @classmethod
    def _find_impacket_launcher(cls) -> list[str]:
        """Return a working command prefix for the Impacket SMB server.

        The Zabbix shell is commonly started from a virtual environment while
        Kali's python3-impacket package is installed only for /usr/bin/python3.
        Never force a system smbserver.py script through sys.executable: probe
        the available launchers and select an interpreter that can import
        impacket.
        """
        failures: list[str] = []

        # Prefer packaged console entry points. Their shebang selects the
        # interpreter for which Impacket was installed.
        direct_candidates: list[Path] = []
        for name in ("impacket-smbserver", "impacket-smbserver.py"):
            resolved = shutil.which(name)
            if resolved:
                direct_candidates.append(Path(resolved))
        direct_candidates.extend((
            Path("/usr/bin/impacket-smbserver"),
            Path("/usr/local/bin/impacket-smbserver"),
        ))

        seen: set[str] = set()
        for candidate in direct_candidates:
            key = str(candidate)
            if key in seen or not candidate.is_file():
                continue
            seen.add(key)
            ok, detail = cls._probe_launcher([key, "-h"])
            if ok:
                return [key]
            failures.append(f"{key}: {detail}")

        # Fall back to the example script, but execute it with a Python that
        # can really import impacket. This fixes system-package + venv setups.
        script_candidates: list[Path] = []
        resolved_script = shutil.which("smbserver.py")
        if resolved_script:
            script_candidates.append(Path(resolved_script))
        script_candidates.extend((
            Path("/usr/share/doc/python3-impacket/examples/smbserver.py"),
            Path("/usr/share/impacket/examples/smbserver.py"),
            Path("/opt/impacket/examples/smbserver.py"),
        ))

        interpreters = cls._python_interpreters_with_impacket(failures)
        seen_scripts: set[str] = set()
        for script in script_candidates:
            script_key = str(script)
            if script_key in seen_scripts or not script.is_file():
                continue
            seen_scripts.add(script_key)
            for interpreter in interpreters:
                ok, detail = cls._probe_launcher(
                    [interpreter, script_key, "-h"]
                )
                if ok:
                    return [interpreter, script_key]
                failures.append(f"{interpreter} {script_key}: {detail}")

        current_python = sys.executable
        details = " | ".join(failures[-8:])
        message = (
            "No working Impacket SMB server launcher was found. "
            f"The project is running with: {current_python}. "
            "Install Impacket into that environment with: "
            f"{current_python} -m pip install impacket; "
            "or install/reinstall the Kali system package: "
            "sudo apt install --reinstall python3-impacket."
        )
        if details:
            message += f" Probe details: {details}"
        raise TransferError(message)

    @classmethod
    def launcher_diagnostics(cls) -> str:
        try:
            command = cls._find_impacket_launcher()
        except TransferError as error:
            return f"unavailable: {error}"
        return shlex.join(command)

    @staticmethod
    def _probe_launcher(command: list[str]) -> tuple[bool, str]:
        try:
            result = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=8,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return False, str(error)

        output = (result.stdout or "").strip()
        lowered = output.lower()
        if "modulenotfounderror" in lowered or "no module named 'impacket'" in lowered:
            return False, "Impacket module is unavailable for this interpreter"
        if "usage" in lowered or "smbserver" in lowered or result.returncode == 0:
            return True, output.splitlines()[-1] if output else "ok"
        compact = " | ".join(output.splitlines()[-3:])
        return False, compact or f"exit code {result.returncode}"

    @classmethod
    def _python_interpreters_with_impacket(cls, failures: list[str]) -> list[str]:
        candidates: list[str] = []
        for value in (
            "/usr/bin/python3",
            shutil.which("python3"),
            getattr(sys, "_base_executable", None),
            sys.executable,
            "/usr/local/bin/python3",
        ):
            if value and value not in candidates and Path(value).is_file():
                candidates.append(str(value))

        working: list[str] = []
        for interpreter in candidates:
            try:
                result = subprocess.run(
                    [interpreter, "-c", "import impacket; print(impacket.__file__)"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=8,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                failures.append(f"{interpreter}: {error}")
                continue

            output = (result.stdout or "").strip()
            if result.returncode == 0:
                working.append(interpreter)
            else:
                compact = " | ".join(output.splitlines()[-2:])
                failures.append(
                    f"{interpreter}: {compact or 'cannot import impacket'}"
                )
        return working

    def _read_server_log(self) -> str:
        self._close_log()
        try:
            text = self._server_log.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
        lines = text.splitlines()
        return " | ".join(lines[-5:])[:1000]

    def _close_log(self) -> None:
        if self._log_handle is not None:
            try:
                self._log_handle.flush()
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None

class TransferSupport:
    OPTION_NAMES = {"timeout", "overwrite"}

    @staticmethod
    def require_host(session) -> str:
        host = getattr(session, "current_host", None)
        if not host:
            raise TransferError("No host selected. Use: use <host>")
        return str(host)

    @classmethod
    def parse_upload_args(cls, args: Iterable[str]) -> Tuple[str, str, TransferOptions]:
        tokens, options = cls._extract_options(args)
        source, destination = cls._split_paths(tokens, destination_optional=True)
        if not source:
            source = cls._clean_path(input("Local source file: ").strip())
        if not source:
            raise TransferError("Local source file is not specified.")
        return source, destination, options

    @classmethod
    def parse_download_args(cls, args: Iterable[str]) -> Tuple[str, str, TransferOptions]:
        tokens, options = cls._extract_options(args)
        source, destination = cls._split_paths(tokens, destination_optional=True)
        if not source:
            source = cls._clean_path(input("Source path on selected host: ").strip())
        if not source:
            raise TransferError("Remote source file is not specified.")
        return source, destination, options

    @classmethod
    def _extract_options(cls, args: Iterable[str]) -> Tuple[list[str], TransferOptions]:
        path_tokens: list[str] = []
        timeout = 300
        overwrite = False

        for raw in args:
            token = str(raw)
            match = re.match(r"^(timeout|overwrite)=(.*)$", token, flags=re.IGNORECASE)
            if not match:
                path_tokens.append(token)
                continue

            name = match.group(1).lower()
            value = match.group(2).strip()
            if name == "timeout":
                try:
                    timeout = int(value)
                except ValueError as error:
                    raise TransferError(f"Invalid timeout: {value}") from error
                timeout = max(10, min(timeout, 600))
            elif name == "overwrite":
                overwrite = cls._parse_bool(value, "overwrite")

        return path_tokens, TransferOptions(timeout=timeout, overwrite=overwrite)

    @classmethod
    def _split_paths(cls, tokens: list[str], destination_optional: bool) -> Tuple[str, str]:
        if not tokens:
            return "", ""

        # Explicit separator remains the most reliable form, especially for paths
        # containing spaces.
        if "=>" in tokens:
            index = tokens.index("=>")
            source = cls._clean_path(" ".join(tokens[:index]))
            destination = cls._clean_path(" ".join(tokens[index + 1 :]))
            if not source or not destination:
                raise TransferError("Both source and destination are required around '=>'.")
            return source, destination

        # Convenience syntax:
        #   upload /local/file C:\Temp\file.txt
        #   download C:\Temp\file.txt ./downloads/file.txt
        # The first token is the source and all remaining tokens are the
        # destination. Use '=>' when either path contains spaces.
        if len(tokens) >= 2:
            source = cls._clean_path(tokens[0])
            destination = cls._clean_path(" ".join(tokens[1:]))
            return source, destination

        source = cls._clean_path(tokens[0])
        return source, "" if destination_optional else source

    @staticmethod
    def _clean_path(value: str) -> str:
        value = str(value).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        return value.strip()

    @staticmethod
    def _parse_bool(value: str, name: str) -> bool:
        normalized = str(value).strip().lower()
        if normalized in {"1", "true", "yes", "on", "y"}:
            return True
        if normalized in {"0", "false", "no", "off", "n"}:
            return False
        raise TransferError(f"Invalid {name} value: {value}")

    @classmethod
    def resolve_target(cls, session, selected_host: str) -> HostTarget:
        output = ["hostid", "host", "name"]
        interface_output = ["interfaceid", "type", "main", "useip", "ip", "dns", "available", "error"]

        hosts = session.client.host_get({
            "output": output,
            "filter": {"host": [selected_host]},
            "selectInterfaces": interface_output,
        }) or []

        if not hosts:
            hosts = session.client.host_get({
                "output": output,
                "search": {"name": selected_host},
                "searchByAny": True,
                "selectInterfaces": interface_output,
            }) or []

        exact = [
            item for item in hosts
            if str(item.get("host", "")).casefold() == selected_host.casefold()
            or str(item.get("name", "")).casefold() == selected_host.casefold()
        ]
        if exact:
            hosts = exact

        if not hosts:
            raise TransferError(f"Host '{selected_host}' was not found through Zabbix API.")

        host = hosts[0]
        interfaces = [
            item for item in (host.get("interfaces") or [])
            if str(item.get("type", "1")) == "1"
        ]
        interfaces.sort(key=lambda item: str(item.get("main", "0")), reverse=True)
        if not interfaces:
            raise TransferError("Selected host has no Zabbix Agent interface.")

        interface = interfaces[0]
        use_ip = str(interface.get("useip", "1")) == "1"
        address = str(interface.get("ip") if use_ip else interface.get("dns") or "").strip()
        if not address:
            raise TransferError("Zabbix Agent interface has no IP/DNS address.")
        address = cls.resolve_ipv4(address)

        return HostTarget(
            hostid=str(host.get("hostid", "")),
            technical_name=str(host.get("host", selected_host)),
            visible_name=str(host.get("name", selected_host)),
            address=address,
        )

    @staticmethod
    def resolve_ipv4(address: str) -> str:
        try:
            socket.inet_aton(address)
            return address
        except OSError:
            pass

        try:
            infos = socket.getaddrinfo(address, None, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise TransferError(f"Cannot resolve host address '{address}': {error}") from error
        if not infos:
            raise TransferError(f"No IPv4 address found for '{address}'.")
        return str(infos[0][4][0])

    @staticmethod
    def local_ip_for_target(target_ip: str) -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((target_ip, 445))
            local_ip = str(sock.getsockname()[0])
        except OSError as error:
            raise TransferError(
                f"Unable to determine local route to {target_ip}: {error}"
            ) from error
        finally:
            sock.close()

        if not local_ip or local_ip.startswith("127."):
            raise TransferError(
                f"The route to {target_ip} resolves to local address {local_ip}. "
                "The selected host must be able to reach this machine on TCP/445."
            )
        return local_ip

    @classmethod
    def detect_os(cls, session, host: str) -> str:
        errors = []
        for key in ("system.sw.os.get", "system.uname"):
            try:
                value = session.executor.execute(
                    host=host,
                    key=key,
                    interval=1,
                    timeout=45,
                    item_timeout=30,
                )
            except Exception as error:
                errors.append(f"{key}: {error}")
                continue

            text = str(value or "").strip()
            if text.startswith("{"):
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    data = {}
                detected = str(data.get("os_type", "")).lower()
                if detected in {"windows", "linux"}:
                    return detected

            lowered = text.lower()
            if "windows" in lowered:
                return "windows"
            if any(token in lowered for token in ("linux", "ubuntu", "debian", "rocky", "centos", "rhel")):
                return "linux"

        raise TransferError(
            "Unable to determine host OS. " + "; ".join(errors)
        )

    @staticmethod
    def default_upload_destination(os_type: str, source: Path) -> str:
        filename = source.name
        if os_type == "windows":
            return rf"C:\Windows\Temp\{filename}"
        if os_type == "linux":
            return f"/tmp/{filename}"
        raise TransferError(f"Unsupported operating system: {os_type}")

    @staticmethod
    def validate_remote_path(os_type: str, path: str) -> None:
        if any(char in path for char in ("\x00", "\r", "\n")):
            raise TransferError("Remote path contains unsupported control characters.")
        if os_type == "windows":
            if not re.match(r"^[A-Za-z]:[\\/]", path) and not path.startswith("\\\\"):
                raise TransferError(f"Windows destination must be an absolute path: {path}")
        elif os_type == "linux":
            if re.match(r"^[A-Za-z]:[\\/]", path):
                raise TransferError(
                    f"Selected host is Linux, but a Windows path was supplied: {path}"
                )
            if not path.startswith("/"):
                raise TransferError(f"Linux destination must be an absolute path: {path}")

    @staticmethod
    def stage_filename(original_name: str) -> str:
        basename = Path(str(original_name).replace("\\", "/")).name
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", basename).strip("._") or "file.bin"
        return f"zbx_{uuid.uuid4().hex}_{safe}"

    @staticmethod
    def powershell_encoded(script: str) -> str:
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        return (
            "powershell.exe -NoLogo -NoProfile -NonInteractive "
            "-ExecutionPolicy Bypass -EncodedCommand " + encoded
        )

    @staticmethod
    def ps_quote(value: str) -> str:
        return "'" + str(value).replace("'", "''") + "'"

    @classmethod
    def windows_upload_command(
        cls,
        share: TemporarySMBShare,
        stage_name: str,
        destination: str,
        overwrite: bool,
    ) -> str:
        """Build a compact, cmd-safe PowerShell command for Windows upload.

        Zabbix Agent starts system.run through cmd.exe. Therefore the complete
        PowerShell program must be one quoted argument of -Command; otherwise
        cmd.exe interprets PowerShell operators such as ``|`` and ``&``.
        This version also avoids pipelines entirely.
        """
        root = cls.ps_quote(share.unc_root)
        username = cls.ps_quote(share.username)
        password = cls.ps_quote(share.password)
        source = cls.ps_quote(share.unc_root + "\\" + stage_name)
        destination_q = cls.ps_quote(destination)

        overwrite_guard = "" if overwrite else (
            "if(Test-Path -LiteralPath $d){"
            "throw 'Destination already exists. Use overwrite=true.'};"
        )

        script = (
            "$ErrorActionPreference='Stop';"
            f"$r={root};$u={username};$p={password};"
            "$null = & net.exe use $r $p ('/user:'+$u) /persistent:no;"
            "if($LASTEXITCODE -ne 0){throw 'SMB authentication failed'};"
            "try{"
            f"$d={destination_q};"
            + overwrite_guard
            + "$dir=Split-Path -Parent $d;"
              "if($dir){$null = New-Item -ItemType Directory -Path $dir -Force};"
            f"Copy-Item -LiteralPath {source} -Destination $d -Force;"
              "$n=(Get-Item -LiteralPath $d).Length;"
              "Write-Output ('ZBX_SIZE='+$n)"
              "}finally{$null = & net.exe use $r /delete /y}"
        )
        return cls.wrap_powershell_command(script)

    @classmethod
    def windows_download_command(
        cls,
        share: TemporarySMBShare,
        source: str,
        stage_name: str,
    ) -> str:
        """Build a compact, cmd-safe PowerShell command for Windows download."""
        root = cls.ps_quote(share.unc_root)
        username = cls.ps_quote(share.username)
        password = cls.ps_quote(share.password)
        source_q = cls.ps_quote(source)
        destination = cls.ps_quote(share.unc_root + "\\" + stage_name)

        script = (
            "$ErrorActionPreference='Stop';"
            f"$r={root};$u={username};$p={password};"
            "$null = & net.exe use $r $p ('/user:'+$u) /persistent:no;"
            "if($LASTEXITCODE -ne 0){throw 'SMB authentication failed'};"
            "try{"
            f"$s={source_q};"
            "if(-not(Test-Path -LiteralPath $s -PathType Leaf)){"
            "throw 'Source file does not exist'};"
            f"Copy-Item -LiteralPath $s -Destination {destination} -Force;"
            "$n=(Get-Item -LiteralPath $s).Length;"
            "Write-Output ('ZBX_SIZE='+$n)"
            "}finally{$null = & net.exe use $r /delete /y}"
        )
        return cls.wrap_powershell_command(script)

    @staticmethod
    def wrap_powershell_command(script: str) -> str:
        """Pass the whole PowerShell program as one cmd.exe-safe argument."""
        if '"' in script or any(char in script for char in ("\x00", "\r", "\n")):
            raise TransferError(
                "Generated PowerShell script contains unsupported characters."
            )
        return (
            'powershell.exe -NoLogo -NoProfile -NonInteractive '
            '-Command "& {' + script + '}"'
        )

    @classmethod
    def linux_upload_command(
        cls,
        share: TemporarySMBShare,
        stage_name: str,
        destination: str,
        overwrite: bool,
    ) -> str:
        cls._validate_smbclient_path(destination)
        auth = f"{share.username}%{share.password}"
        smb_command = f'get "{stage_name}" "{cls._escape_smbclient(destination)}"'
        guard = "" if overwrite else (
            f"if [ -e {shlex.quote(destination)} ]; then "
            "echo 'Destination already exists. Use overwrite=true.' >&2; exit 3; fi; "
        )
        return (
            "set -eu; "
            "command -v smbclient >/dev/null 2>&1 || "
            "{ echo 'smbclient is not installed.' >&2; exit 127; }; "
            + guard
            + f"mkdir -p -- $(dirname -- {shlex.quote(destination)}); "
            + f"smbclient {shlex.quote(share.smb_url)} -m SMB3 "
            + f"-U {shlex.quote(auth)} -c {shlex.quote(smb_command)} >/dev/null; "
            + f"printf 'ZBX_SIZE=%s\\n' $(stat -c %s -- {shlex.quote(destination)})"
        )

    @classmethod
    def linux_download_command(
        cls,
        share: TemporarySMBShare,
        source: str,
        stage_name: str,
    ) -> str:
        cls._validate_smbclient_path(source)
        auth = f"{share.username}%{share.password}"
        smb_command = f'put "{cls._escape_smbclient(source)}" "{stage_name}"'
        return (
            "set -eu; "
            "command -v smbclient >/dev/null 2>&1 || "
            "{ echo 'smbclient is not installed.' >&2; exit 127; }; "
            + f"test -f {shlex.quote(source)} || "
            + "{ echo 'Source file does not exist.' >&2; exit 4; }; "
            + f"size=$(stat -c %s -- {shlex.quote(source)}); "
            + f"smbclient {shlex.quote(share.smb_url)} -m SMB3 "
            + f"-U {shlex.quote(auth)} -c {shlex.quote(smb_command)} >/dev/null; "
            + "printf 'ZBX_SIZE=%s\\n' \"$size\""
        )

    @staticmethod
    def _validate_smbclient_path(path: str) -> None:
        if any(char in path for char in ('\x00', '\r', '\n', '"')):
            raise TransferError(
                'Linux paths containing double quotes or control characters are not supported.'
            )

    @staticmethod
    def _escape_smbclient(value: str) -> str:
        return str(value).replace("\\", "\\\\")

    @classmethod
    def run_system_command(cls, session, host: str, command: str, timeout: int) -> str:
        key = f"system.run[{cls.quote_item_parameter(command)},wait]"
        key_size = len(key.encode("utf-8"))
        if key_size > 1900:
            raise TransferError(
                f"Generated system.run key is too long ({key_size} bytes). "
                "Shorten the source or destination path."
            )
        try:
            result = session.executor.execute(
                host=host,
                key=key,
                interval=1,
                timeout=timeout,
                item_timeout=timeout,
            )
        except Exception as error:
            text = str(error)
            if "unsupported item key" in text.lower():
                raise TransferError(
                    "system.run is unavailable or blocked by AllowKey/DenyKey."
                ) from error
            raise TransferError(f"system.run failed: {text}") from error
        return str(result or "")

    @staticmethod
    def quote_item_parameter(value: str) -> str:
        if any(char in value for char in ("\x00", "\r", "\n")):
            raise TransferError("Command contains unsupported control characters.")
        return '"' + str(value).replace('"', '\\"') + '"'

    @staticmethod
    def parse_size(output: str) -> int:
        matches = re.findall(r"ZBX_SIZE=(\d+)", str(output))
        if not matches:
            compact = " | ".join(str(output).strip().splitlines()[-8:])
            raise TransferError(
                "Remote command did not return the transferred file size."
                + (f" Output: {compact}" if compact else "")
            )
        return int(matches[-1])

    @staticmethod
    def wait_for_file(path: Path, expected_size: int, timeout: int) -> None:
        deadline = time.monotonic() + max(5, min(timeout, 120))
        previous = -1
        stable = 0
        while time.monotonic() < deadline:
            try:
                size = path.stat().st_size
            except FileNotFoundError:
                time.sleep(0.25)
                continue
            if size == expected_size:
                if size == previous:
                    stable += 1
                else:
                    stable = 0
                if stable >= 2:
                    return
            previous = size
            time.sleep(0.25)
        raise TransferError(
            f"SMB stage file was not received completely: expected {expected_size} bytes."
        )

    @classmethod
    def default_download_destination(cls, host: str, remote_source: str) -> Path:
        basename = Path(remote_source.replace("\\", "/")).name or "download.bin"
        safe_host = re.sub(r"[^A-Za-z0-9_.-]+", "_", host).strip("_.") or "host"
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return cls.ProjectDownloads() / f"{safe_host}_{timestamp}_{basename}"

    @staticmethod
    def ProjectDownloads() -> Path:
        ProjectPaths.prepare()
        return ProjectPaths.DOWNLOADS

    @staticmethod
    def resolve_local_destination(requested: str, host: str, remote_source: str) -> Path:
        ProjectPaths.prepare()
        if not requested:
            return TransferSupport.default_download_destination(host, remote_source)
        path = Path(requested).expanduser()
        if path.exists() and path.is_dir():
            basename = Path(remote_source.replace("\\", "/")).name or "download.bin"
            return path / basename
        if str(requested).endswith(("/", os.sep)):
            path.mkdir(parents=True, exist_ok=True)
            basename = Path(remote_source.replace("\\", "/")).name or "download.bin"
            return path / basename
        return path

    @staticmethod
    def audit(operation: str, status: str, **fields) -> None:
        ProjectPaths.prepare()
        record = {
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "operation": operation,
            "status": status,
            **{key: str(value) for key, value in fields.items()},
        }
        with ProjectPaths.AUDIT_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        try:
            ProjectPaths.AUDIT_LOG.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def format_size(size: int) -> str:
        value = float(size)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if value < 1024 or unit == "TB":
                return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
            value /= 1024
        return f"{size} B"

    @staticmethod
    def print_summary(title: str, rows: Iterable[Tuple[str, object]]) -> None:
        print()
        print("=" * 78)
        print(title)
        print("=" * 78)
        for label, value in rows:
            print(f"{label:<22}: {value}")
