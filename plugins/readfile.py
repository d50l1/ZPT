from __future__ import annotations

from pathlib import Path

class Plugin:
    name = "cat"
    description = "Read a remote file using vfs.file.contents"
    usage = """Usage:
  cat <remote-file> [encoding=UTF-8] [limit=1m|all] [output=<local-file>]

Examples:
  cat /etc/os-release
  cat "C:\\Program Files\\App\\config.ini"
  cat C:\\Temp\\report.txt encoding=UTF-8 output=~/report.txt
"""

    DEFAULT_LIMIT = 1024 * 1024

    def execute(self, args, session):
        if not session.current_host:
            print("No host selected")
            print("Use: use <host>")
            return
        if not args:
            print(self.usage)
            return

        filepath = args[0]
        encoding = ""
        limit = self.DEFAULT_LIMIT
        output = None
        for token in args[1:]:
            key, separator, value = token.partition("=")
            if not separator:
                print(f"Unknown argument: {token}")
                return
            key = key.lower().strip()
            value = value.strip()
            if key == "encoding":
                encoding = value
            elif key == "limit":
                try:
                    limit = self._parse_size(value)
                except ValueError as error:
                    print(error)
                    return
            elif key in ("output", "file"):
                output = Path(value).expanduser()
            else:
                print(f"Unknown option: {key}")
                return

        parameters = [self._key_parameter(filepath)]
        if encoding:
            parameters.append(self._key_parameter(encoding))
        key = "vfs.file.contents[" + ",".join(parameters) + "]"

        result = session.executor.execute(
            host=session.current_host,
            hostid=session.current_hostid,
            key=key,
            interval=5,
            timeout=120,
            item_timeout=120,
        )
        text = str(result)
        truncated = False
        if limit is not None and len(text.encode("utf-8", errors="replace")) > limit:
            encoded = text.encode("utf-8", errors="replace")[:limit]
            text = encoded.decode("utf-8", errors="replace")
            truncated = True

        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            print(f"Saved: {output.resolve()}")
        else:
            print(text)
        if truncated:
            print(f"[output truncated at {limit} bytes; use limit=all to disable]")

    @staticmethod
    def _key_parameter(value):
        value = str(value)
        if not value:
            return '""'
        if "," not in value and "]" not in value:
            return value
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    @classmethod
    def _parse_size(cls, value):
        text = str(value).strip().lower()
        if text in {"all", "none", "0", "*"}:
            return None
        multipliers = {"k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3}
        for suffix in sorted(multipliers, key=len, reverse=True):
            if text.endswith(suffix):
                number = text[:-len(suffix)].strip()
                try:
                    return max(1, int(float(number) * multipliers[suffix]))
                except ValueError as error:
                    raise ValueError(f"Invalid limit: {value}") from error
        try:
            return max(1, int(text))
        except ValueError as error:
            raise ValueError(f"Invalid limit: {value}") from error
