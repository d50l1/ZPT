from __future__ import annotations

import argparse
import getpass
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import requests
import urllib3

from core.client import ZabbixClient
from core.paths import ensure_directories
from core.plugin_loader import PluginLoader
from core.session import Session
from core.shell import ZabbixShell


DEFAULT_ZABBIX_URL = "http://localhost/zabbix/api_jsonrpc.php"
DEFAULT_ZABBIX_USER = "Admin"


def _version() -> str:
    try:
        return version("zpt")
    except PackageNotFoundError:
        version_file = Path(__file__).with_name("VERSION")
        if version_file.is_file():
            return version_file.read_text(encoding="utf-8").strip()
        return "development"



# ==========================
# Command-line arguments
# ==========================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zpt",
        description=(
            "Interactive Zabbix shell with automatic API-version and "
            "authentication compatibility detection."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  zpt\n"
            "  zpt --url http://127.0.0.1/zabbix "
            "--user Admin --password zabbix\n"
            "  zpt --url https://zabbix.example/api_jsonrpc.php "
            "--token TOKEN\n"
            "  zpt --url https://zabbix.example --insecure\n"
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_version()}",
    )
    parser.add_argument(
        "--url",
        "--api-url",
        default=None,
        help=(
            "Zabbix frontend URL or full api_jsonrpc.php URL. "
            "When omitted, it is requested interactively."
        ),
    )
    parser.add_argument(
        "-U",
        "--user",
        default=None,
        help=f"Zabbix user name (default: {DEFAULT_ZABBIX_USER})",
    )
    parser.add_argument(
        "-P",
        "--password",
        default=None,
        help="Zabbix password; when omitted, it is requested securely",
    )
    parser.add_argument(
        "-T",
        "--token",
        default=None,
        help=(
            "Existing Zabbix API/session token. When supplied, user.login "
            "is not called."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="HTTP API timeout in seconds (default: 20)",
    )
    parser.add_argument(
        "--agent-encoding",
        choices=("utf-8", "cp866", "cp1251"),
        default="auto",
        help="Windows agent output code page (default: auto-detect; may be overridden)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable HTTPS certificate verification",
    )


    return parser


def _read_url(parser: argparse.ArgumentParser) -> str:
    if not sys.stdin.isatty():
        parser.error("--url is required in non-interactive mode")

    try:
        value = input(f"Zabbix URL [{DEFAULT_ZABBIX_URL}]: ").strip()
    except EOFError:
        parser.error("unable to read Zabbix URL")

    return value or DEFAULT_ZABBIX_URL


def parse_args(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    args.url = args.url.strip() if args.url else _read_url(parser)
    if not args.url:
        parser.error("Zabbix URL must not be empty")

    args.verify = not args.insecure

    if args.token:
        args.auth_kind = "token"
        args.user = None
        args.password = None
        return args

    args.auth_kind = "password"
    args.user = args.user or DEFAULT_ZABBIX_USER

    if args.password is None:
        if not sys.stdin.isatty():
            parser.error(
                "password is required in non-interactive mode; "
                "use --password"
            )
        args.password = getpass.getpass(
            f"Zabbix password for {args.user}: "
        )

    return args


# ==========================
# Banner
# ==========================

def banner():
    print("=" * 60)
    print("             Zabbix Post-Exploitation Tool")
    print("=" * 60)
    print()


# ==========================
# Main
# ==========================

def _describe_connection_error(error: Exception) -> str:
    """Return a short, human-readable reason for a connection failure."""
    if isinstance(error, requests.exceptions.SSLError):
        text = str(error)
        if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify" in text:
            return (
                "HTTPS certificate verification failed. The server certificate "
                "is not signed by a trusted authority (self-signed or internal CA)."
            )
        return "TLS/SSL error while connecting to the Zabbix server."
    if isinstance(error, requests.exceptions.ConnectionError):
        return "Unable to connect to the Zabbix server (network or URL error)."
    if isinstance(error, requests.exceptions.Timeout):
        return "Connection to the Zabbix server timed out."
    return str(error)


def _print_tls_hints():
    print()
    print("Hints:")
    print("  * check that the OS trust store contains the issuing CA of the")
    print("    Zabbix server certificate")
    print("  * as a last resort only, skip verification with --insecure")




def main(argv=None):
    ensure_directories()
    args = parse_args(argv)
    banner()

    if args.insecure:
        # One clear warning from ZPT itself instead of a urllib3 traceback
        # printed on every API call of the interactive session.
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("[!] TLS certificate verification is disabled (--insecure)")
    elif isinstance(args.verify, str):
        print(f"[+] HTTPS verification uses CA bundle: {args.verify}")

    client = None

    try:
        print(f"[*] Connecting to Zabbix: {args.url}")

        client = ZabbixClient(
            url=args.url,
            username=args.user,
            password=args.password,
            token=args.token,
            timeout=args.timeout,
            verify=args.verify,
        )

        api_version = client.detect_api_version()
        print(f"[+] Zabbix API version: {api_version}")

        client.authenticate()
        client.validate_authentication()

        session = Session(client)
        session.zabbix_url = client.url
        session.user = args.user if args.auth_kind == "password" else None
        session.api_version = api_version
        session.auth_method = client.auth_summary()
        session.compatibility = client.compatibility
        session.agent_encoding = args.agent_encoding

        loader = PluginLoader(verbose=False)
        plugins = loader.load()

        for name, plugin in plugins.items():
            session.add_plugin(name, plugin)

        shell = ZabbixShell(session)
        guard = session.plugins.get("zabbixguard")
        if guard is not None:
            guard.run_auto(session)
        shell.run()

    except KeyboardInterrupt:
        print("\n\n[!] Interrupted")
        return 130

    except (
        requests.exceptions.SSLError,
        requests.exceptions.ConnectionError,
        requests.exceptions.Timeout,
    ) as error:
        print()
        print(f"[ERROR] {_describe_connection_error(error)}")
        if isinstance(error, requests.exceptions.SSLError):
            _print_tls_hints()
        return 2

    except ValueError as error:
        # Configuration problems (bad URL scheme, ...).
        print()
        print(f"[ERROR] {error}")
        return 1

    except Exception as error:
        print()
        print(f"[ERROR] {error}")
        return 1

    finally:
        if client is not None:
            try:
                client.logout()
            except Exception as logout_error:
                print(f"[!] Logout warning: {logout_error}")
            finally:
                client.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
