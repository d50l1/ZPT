# ZPT — Zabbix Post-Exploitation Tool

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Zabbix API](https://img.shields.io/badge/Zabbix%20API-4.0%2B-red)](https://www.zabbix.com/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20operator-lightgrey)]()

ZPT is an interactive command-line shell developed to automate post-exploitation. It uses the Zabbix API and temporary items to perform host discovery, file-system operations, system inventory, agent configuration audits, file transfer, and selected remote administration tasks.

The shell loads commands as plugins. This README documents **all user-facing commands**, including built-in shell commands, with a consistent structure: purpose, syntax, options, examples, and operational notes.

> [!WARNING]
> **Authorized use only.** Use ZPT only in Zabbix environments and on hosts you are explicitly authorized to administer or assess. Remote commands may run with the privileges of the Zabbix agent service account. Audit output can contain sensitive configuration or credential material; protect it accordingly.

## Contents

- [How ZPT works](#how-zpt-works)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Connect to Zabbix](#connect-to-zabbix)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
  - [hosts](#hosts)
  - [use](#use)
  - [ls](#ls)
  - [cat](#cat)
  - [find](#find)
  - [systemrun](#systemrun)
  - [systemrunall](#systemrunall)
  - [enum](#enum)
  - [regdump](#regdump)
  - [upload](#upload)
  - [download](#download)
  - [socks](#socks)
  - [userparams](#userparams)
  - [zabbixguard](#zabbixguard)
- [Windows output encoding](#windows-output-encoding)
- [Temporary items and execution timing](#temporary-items-and-execution-timing)
- [Compatibility](#compatibility)
- [Runtime files](#runtime-files)


## How ZPT works

For item-based operations, ZPT generally:

1. Creates a temporary item on the selected Zabbix host.
2. Requests an immediate check where the API and server version support it.
3. Waits for a fresh item value.
4. Displays or processes the result.
5. Removes the temporary item.

The exact execution path depends on the operation and the detected Zabbix API compatibility profile. Temporary item history is retained in Zabbix. If cleanup fails, ZPT records the item for a later cleanup attempt.

ZPT does not require installing a separate ZPT agent. Operations still depend on the Zabbix agent keys, agent configuration, host permissions, and API role permissions available in the environment.

## Features

- Interactive host selection and host inventory.
- Windows and Linux file listing, file reading, and recursive file/content search.
- Remote command execution through `system.run[]`.
- Multi-host checks of remote-command availability and agent configuration.
- Adaptive Windows/Linux system enumeration.
- Windows registry review for selected application and SNMP stores.
- Upload and download through a temporary SMB share.
- Temporary SOCKS5 endpoint deployment and local forwarding.
- Review of `UserParameter`, `UnsafeUserParameters`, and related agent configuration.
- Zabbix server disk-space guard.
- API compatibility detection, diagnostics, command history, and orphan-item cleanup.

## Requirements

| Component | Requirement |
|---|---|
| Python | 3.10+ |
| Required Python package | `requests>=2.28` |
| Optional package | `impacket>=0.11` for automatic SMB transfer |
| Zabbix API | 4.0+ |
| Registry item keys | Zabbix server and agent 6.2+ |
| Remote command features | Agent must permit the relevant `system.run[]` operation |

Feature availability depends on the Zabbix server/API version, agent version, agent configuration, host permissions, and user role.

## Installation

```bash
git clone https://github.com/d50l1/ZPT.git
cd ZPT
pipx install .
```

If the project metadata (`pyproject.toml`) is at the repository root, run `pipx install .` from that root instead.

Install the optional SMB dependency when you need upload/download:

```bash
pipx inject zpt impacket
```

Alternative local installation:

```bash
python -m pip install .
```

## Connect to Zabbix

Connect with a username and password:

```bash
zpt --url https://zabbix.example --user Admin
```

If `--password` is omitted, ZPT prompts for it securely.

Connect with an existing API token:

```bash
zpt --url https://zabbix.example --token YOUR_API_TOKEN
```

### Startup options

| Option | Description |
|---|---|
| `--url`, `--api-url` | Zabbix frontend URL or full `api_jsonrpc.php` URL |
| `-U`, `--user` | Zabbix username |
| `-P`, `--password` | Password; prompted securely when omitted |
| `-T`, `--token` | Existing API/session token |
| `--timeout` | HTTP API timeout in seconds; default `20` |
| `--agent-encoding` | Windows output encoding: `auto`, `utf-8`, `cp866`, or `cp1251` |
| `--insecure` | Disable HTTPS certificate verification |
| `--version` | Print ZPT version |
| `-h`, `--help` | Show startup help |

TLS verification is enabled by default. Use `--insecure` only in a controlled environment when you understand the risk.

## Quick start

```text
hosts list
use 1

ls C:\Users
cat C:\Windows\win.ini
find C:\Users ext=log words=password,token

systemrun whoami
systemrun -e cp1251 systeminfo
systemrunall deep=yes

enum
regdump stores=putty,winscp

upload ./local-file.zip C:\Temp\local-file.zip
download C:\Temp\report.zip

socks start port=7210 bind=127.0.0.1
socks status
socks stop

userparams
zabbixguard status

help
help systemrun
exit
```

Use `help <command>` inside the shell for the command's detailed usage.

# Command reference

## `hosts`

**Purpose:** List, refresh, search, and inspect Zabbix hosts. The displayed row numbers provide convenient host selection for `use`.

**Syntax:**

```text
hosts list [refresh]
hosts refresh
hosts get <hostid>
hosts search <name>
```

**Examples:**

```text
hosts list
hosts list refresh
hosts refresh
hosts get 10345
hosts search web
```

**Notes:**

- `hosts list` displays stable selection numbers for the current result set.
- `hosts search` searches technical and visible host names and numbers the results.
- Select a result with `use <number>`.
- `hosts get` displays the returned host fields, including available interface and inventory information.

## `use`

**Purpose:** Select a Zabbix host and determine its operating system before returning control to the interactive prompt.

**Syntax:**

```text
use <host-number|hostid|technical-name|visible-name>
use help
```

**Examples:**

```text
use 1
use 10345
use web01
use "Windows File Server"
```

**Notes:**

- A number refers first to the numbered result set produced by `hosts list` or `hosts search`.
- If no numbered result matches, a numeric argument can be treated as a Zabbix host ID.
- ZPT attempts exact technical-name and visible-name matches, then a partial search.
- The detected OS is cached for the session and used by commands that need platform-specific behavior.

## `ls`

**Purpose:** List the contents of one remote directory using `vfs.dir.get[]`.

**Syntax:**

```text
ls [directory] [timeout=<seconds>] [debug=yes|no]
```

**Examples:**

```text
ls
ls C:\
ls C:\Users
ls "C:\Program Files"
ls /var/log
ls C:\Users timeout=300
ls /var/log debug=yes
```

**Notes:**

- Lists only the specified directory; it does not recursively traverse subdirectories.
- The default path is selected according to the host platform and command implementation.
- Use `find` for recursive discovery by name, extension, or file contents.
- `debug=yes` enables executor diagnostics for this command only. `debug on` enables them globally.

## `cat`

**Purpose:** Read a remote file using `vfs.file.contents[]` and optionally save the returned content locally.

**Syntax:**

```text
cat <remote-file> [encoding=<encoding>] [limit=<size|all>] [output=<local-file>]
```

**Examples:**

```text
cat /etc/os-release
cat "C:\Program Files\App\config.ini"
cat C:\Temp\report.txt encoding=UTF-8
cat C:\Temp\report.txt limit=all
cat C:\Temp\report.txt output=~/report.txt
```

**Options:**

| Option | Description |
|---|---|
| `encoding=` | Decode the returned content using the specified encoding |
| `limit=` | Limit the amount of content returned; `all` requests all available content |
| `output=` | Write the retrieved content to a local file |

**Notes:**

- The remote path must be readable through the relevant Zabbix agent item.
- Large files may be constrained by Zabbix item value and API limits.
- Use `help cat` in the shell for the usage text exposed by the installed version.

## `find`

**Purpose:** Search files on the selected host or on multiple hosts. Supports directory traversal, filename filters, extension filters, and matching text inside files.

**Syntax:**

```text
find <directory> [host=<host|host1,host2|all>]
     [ext=<extension[,extension...]>] [contains=<filename-text>]
     [words=<word[,word...]>] [depth=-1] [timeout=120]
     [host_workers=5] [file_workers=20]
     [case=sensitive|insensitive] [result=line|match]
     [encoding=<encoding>] [slow=ask|yes|no] [debug=yes|no]
```

**Examples:**

```text
find C:\Users ext=log
find C:\Users contains=backup
find C:\Users ext=txt depth=3
find C:\Users host=all ext=log
find C:\Users host=srv01,srv02 ext=log
find C:\Users host=all ext=log words=password,secret
find "C:\Program Files" host="win10 1903,srv02" ext=ini,conf words="api key,token"
find C:\Users ext=log debug=yes
```

**Options:**

| Option | Description |
|---|---|
| `host=` | Omit to use the selected host; `all` searches enabled hosts with a usable agent interface; comma-separated values select named hosts or IDs |
| `ext=` | One or more extensions, without leading dots |
| `contains=` | Case-insensitive substring in the file name |
| `words=` | Read discovered files and report matching lines |
| `depth=` | Maximum directory levels below the root; `-1` requests unrestricted depth |
| `timeout=` | Per-operation timeout in seconds |
| `host_workers=` | Number of hosts processed concurrently |
| `file_workers=` | Number of files processed concurrently |
| `case=` | Case-sensitive or case-insensitive matching |
| `result=` | Matching output mode: `line` or `match` |
| `encoding=` | Text decoding used for content matching |
| `slow=` | `ask` prompts before deferred slow traversal; `yes` continues; `no` skips it |
| `debug=` | Enable executor diagnostics |

**Notes:**

- Oversized recursive results may be deferred until faster hosts complete.
- When `slow=ask` is used, ZPT asks before continuing a slow segmented traversal.
- Filename and matched-word highlights are shown in terminal output when supported.

## `systemrun`

**Purpose:** Execute a command on the selected host through the Zabbix agent `system.run[]` key.

**Syntax:**

```text
systemrun [timeout=<seconds>] [-e cp1251|cp866|utf-8] <command>
```

**Options:**

| Option | Description |
|---|---|
| `timeout=` | Overall execution timeout; supported range `5..600`, default `120` |
| `-e cp1251` | Run Windows command output with code page 1251 |
| `-e cp866` | Run Windows command output with code page 866 |
| `-e utf-8` | Run Windows command output with code page 65001 |
| No `-e` option | Use the host's detected Windows code page, with UTF-8 fallback |

**Examples:**

```text
systemrun whoami
systemrun ipconfig /all
systemrun -e cp1251 systeminfo
systemrun -e cp1251 cmd /c dir "C:\Program Files"
systemrun powershell -NoProfile -Command "Get-Service"
systemrun timeout=180 cmd /c dir C:\Users
```

**Notes:**

- The `-e` option applies to Windows agents.
- The encoding wrapper uses `cmd /c chcp <codepage> > nul & <command>`.
- The command is passed as a single command string; quoting and escaping must preserve spaces and embedded arguments through both the shell parser and Zabbix item-key layer.
- Remote execution is subject to the agent's `system.run[]` permissions and service-account privileges.

## `systemrunall`

**Purpose:** Check `system.run[]` availability across hosts. With `deep=yes`, also inspect and analyze relevant agent configuration.

**Syntax:**

```text
systemrunall [workers=<1-100>] [timeout=<10-600>] [deep=yes]
```

**Examples:**

```text
systemrunall
systemrunall deep=yes
systemrunall workers=10 deep=yes timeout=120
```

**Behavior:**

- Without `deep=yes`, performs a quick availability check.
- With `deep=yes`, additionally reviews:
  - `AllowKey` / `DenyKey` order and possible bypasses.
  - `UnsafeUserParameters=1`.
  - Risky `UserParameter` definitions and positional arguments.
  - Shell-based command execution patterns.
  - `AllowRoot=1`.

**Notes:**

- The command operates across the configured host set; it does not require selecting one host first.
- Results depend on agent reachability, configuration-file access, and host permissions.

## `enum`

**Purpose:** Generate an adaptive Windows or Linux system inventory for the selected host.

**Syntax:**

```text
enum [mode=auto|full|limited] [timeout=<seconds>] [output=<file>] [debug=yes|no]
```

**Examples:**

```text
enum
enum mode=full
enum mode=limited
enum timeout=120
enum output=~/reports/host-enum.txt
enum debug=yes
```

**Behavior:**

- Detects the host OS and chooses the Windows or Linux collection path.
- `mode=auto` chooses full or limited collection based on available capabilities.
- `mode=full` requests full collection; if `system.run` is unavailable, the implementation can fall back to limited mode.
- `mode=limited` explicitly requests limited collection.
- When `output=` is provided, the report is written locally as UTF-8 text.

**Notes:**

- A host must be selected with `use` before running `enum`.
- Full collection requires the relevant agent capabilities and may be disabled by the detected Zabbix compatibility profile.
- Exact inventory fields differ between Windows and Linux.

## `regdump`

**Purpose:** Audit selected Windows registry locations and export stored application connection data and credential-related values exactly as stored.

**Syntax:**

```text
regdump [stores=putty,winscp,vnc,snmp|all]
        [host=<host1,host2|all>] [host_workers=5]
        [timeout=10] [max_branches=100]
        [output=<file>] [json=yes|no] [debug=yes]
```

**Store selectors:**

| Store | Registry locations / product family | Data of interest |
|---|---|---|
| `putty` | PuTTY sessions under user hives | Saved hosts, usernames, and plaintext proxy-password values where present |
| `winscp` | WinSCP sessions under user hives | Saved sites and vendor-encoded password values |
| `vnc` | TightVNC, RealVNC 4, ORL WinVNC 3/4, UltraVNC | Password-related configuration blobs |
| `snmp` | Windows SNMP parameters | Community strings and permitted managers |

**Examples:**

```text
regdump
regdump stores=putty,winscp
regdump stores=vnc,snmp host=all
regdump stores=all host=all output=~/dump.json
regdump stores=all host=all host_workers=10 timeout=20
```

**Options:**

| Option | Description |
|---|---|
| `stores=` | Comma-separated store list or `all` |
| `host=` | Omit for the selected host; use `all` or comma-separated host names/IDs for multi-host scans |
| `host_workers=` | Number of hosts processed concurrently |
| `timeout=` | Item execution timeout |
| `max_branches=` | Maximum registry subkey branches to enumerate |
| `output=` | Local JSON output path |
| `json=` | Print JSON output |
| `debug=yes` | Show diagnostic details |

**Notes:**

- Per-user stores are scanned under `HKCU` and available profile hives under `HKU\<sid>` via `ProfileList`.
- Values stored in vendor-specific encoded formats are exported as-is; ZPT does not decode them.
- Findings are classified and duplicate path/value findings are suppressed.
- The module is intended for authorized administration and assessment. Treat its output as sensitive.

## `upload`

**Purpose:** Upload a local file from the operator's machine to the selected Zabbix host through a temporary SMB share.

**Syntax:**

```text
upload <local_file> [remote_file] [overwrite=true|false] [timeout=120]
```

**Examples:**

```text
upload ./test.txt
upload ./test.txt C:\Temp\test.txt
upload ./tool.exe C:\Users\Public\tool.exe
upload ./archive.zip C:\Temp\archive.zip overwrite=true
upload ./large.zip C:\Temp\large.zip timeout=300
upload help
upload version
```

**Options:**

| Option | Description |
|---|---|
| `local_file` | Local source file; relative and absolute paths are supported |
| `remote_file` | Destination path on the selected host; if omitted, a default destination is chosen |
| `overwrite=` | Permit or reject replacement of an existing destination file |
| `timeout=` | Transfer timeout in seconds |

**Notes:**

- Select a destination first with `use <host>`.
- ZPT creates a temporary SMB share and instructs the agent to retrieve the staged file.
- The transferred size is verified after completion.
- The module checks the Zabbix compatibility profile; the project documents Zabbix 5.0+ for SMB transfer.
- The optional `impacket` dependency is required for the SMB support path.

## `download`

**Purpose:** Download a file from the selected Zabbix host to the operator's machine through a temporary SMB share.

**Syntax:**

```text
download <remote_file> [local_file] [overwrite=true|false] [timeout=120]
```

**Examples:**

```text
download C:\Temp\report.zip
download C:\Temp\report.zip ./report.zip
download /var/log/syslog ./syslog
download C:\Temp\large.zip ./large.zip timeout=300
download help
download version
```

**Options:**

| Option | Description |
|---|---|
| `remote_file` | Source file on the selected host |
| `local_file` | Local destination path; if omitted, a default destination is selected |
| `overwrite=` | Permit or reject replacement of an existing local file |
| `timeout=` | Transfer timeout in seconds |

**Notes:**

- Select the source host first with `use <host>`.
- The transfer uses a temporary SMB staging share and verifies the received file.
- Downloaded files are stored outside the installed package; see [Runtime files](#runtime-files).
- SMB transfer is subject to network reachability, host firewall rules, and the detected Zabbix compatibility profile.

## `socks` (alias: `proxy`)

**Purpose:** Deploy and manage a temporary SOCKS5 endpoint on a monitored host using `system.run[]`, or forward a local SOCKS5 listener to that endpoint.

**Syntax:**

```text
socks start [host=<host|all|list>] [port=7210]
            [bind=0.0.0.0|127.0.0.1|localhost]
            [firewall=yes|no] [timeout=120]
            [host_workers=5] [debug=yes|no]

socks status [host=...] [port=7210]
socks stop [host=...] [port=7210]
socks forward host=<host> port=<remote-port> lport=<local-port>
socks forward action=stop [lport=<local-port>]
```

**Examples:**

```text
socks start port=7210 bind=127.0.0.1
socks start host=web01 port=8000 firewall=yes
socks start host=all host_workers=10
socks status host=web01
socks forward host=web01 port=7210 lport=1080
socks forward action=stop lport=1080
socks stop
```

**Operations:**

| Operation | Description |
|---|---|
| `start` | Deploy and start a temporary SOCKS5 server |
| `status` | Check endpoint availability and perform a connectivity probe |
| `stop` | Stop the server and remove associated temporary files and firewall rule |
| `forward` | Listen locally and forward SOCKS5 CONNECT requests to the remote endpoint |

**Notes:**

- The module probes `system.run[]` before deployment and refuses to proceed if remote commands are unavailable.
- Windows targets require PowerShell 5.x; Linux targets require Python 3.
- The endpoint supports SOCKS5 no-authentication and CONNECT. Hostname resolution occurs from the target host's network perspective; IPv6 is supported.
- `firewall=yes` adds a Windows Firewall rule; `socks stop` removes it.
- The forwarder is useful when the endpoint is reachable from the Zabbix server but not directly from the operator's machine.

> [!CAUTION]
> The SOCKS5 endpoint has no user authentication. Anyone who can reach its listening address and port may use it. Prefer `bind=127.0.0.1` where possible, restrict network access, and always run `socks stop` when finished.

## `userparams`

**Purpose:** Audit Zabbix agent configuration for `UserParameter`, `UnsafeUserParameters`, and related execution-risk patterns. The module analyzes configuration; it does not execute discovered `UserParameter` commands or supply test arguments to them.

**Syntax:**

```text
userparams [host=<host|HOST1,HOST2|all>]
           [path=<file-or-directory[,file-or-directory...]>]
           [workers=<1-32>] [json=true|false] [debug=true|false]
```

**Examples:**

```text
userparams
userparams host=all
userparams host=HOST1,HOST2
userparams path=C:\zabbix\zabbix_agent2.conf
userparams path=C:\zabbix\zabbix_agent2.d
userparams path=/etc/zabbix/zabbix_agent2.conf
userparams host=all workers=8
userparams host=all json=true
userparams host=all debug=true
userparams help
```

**Options:**

| Option | Description |
|---|---|
| `host=` | Omit to use the selected host; `all` or a comma-separated list selects multiple hosts |
| `path=` | One or more configuration files or directories; defaults to the module's standard agent configuration paths |
| `workers=` | Concurrent host count; default `4`, maximum `32` |
| `json=true` | Print the complete report as JSON |
| `debug=true` | Show item keys and file-read errors |

**Checks include:**

- `UnsafeUserParameters=1` and `AllowRoot=1`.
- Agent service account privileges.
- Flexible `UserParameter` definitions and positional arguments `$1` through `$9`.
- Argument passing to `cmd.exe`, PowerShell, `sh`, `bash`, and other interpreters.
- `eval`, `Invoke-Expression`, shell operators, and unquoted positional arguments.
- Relative executable paths and scripts in potentially writable directories.
- Duplicate `UserParameter` keys and additional configuration files referenced by `Include=`.

## `zabbixguard` (alias: `zabbix-guard`)

**Purpose:** Monitor free disk space on the Zabbix server and protect ZPT operations when the configured critical threshold is reached.

**Syntax:**

```text
zabbixguard [host-name]
zabbixguard start
zabbixguard stop
zabbixguard status
```

**Examples:**

```text
zabbixguard
zabbixguard status
zabbixguard stop
zabbixguard start
```

**Behavior:**

- Starts automatically when ZPT starts.
- Checks free disk space every 15 seconds.
- Issues a warning at or below 20% free space.
- At or below 10% free space, blocks new agent checks and cancels active temporary-item operations.
- `stop` pauses protection for the current ZPT session only.
- The next ZPT launch starts Guard automatically.

**Notes:**

- Guard monitors the Zabbix server's `/` filesystem using `vfs.fs.size[/,pfree]` and the corresponding free-byte metric.
- A monitoring timeout is not, by itself, proof that disk space recovered or that a previous critical state has cleared.
- Guard is an operational safety feature; it does not delete files or resize storage.


## Windows output encoding

Windows agents may return command output in different code pages. Set a default at startup:

```bash
zpt --url https://zabbix.example --user Admin --agent-encoding auto
zpt --url https://zabbix.example --user Admin --agent-encoding utf-8
zpt --url https://zabbix.example --user Admin --agent-encoding cp866
zpt --url https://zabbix.example --user Admin --agent-encoding cp1251
```

The default is `auto`. The `systemrun -e` option overrides the encoding for one command:

```text
systemrun -e cp1251 systeminfo
systemrun -e cp866 dir C:\Users
systemrun -e utf-8 cmd /c ver
```

The encoding wrapper selects the corresponding Windows command code page (`1251`, `866`, or `65001`). Quoted arguments and command strings containing spaces must remain intact through command-line parsing and Zabbix item-key escaping.

## Temporary items and execution timing

Temporary items may not become available in the Zabbix server or proxy runtime cache immediately after creation. ZPT waits for a fresh item value within the configured timeout window. Where supported, it requests Check now once; the item update schedule is also used to obtain the value.

A timeout can indicate configuration-cache synchronization delay, proxy synchronization, agent unavailability, a busy agent, or a poller delay. It does not necessarily mean the command itself failed on the target. For commands that support `timeout=`, increase the value when the environment needs more time.

Temporary item history is retained in Zabbix. ZPT does not provide a CLI option to disable item history.

## Compatibility

ZPT detects the API version during connection and enables features according to the compatibility profile. The project documents a minimum Zabbix API version of 4.0. Registry item support requires Zabbix server and agent 6.2 or later. SMB upload/download is documented for Zabbix 5.0+ due to item-key length requirements.

Some Zabbix 8.0 installations may have API access disabled for user roles. If authentication or API calls fail with HTTP 401/403, check the permissions assigned to the Zabbix role used by ZPT, including API access.

Use `compat` inside the shell to see the detected profile and available capabilities.

## Runtime files

ZPT stores user data outside its installed package. Typical Linux paths include:

| Path | Contents |
|---|---|
| `~/.local/share/zpt/downloads` | Downloaded files |
| `~/.local/share/zpt/reports` | Enumeration reports |
| `~/.local/state/zpt/history` | Interactive command history |
| `~/.local/state/zpt/logs` | Audit logs |
| `~/.local/state/zpt/orphan_items.jsonl` | Temporary items pending cleanup |
| `~/.cache/zpt` | Cache data |
| `$XDG_RUNTIME_DIR/zpt/smb_stage` | Temporary SMB staging files |

ZPT honors `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, and `XDG_RUNTIME_DIR`. If `XDG_RUNTIME_DIR` is unavailable, the SMB staging path falls back to `/tmp/zpt-<uid>/smb_stage`.

## License

This project is licensed under the Apache License 2.0. See the LICENSE file for details.
