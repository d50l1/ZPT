from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from plugins import _smb_transfer_auto_v6 as helper
from plugins._smb_transfer_auto_v6 import (
    MODULE_VERSION,
    ProjectPaths,
    TemporarySMBShare,
    TransferError,
    TransferSupport,
)


class TransferPlugin:
    """Shared upload/download command lifecycle."""

    operation = "TRANSFER"
    description = (
        "Transfer a file through an automatic temporary SMB share"
    )
    HELP = ""

    def execute(self, args, session):
        if (
            args
            and str(args[0]).lower()
            in {
                "help",
                "-h",
                "--help",
            }
        ):
            self._print_help()
            return

        if (
            args
            and str(args[0]).lower()
            in {
                "version",
                "debug",
            }
        ):
            self._print_version()
            return

        state = {
            "host": "",
            "source": "",
            "destination": "",
        }

        work_dir = None

        try:
            self._check_compatibility(session)

            ProjectPaths.prepare()

            selected = TransferSupport.require_host(
                session
            )

            target = TransferSupport.resolve_target(
                session,
                selected,
            )

            state["host"] = target.technical_name

            os_type = TransferSupport.detect_os(
                session,
                target.technical_name,
            )

            local_ip = (
                TransferSupport.local_ip_for_target(
                    target.address
                )
            )

            work_dir = (
                ProjectPaths.RUNTIME
                / uuid.uuid4().hex
            )

            work_dir.mkdir(
                parents=True,
                exist_ok=False,
            )

            rows, size = self._transfer(
                args=args,
                session=session,
                target=target,
                os_type=os_type,
                local_ip=local_ip,
                work_dir=work_dir,
                state=state,
            )

            TransferSupport.audit(
                self.operation,
                "SUCCESS",
                host=target.technical_name,
                host_ip=target.address,
                source=state["source"],
                destination=state["destination"],
                size=size,
            )

            TransferSupport.print_summary(
                f"SMB {self.operation} COMPLETED",
                (
                    *rows,
                    (
                        "Size",
                        TransferSupport.format_size(
                            size
                        ),
                    ),
                    (
                        "Audit log",
                        ProjectPaths.AUDIT_LOG,
                    ),
                ),
            )

        except (EOFError, KeyboardInterrupt):
            print(
                f"{self.name.capitalize()} cancelled."
            )

        except Exception as error:
            TransferSupport.audit(
                self.operation,
                "ERROR",
                host=state["host"],
                source=state["source"],
                destination=state["destination"],
                error=error,
            )

            print(
                f"{self.name.capitalize()} error: {error}"
            )

        finally:
            if work_dir is not None:
                shutil.rmtree(
                    work_dir,
                    ignore_errors=True,
                )

    @staticmethod
    def _check_compatibility(session):
        profile = getattr(
            getattr(
                session,
                "client",
                None,
            ),
            "compatibility",
            None,
        )

        if (
            profile is not None
            and not profile.supports_smb_transfer
        ):
            raise TransferError(
                f"SMB transfer is disabled for "
                f"Zabbix API {profile.raw_version}: "
                f"item keys are limited to "
                f"{profile.max_item_key_length} characters. "
                f"Use Zabbix 5.0+ for upload/download."
            )

    def _print_help(self):
        if self.HELP:
            print(
                self.HELP.strip()
            )
            return

        print(
            f"{self.name} — {self.description}"
        )

    def _print_version(self):
        print(
            f"{self.name} module : {MODULE_VERSION}"
        )

        print(
            f"helper file     : {helper.__file__}"
        )

        print(
            "SMB launcher    : "
            f"{TemporarySMBShare.launcher_diagnostics()}"
        )

    def _transfer(self, **kwargs):
        raise NotImplementedError


class UploadPlugin(TransferPlugin):
    name = "upload"
    operation = "UPLOAD"
    description = (
        "Upload a local file through an automatic temporary SMB share"
    )

    HELP = r"""
Usage:
  upload <local_file> [remote_file]
         [overwrite=true|false] [timeout=120]

Examples:
  upload ./test.txt
  upload ./test.txt C:\Temp\test.txt
  upload ./tool.exe C:\Users\Public\tool.exe
  upload ./archive.zip C:\Temp\archive.zip overwrite=true
  upload ./large.zip C:\Temp\large.zip timeout=300

Source:
  local_file          Local file on the system where ZPT is running.
  Relative and absolute paths are supported.

Destination:
  remote_file         Destination path on the selected Zabbix host.
  If omitted, the module selects the default destination automatically.

Options:
  overwrite=true      Allow replacement of an existing remote file.
  overwrite=false     Do not replace an existing remote file.
  timeout=120         Transfer timeout in seconds.

Host selection:
  The host selected by 'use' is used as the destination.
  Select a host first with:
    use <host>

Transfer:
  The module creates a temporary SMB share and instructs the selected
  Zabbix agent to retrieve the staged file.
  The transferred file size is verified after completion.

Other:
  upload help
  upload version
"""

    def _transfer(
        self,
        *,
        args,
        session,
        target,
        os_type,
        local_ip,
        work_dir,
        state
    ):
        (
            source_text,
            destination,
            options,
        ) = TransferSupport.parse_upload_args(
            args
        )

        source = (
            Path(source_text)
            .expanduser()
            .resolve()
        )

        if not source.is_file():
            raise TransferError(
                f"Local source file not found: "
                f"{source}"
            )

        destination = (
            destination
            or TransferSupport.default_upload_destination(
                os_type,
                source,
            )
        )

        TransferSupport.validate_remote_path(
            os_type,
            destination,
        )

        state.update(
            source=source,
            destination=destination,
        )

        stage_name = (
            TransferSupport.stage_filename(
                source.name
            )
        )

        stage_path = (
            work_dir
            / stage_name
        )

        shutil.copy2(
            source,
            stage_path,
        )

        expected_size = (
            stage_path.stat().st_size
        )

        with TemporarySMBShare(
            work_dir,
            local_ip
        ) as share:
            builders = {
                "windows": (
                    TransferSupport.windows_upload_command
                ),
                "linux": (
                    TransferSupport.linux_upload_command
                ),
            }

            builder = builders.get(
                os_type
            )

            if builder is None:
                raise TransferError(
                    f"Unsupported operating system: "
                    f"{os_type}"
                )

            command = builder(
                share=share,
                stage_name=stage_name,
                destination=destination,
                overwrite=options.overwrite,
            )

            output = (
                TransferSupport.run_system_command(
                    session=session,
                    host=target.technical_name,
                    command=command,
                    timeout=options.timeout,
                )
            )

            remote_size = (
                TransferSupport.parse_size(
                    output
                )
            )

        if remote_size != expected_size:
            raise TransferError(
                f"Size verification failed: "
                f"local={expected_size}, "
                f"remote={remote_size}"
            )

        rows = (
            (
                "Host",
                target.technical_name,
            ),
            (
                "Host IP",
                target.address,
            ),
            (
                "Operating system",
                os_type,
            ),
            (
                "Local source",
                source,
            ),
            (
                "Remote destination",
                destination,
            ),
        )

        return (
            rows,
            remote_size,
        )


class DownloadPlugin(TransferPlugin):
    name = "download"
    operation = "DOWNLOAD"
    description = (
        "Download a file through an automatic temporary SMB share"
    )

    HELP = r"""
Usage:
  download <remote_file> [local_file]
           [overwrite=true|false] [timeout=120]

Examples:
  download C:\Temp\test.txt
  download C:\Temp\test.txt ./test.txt
  download C:\Users\Public\data.zip ./data.zip
  download C:\Temp\data.zip ./data.zip overwrite=true
  download C:\Temp\large.zip ./large.zip timeout=300

Source:
  remote_file         File on the selected Zabbix host.
  Use the full Windows or Linux path.

Destination:
  local_file          Local destination on the system where ZPT is running.
  If omitted, the module selects the local destination automatically.

Options:
  overwrite=true      Allow replacement of an existing local file.
  overwrite=false     Do not replace an existing local file.
  timeout=120         Transfer timeout in seconds.

Host selection:
  The host selected by 'use' is used as the source.
  Select a host first with:
    use <host>

Transfer:
  The module creates a temporary SMB share and instructs the selected
  Zabbix agent to copy the requested file to it.
  The transferred file size is verified before the file is saved locally.

Other:
  download help
  download version
"""

    def _transfer(
        self,
        *,
        args,
        session,
        target,
        os_type,
        local_ip,
        work_dir,
        state
    ):
        (
            remote_source,
            requested,
            options,
        ) = TransferSupport.parse_download_args(
            args
        )

        TransferSupport.validate_remote_path(
            os_type,
            remote_source,
        )

        destination = (
            TransferSupport.resolve_local_destination(
                requested=requested,
                host=target.technical_name,
                remote_source=remote_source,
            )
            .expanduser()
            .resolve()
        )

        if (
            destination.exists()
            and not options.overwrite
        ):
            raise TransferError(
                f"Local destination already exists: "
                f"{destination}. "
                f"Use overwrite=true."
            )

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        state.update(
            source=remote_source,
            destination=destination,
        )

        stage_name = (
            TransferSupport.stage_filename(
                remote_source
            )
        )

        stage_path = (
            work_dir
            / stage_name
        )

        with TemporarySMBShare(
            work_dir,
            local_ip
        ) as share:
            builders = {
                "windows": (
                    TransferSupport.windows_download_command
                ),
                "linux": (
                    TransferSupport.linux_download_command
                ),
            }

            builder = builders.get(
                os_type
            )

            if builder is None:
                raise TransferError(
                    f"Unsupported operating system: "
                    f"{os_type}"
                )

            command = builder(
                share=share,
                source=remote_source,
                stage_name=stage_name,
            )

            output = (
                TransferSupport.run_system_command(
                    session=session,
                    host=target.technical_name,
                    command=command,
                    timeout=options.timeout,
                )
            )

            remote_size = (
                TransferSupport.parse_size(
                    output
                )
            )

            TransferSupport.wait_for_file(
                stage_path,
                remote_size,
                options.timeout,
            )

        local_size = (
            stage_path.stat().st_size
        )

        if local_size != remote_size:
            raise TransferError(
                f"Size verification failed: "
                f"remote={remote_size}, "
                f"local={local_size}"
            )

        if destination.exists():
            destination.unlink()

        shutil.move(
            str(stage_path),
            str(destination),
        )

        rows = (
            (
                "Host",
                target.technical_name,
            ),
            (
                "Host IP",
                target.address,
            ),
            (
                "Operating system",
                os_type,
            ),
            (
                "Remote source",
                remote_source,
            ),
            (
                "Local destination",
                destination,
            ),
        )

        return (
            rows,
            local_size,
        )
