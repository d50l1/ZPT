import re

LINE = "=" * 78
SEP = "-" * 78
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": "\033[1;97;41m",
    "HIGH": "\033[1;31m",
    "MEDIUM": "\033[1;33m",
    "LOW": "\033[1;36m",
    "INFO": "\033[1;34m",
}
ANSI_RESET = "\033[0m"
MODULE_VERSION = "2026.07.15-users-no-wmi"

class TeeStream:
    def __init__(self, *streams):
        self.streams = streams
    def write(self, data):
        for stream in self.streams:
            output = data
            if not getattr(stream, "isatty", lambda: False)():
                output = ANSI_RE.sub("", output)
            stream.write(output)
        return len(data)
    def flush(self):
        for stream in self.streams:
            stream.flush()
    def isatty(self):
        return any(getattr(stream, "isatty", lambda: False)() for stream in self.streams)

WINDOWS_WMI = {
    "os": (r"root\cimv2", "SELECT Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime FROM Win32_OperatingSystem"),
    "network": (r"root\cimv2", "SELECT Description,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"),
    "process": (r"root\cimv2", "SELECT Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine FROM Win32_Process"),
    "groups": (r"root\cimv2", "SELECT Name,Description,SID FROM Win32_Group WHERE LocalAccount=True"),
    "antivirus": (r"root\SecurityCenter2", "SELECT displayName,pathToSignedProductExe,pathToSignedReportingExe,productState,timestamp FROM AntiVirusProduct"),
}
