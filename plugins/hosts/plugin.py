from __future__ import annotations

class Plugin:
    name = "hosts"
    description = "List, refresh, search and inspect Zabbix hosts"
    usage = """Usage:
  hosts list [refresh]
      List hosts with stable selection numbers.

  hosts refresh
      Refresh the cached host list and display it.

  hosts get <hostid>
      Show complete information for a host ID.

  hosts search <name>
      Search by technical or visible name and number the results.
"""

    HOST_INDEX_CONTEXT = "hosts.numbered_list"

    def execute(self, args, session):
        if not session.is_authenticated():
            print("Not authenticated")
            return
        if not args:
            self.help()
            return

        command = args[0].lower()
        if command == "list":
            self.list_hosts(session, refresh=len(args) > 1 and args[1].lower() == "refresh")
        elif command == "refresh":
            self.list_hosts(session, refresh=True)
        elif command == "get":
            if len(args) != 2:
                print("Usage: hosts get <hostid>")
                return
            self.get_host(args[1], session)
        elif command == "search":
            if len(args) < 2:
                print("Usage: hosts search <name>")
                return
            self.search(" ".join(args[1:]), session)
        else:
            self.help()

    def list_hosts(self, session, refresh=False):
        hosts = session.hosts.list(refresh=refresh)
        session.set_context(self.HOST_INDEX_CONTEXT, hosts)
        self._print_hosts(hosts)
        if hosts:
            print()
            print("Select a host with: use <number>  (example: use 1)")

    def search(self, text, session):
        hosts = session.hosts.partial(text)
        session.set_context(self.HOST_INDEX_CONTEXT, hosts)
        self._print_hosts(hosts)
        if hosts:
            print()
            print("The displayed numbers can be used immediately with 'use <number>'.")

    @classmethod
    def _print_hosts(cls, hosts):
        if not hosts:
            print("No hosts found")
            return
        print(
            f"{'#':>4} {'ID':<10} {'HOST':<30} {'NAME':<35} "
            f"{'STATUS':<10} AVAILABILITY"
        )
        print("-" * 122)
        for number, host in enumerate(hosts, start=1):
            status = "enabled" if host.status == "0" else "disabled"
            interface = next(
                (item for item in host.interfaces if str(item.get("type")) == "1"),
                None,
            )
            value = str((interface or {}).get("available", "0"))
            availability = {"1": "available", "2": "unavailable"}.get(value, "unknown")
            print(
                f"{number:>4} {host.hostid:<10} {host.technical_name:<30} "
                f"{host.visible_name:<35} {status:<10} {availability}"
            )

    @staticmethod
    def get_host(hostid, session):
        result = session.client.host_get({
            "output": "extend",
            "hostids": [str(hostid)],
            "selectInterfaces": "extend",
            "selectInventory": "extend",
        }) or []
        if not result:
            print("Host not found")
            return
        for key, value in result[0].items():
            print(f"{key}: {value}")

    def help(self):
        print(self.usage)
