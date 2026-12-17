from __future__ import annotations

import importlib
from pathlib import Path
import traceback

class PluginLoader:
    """Dynamic plugin loader independent of the process working directory."""

    def __init__(self, plugin_dir=None, verbose=False):
        project_root = Path(__file__).resolve().parents[1]
        if plugin_dir is None:
            self.plugin_dir = project_root / "plugins"
        else:
            candidate = Path(plugin_dir)
            self.plugin_dir = candidate if candidate.is_absolute() else project_root / candidate
        self.verbose = bool(verbose)
        self.plugin_sources = {}

    def load(self):
        plugins = {}
        self.plugin_sources = {}
        if not self.plugin_dir.is_dir():
            return plugins

        for path in sorted(self.plugin_dir.glob("*.py")):
            if path.name.startswith("_"):
                continue
            self._load_one(f"plugins.{path.stem}", plugins)

        for directory in sorted(self.plugin_dir.iterdir()):
            if not directory.is_dir() or directory.name.startswith("_"):
                continue
            if not (directory / "plugin.py").is_file():
                continue
            self._load_one(f"plugins.{directory.name}.plugin", plugins)

        return plugins

    def _load_one(self, import_name, plugins):
        try:
            module = importlib.import_module(import_name)
            plugin = self._create_plugin(module)
            if plugin is None:
                return

            names = [str(plugin.name)] + [
                str(alias) for alias in getattr(plugin, "aliases", ())
                if str(alias).strip()
            ]
            for command in names:
                previous_source = self.plugin_sources.get(command)
                if previous_source:
                    print(
                        f"[PLUGIN WARNING] Duplicate command '{command}': "
                        f"{previous_source} -> {import_name}"
                    )
                plugins[command] = plugin
                self.plugin_sources[command] = import_name
        except Exception:
            print(f"[PLUGIN ERROR] {import_name}")
            traceback.print_exc()

    def _create_plugin(self, module):
        if not hasattr(module, "Plugin"):
            if self.verbose:
                print(f"[PLUGIN] {module.__name__}: class Plugin not found.")
            return None
        plugin = module.Plugin()
        if not hasattr(plugin, "name"):
            raise AttributeError(f"{module.__name__}.Plugin has no attribute 'name'")
        return plugin
