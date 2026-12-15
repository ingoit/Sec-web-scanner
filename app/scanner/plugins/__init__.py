"""Auto-discovery of scanner plugins: every Plugin subclass in this package runs."""
import importlib
import pkgutil

from .base import Plugin, Finding, ScanContext


def load_plugins() -> list:
    plugins = []
    for info in pkgutil.iter_modules(__path__):
        if info.name == "base":
            continue
        module = importlib.import_module(f".{info.name}", __package__)
        for attr in vars(module).values():
            if isinstance(attr, type) and issubclass(attr, Plugin) and attr is not Plugin:
                plugins.append(attr())
    plugins.sort(key=lambda p: p.name)
    return plugins
