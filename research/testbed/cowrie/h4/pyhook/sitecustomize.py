"""Load the H4 decoy commands into Cowrie (research/testbed/cowrie/h4).

Python imports this file at start-up when its directory is on PYTHONPATH. When
MIRAGE_TWIN is set, it waits for Cowrie's shell protocol module to load and then
adds the H4 commands to it; otherwise it does nothing.
"""

import importlib.abc
import os
import sys

TARGET = "cowrie.shell.protocol"


class _AfterImport(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path, target=None):
        if name != TARGET:
            return None
        sys.meta_path.remove(self)
        import importlib.util
        spec = importlib.util.find_spec(name)
        original = spec.loader.exec_module

        def exec_module(module):
            original(module)
            import mirage_h4
            n = mirage_h4.install(module)
            print(f"mirage H4: {n} command names from {os.environ['MIRAGE_TWIN']}", file=sys.stderr)

        spec.loader.exec_module = exec_module
        return spec


if os.environ.get("MIRAGE_TWIN"):
    sys.meta_path.insert(0, _AfterImport())
