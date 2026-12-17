"""Compatibility shim for the adaptive VFS walker.

New code imports :mod:`plugins._vfs_walk_v2` directly so an older helper left
in the project cannot cause a caller/signature mismatch.
"""

from plugins._vfs_walk_v2 import *  # noqa: F401,F403
