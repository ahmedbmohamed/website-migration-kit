"""sitemove: move websites from an old server to a new one, safely and verified.

Runs on the NEW server and only reads from the OLD one (SSH), so the old site keeps
working until DNS is switched, and rollback is always possible.
"""
__version__ = "0.1.0"
