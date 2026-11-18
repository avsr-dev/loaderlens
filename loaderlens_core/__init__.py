"""loaderlens core - API hash resolution shared by the IDA plugin and CLI.

Kept free of IDA imports so the tables and resolvers can be unit-tested and
used offline.
"""

from .hashes import (  # noqa: F401
    HASH_SPECS,
    HashSpec,
    HashTable,
    Hit,
    Match,
    build_table,
    compute,
    format_comment,
    resolve_value,
    scan_blob,
)
from .winapi import SEED_APIS, load_wordlist, seed_entries  # noqa: F401

__version__ = "0.4.0"
