"""Suite modules. Importing this package registers every built-in suite.

``S-ENC-1`` is deliberately absent: no encryption suite is built here.
"""

from __future__ import annotations

from . import s_ckp_1, s_ckp_1f, s_legacy_v1, s_sig_1

__all__ = ["s_ckp_1", "s_ckp_1f", "s_legacy_v1", "s_sig_1"]
