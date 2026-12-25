"""Modular language-specific enterprise call-graph bridges.

Bridge modules MUST NOT import ``call_chain_engine`` (they duck-type the
``CallSupergraph`` interface instead) so ``audit_engine`` stays strictly
acyclic.
"""

from __future__ import annotations

from .go_bridges import apply_go_bridges
from .java_bridges import apply_java_bridges
from .node_php_bridges import apply_node_php_bridges
from .python_bridges import apply_python_bridges

__all__ = [
    "apply_go_bridges",
    "apply_java_bridges",
    "apply_node_php_bridges",
    "apply_python_bridges",
]
