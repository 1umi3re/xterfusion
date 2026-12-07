"""Post-remediation finding retests with immutable snapshots and conservative verdicts.

Public API::

    from xterfusion.retest import RetestService, ensure_retest_schema

    ensure_retest_schema(store)
    service = RetestService(store, verifier, exploration_graph)
    retest = service.create(finding_id, requested_by="operator", note="after WAF rule")
    retest = service.run(retest["retest_id"])
    assert retest["status"] == "completed"
    assert retest["verdict"] in {"reproduced", "fixed", "inconclusive"}

Verdict semantics are documented in :mod:`xterfusion.retest.service`: ``fixed``
is only ever returned by a *completed* retest whose verifier evidence shows the
issue is no longer reproducible.
"""

from .schema import RETEST_COLUMNS, RETEST_SCHEMA_SQL, ensure_retest_schema
from .service import (
    ACTIVE_RETEST_STATUSES,
    DEFAULT_RETEST_LIMIT,
    MAX_RETEST_LIMIT,
    RETEST_STATUSES,
    RETEST_VERDICTS,
    TERMINAL_RETEST_STATUSES,
    RetestService,
)

__all__ = [
    "ACTIVE_RETEST_STATUSES",
    "DEFAULT_RETEST_LIMIT",
    "MAX_RETEST_LIMIT",
    "RETEST_COLUMNS",
    "RETEST_SCHEMA_SQL",
    "RETEST_STATUSES",
    "RETEST_VERDICTS",
    "TERMINAL_RETEST_STATUSES",
    "RetestService",
    "ensure_retest_schema",
]
