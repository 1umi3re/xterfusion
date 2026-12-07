"""Asset subsystem: external import, DNS/HTTP enrichment, and DSL asset queries.

Public surface
--------------
* :class:`AssetRecord` / :func:`parse_csv` / :func:`parse_json` /
  :func:`import_file` / :func:`to_observations` - feed parsing + normalization.
* :class:`AssetImportService` - source CRUD, import runs, CSV/JSON imports and
  ScopeSentry MCP synchronization on top of the deterministic Asset Graph.
* :class:`EnrichEngine` - bounded/cooldown background DNS + scope-gated HTTP
  enrichment.
* :func:`parse_dsl` / :func:`query_assets` / :func:`list_asset_counts` -
  injection-safe DSL queries over the ``assets`` table.

Note: :class:`AssetRecord` here is the *import* record (value/asset_type/attrs/
source/owner); the canonical graph record is :class:`xterfusion.models.AssetRecord`.
"""

from xterfusion.assets.dsl import (
    ALLOWED_FIELDS,
    ALLOWED_OPS,
    DEFAULT_RESULT_LIMIT,
    MAX_RESULT_LIMIT,
    DSLParseError,
    list_asset_counts,
    parse_dsl,
    query_assets,
)
from xterfusion.assets.enrich import (
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_QUEUE_SIZE,
    MAX_HTTP_BODY_BYTES,
    EnrichEngine,
    default_http_prober,
    default_resolver,
)
from xterfusion.assets.importers import (
    CANONICAL_ASSET_TYPES,
    MAX_IMPORT_BYTES,
    AssetImportService,
    AssetRecord,
    bound_attributes,
    graph_asset_type,
    import_file,
    infer_asset_type,
    mask_config,
    normalize_asset_type,
    parse_csv,
    parse_file,
    parse_json,
    to_observations,
)

__all__ = [
    "ALLOWED_FIELDS",
    "ALLOWED_OPS",
    "CANONICAL_ASSET_TYPES",
    "DEFAULT_HTTP_TIMEOUT",
    "DEFAULT_QUEUE_SIZE",
    "DEFAULT_RESULT_LIMIT",
    "DSLParseError",
    "EnrichEngine",
    "MAX_HTTP_BODY_BYTES",
    "MAX_IMPORT_BYTES",
    "MAX_RESULT_LIMIT",
    "AssetImportService",
    "AssetRecord",
    "bound_attributes",
    "default_http_prober",
    "default_resolver",
    "graph_asset_type",
    "import_file",
    "infer_asset_type",
    "list_asset_counts",
    "mask_config",
    "normalize_asset_type",
    "parse_csv",
    "parse_dsl",
    "parse_file",
    "parse_json",
    "query_assets",
    "to_observations",
]
