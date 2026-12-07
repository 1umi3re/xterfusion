"""Declarative external-tool adapter framework (P1 tool fabric).

Public surface:
    AdapterSpec / AdapterValidationError / load_adapter_dict   (schema)
    build_argv / scope_targets / AdapterArgError               (argv builder)
    parse_output                                              (output parser)
    AdapterCatalog / adapter_to_tool_spec / sync_adapters     (registry)
"""

from xterfusion.toolpacks.build import (
    AdapterArgError,
    build_argv,
    describe_params,
    scope_targets,
    split_additional_args,
)
from xterfusion.toolpacks.parse import parse_output
from xterfusion.toolpacks.registry import (
    AdapterCatalog,
    adapter_to_tool_spec,
    available_adapter_names,
    list_adapter_rows,
    probe_adapters,
    record_probe,
    sync_adapters,
)
from xterfusion.toolpacks.schema import (
    AdapterSpec,
    AdapterValidationError,
    AvailabilitySpec,
    OutputSpec,
    ParamSpec,
    ScopeBinding,
    load_adapter_dict,
)

__all__ = [
    "AdapterArgError",
    "AdapterCatalog",
    "AdapterSpec",
    "AdapterValidationError",
    "AvailabilitySpec",
    "OutputSpec",
    "ParamSpec",
    "ScopeBinding",
    "adapter_to_tool_spec",
    "available_adapter_names",
    "build_argv",
    "describe_params",
    "list_adapter_rows",
    "load_adapter_dict",
    "parse_output",
    "probe_adapters",
    "record_probe",
    "scope_targets",
    "split_additional_args",
    "sync_adapters",
]
