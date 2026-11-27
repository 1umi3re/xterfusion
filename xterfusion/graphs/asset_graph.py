"""Deterministic Asset Graph: global truth store merging external and internal assets (§4.2)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import urlparse

from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetRecord,
    AssetType,
    ValidationError,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore


def canonicalize_asset(
    asset_type: AssetType,
    value: str,
    parent_canonical_key: str | None = None,
) -> tuple[str, str]:
    """Deterministically compute (canonical_key, display_value) from a raw observation."""
    raw = (value or "").strip()
    if not raw:
        raise ValidationError("Asset observation value cannot be empty.")

    if asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
        cleaned = raw.lower()
        if "://" in cleaned:
            cleaned = urlparse(cleaned).hostname or cleaned
        cleaned = cleaned.split("/")[0].split(":")[0].rstrip(".")
        return f"{asset_type.value}:{cleaned}", cleaned

    if asset_type in (AssetType.IP, AssetType.INTERNAL_HOST):
        candidate = raw.strip().lower()
        try:
            ip_obj = ipaddress.ip_address(candidate)
            norm = str(ip_obj)
            # Both IP and internal_host sharing the same IP unify on host_ip key when IP-based
            return f"host:{norm}", norm
        except ValueError:
            norm = candidate.rstrip(".")
            return f"host:{norm}", norm

    if asset_type == AssetType.CIDR:
        net = ipaddress.ip_network(raw, strict=False)
        norm = str(net)
        return f"cidr:{norm}", norm

    if asset_type == AssetType.PORT:
        # Accepts either "8080" (with parent) or "10.0.0.1:8080"
        if ":" in raw and not raw.startswith(":"):
            host_part, port_part = raw.rsplit(":", 1)
            port_num = int(port_part)
            host_norm = host_part.strip().lower().rstrip(".")
            return f"port:{host_norm}:{port_num}", f"{host_norm}:{port_num}"
        port_num = int(raw)
        prefix = parent_canonical_key or "unknown"
        return f"port:{prefix}:{port_num}", f"{prefix}:{port_num}"

    if asset_type == AssetType.SERVICE:
        norm = raw.strip().lower()
        if parent_canonical_key and parent_canonical_key not in norm:
            return f"service:{parent_canonical_key}/{norm}", f"{norm} ({parent_canonical_key})"
        return f"service:{norm}", norm

    if asset_type == AssetType.ENDPOINT:
        parsed = urlparse(raw)
        if parsed.scheme and parsed.netloc:
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower()
            port = f":{parsed.port}" if parsed.port else ""
            path = parsed.path or "/"
            if path != "/" and path.endswith("/"):
                path = path.rstrip("/")
            norm = f"{scheme}://{host}{port}{path}"
            return f"endpoint:{norm}", norm
        norm = raw.strip()
        if parent_canonical_key:
            return f"endpoint:{parent_canonical_key}{norm}", norm
        return f"endpoint:{norm}", norm

    norm = raw.strip()
    return f"{asset_type.value}:{norm.lower()}", norm


def _infer_parent_domain(subdomain: str) -> str | None:
    parts = [p for p in subdomain.split(".") if p]
    if len(parts) >= 3:
        return ".".join(parts[1:])
    return None


class AssetGraph:
    """Global versioned Asset Graph computed deterministically by code, never by LLM self-merge."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    def get_version(self) -> int:
        row = self.store.fetchone(
            "SELECT value FROM asset_meta WHERE key = 'asset_graph_version'"
        )
        return int(row["value"]) if row else 0

    def _bump_version(self, conn: Any) -> int:
        cur = conn.execute("SELECT value FROM asset_meta WHERE key = 'asset_graph_version'")
        row = cur.fetchone()
        next_ver = (int(row["value"]) if row else 0) + 1
        conn.execute(
            "INSERT OR REPLACE INTO asset_meta (key, value) VALUES ('asset_graph_version', ?)",
            (str(next_ver),),
        )
        return next_ver

    def ingest_observation(
        self,
        obs: AssetObservation,
        task_id: str = "global",
    ) -> AssetRecord:
        """Deterministically normalize, deduplicate, merge provenance, and wire hierarchy edges."""
        parent_record: AssetRecord | None = None
        if obs.parent_type is not None and obs.parent_value:
            parent_record = self.ingest_observation(
                AssetObservation(
                    asset_type=obs.parent_type,
                    value=obs.parent_value,
                    origin=obs.origin,
                    owner=obs.owner,
                    source_ref=obs.source_ref,
                    scope_tag=obs.scope_tag,
                ),
                task_id=task_id,
            )

        canonical_key, display_value = canonicalize_asset(
            obs.asset_type,
            obs.value,
            parent_canonical_key=parent_record.canonical_key if parent_record else None,
        )

        # Deterministic subdomain -> parent domain hierarchy
        if obs.asset_type == AssetType.SUBDOMAIN and parent_record is None:
            parent_dom = _infer_parent_domain(display_value)
            if parent_dom:
                parent_record = self.ingest_observation(
                    AssetObservation(
                        asset_type=AssetType.DOMAIN,
                        value=parent_dom,
                        origin=obs.origin,
                        owner=obs.owner,
                        source_ref=obs.source_ref,
                        scope_tag=obs.scope_tag,
                    ),
                    task_id=task_id,
                )

        now = utc_now_iso()
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM assets WHERE canonical_key = ?",
                (canonical_key,),
            ).fetchone()

            if existing is None:
                version = self._bump_version(conn)
                asset_id = new_id("ast")
                origins = [obs.origin.value]
                attrs = dict(obs.attributes)
                if obs.source_ref:
                    attrs.setdefault("source_refs", [])
                    if obs.source_ref not in attrs["source_refs"]:
                        attrs["source_refs"].append(obs.source_ref)
                if obs.scope_tag:
                    attrs.setdefault("scope_tags", [])
                    if obs.scope_tag not in attrs["scope_tags"]:
                        attrs["scope_tags"].append(obs.scope_tag)

                conn.execute(
                    """
                    INSERT INTO assets
                    (asset_id, asset_type, canonical_key, display_value, origins_json,
                     owner, attributes_json, version, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset_id,
                        obs.asset_type.value,
                        canonical_key,
                        display_value,
                        json.dumps(origins),
                        obs.owner,
                        json.dumps(attrs, ensure_ascii=False),
                        version,
                        now,
                        now,
                    ),
                )
                record = AssetRecord(
                    asset_id=asset_id,
                    asset_type=obs.asset_type,
                    canonical_key=canonical_key,
                    display_value=display_value,
                    origins=origins,
                    owner=obs.owner,
                    attributes=attrs,
                    version=version,
                    created_at=now,
                    updated_at=now,
                )
            else:
                origins = json.loads(existing["origins_json"])
                changed = False
                if obs.origin.value not in origins:
                    origins.append(obs.origin.value)
                    changed = True

                attrs = json.loads(existing["attributes_json"])
                for k, v in obs.attributes.items():
                    if k not in attrs or attrs[k] != v:
                        attrs[k] = v
                        changed = True
                if obs.source_ref:
                    refs = attrs.setdefault("source_refs", [])
                    if obs.source_ref not in refs:
                        refs.append(obs.source_ref)
                        changed = True
                if obs.scope_tag:
                    tags = attrs.setdefault("scope_tags", [])
                    if obs.scope_tag not in tags:
                        tags.append(obs.scope_tag)
                        changed = True

                owner = existing["owner"] or obs.owner
                if owner != existing["owner"]:
                    changed = True

                version = int(existing["version"])
                if changed:
                    version = self._bump_version(conn)
                    conn.execute(
                        """
                        UPDATE assets
                        SET origins_json = ?, owner = ?, attributes_json = ?,
                            version = ?, updated_at = ?
                        WHERE asset_id = ?
                        """,
                        (
                            json.dumps(origins),
                            owner,
                            json.dumps(attrs, ensure_ascii=False),
                            version,
                            now,
                            existing["asset_id"],
                        ),
                    )
                record = AssetRecord(
                    asset_id=existing["asset_id"],
                    asset_type=AssetType(existing["asset_type"]),
                    canonical_key=existing["canonical_key"],
                    display_value=existing["display_value"],
                    origins=origins,
                    owner=owner,
                    attributes=attrs,
                    version=version,
                    created_at=existing["created_at"],
                    updated_at=now if changed else existing["updated_at"],
                )

            if parent_record is not None and parent_record.asset_id != record.asset_id:
                rel_type = (
                    "parent_domain_of"
                    if record.asset_type == AssetType.SUBDOMAIN
                    else "contains"
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO asset_relations
                    (relation_id, parent_asset_id, child_asset_id, relation_type, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (new_id("arel"), parent_record.asset_id, record.asset_id, rel_type, now),
                )

        self.store.record_audit(
            task_id=task_id,
            actor="asset_graph",
            event_type="asset_ingested",
            payload={
                "asset_id": record.asset_id,
                "canonical_key": record.canonical_key,
                "origin": obs.origin.value,
                "origins": record.origins,
                "version": record.version,
            },
        )
        return record

    def import_external_batch(
        self,
        observations: list[AssetObservation],
        task_id: str = "global",
        source_version: str = "",
    ) -> dict[str, Any]:
        """Import external attack surface assets (e.g. from iEASM) into the unified Asset Graph."""
        records: list[AssetRecord] = []
        for obs in observations:
            if source_version:
                obs.attributes = {**obs.attributes, "external_source_version": source_version}
            obs.origin = AssetOrigin.EXTERNAL_IMPORT
            records.append(self.ingest_observation(obs, task_id=task_id))
        return {
            "imported_count": len(records),
            "asset_graph_version": self.get_version(),
            "asset_ids": [r.asset_id for r in records],
        }

    def get_asset(self, asset_id: str) -> AssetRecord | None:
        row = self.store.fetchone("SELECT * FROM assets WHERE asset_id = ?", (asset_id,))
        return self._row_to_record(row) if row else None

    def find_by_canonical_key(self, canonical_key: str) -> AssetRecord | None:
        row = self.store.fetchone(
            "SELECT * FROM assets WHERE canonical_key = ?", (canonical_key,)
        )
        return self._row_to_record(row) if row else None

    def list_assets(
        self,
        origin: AssetOrigin | None = None,
        asset_type: AssetType | None = None,
    ) -> list[AssetRecord]:
        sql = "SELECT * FROM assets"
        params: list[Any] = []
        if asset_type is not None:
            sql += " WHERE asset_type = ?"
            params.append(asset_type.value)
        sql += " ORDER BY created_at ASC, rowid ASC"
        rows = self.store.fetchall(sql, tuple(params))
        records = [self._row_to_record(r) for r in rows]
        if origin is not None:
            records = [r for r in records if origin.value in r.origins]
        return records

    def list_relations(self) -> list[dict[str, Any]]:
        return self.store.fetchall("SELECT * FROM asset_relations ORDER BY created_at ASC")

    def snapshot(self) -> dict[str, Any]:
        assets = self.list_assets()
        relations = self.list_relations()
        return {
            "version": self.get_version(),
            "asset_count": len(assets),
            "assets": [
                {
                    "asset_id": a.asset_id,
                    "asset_type": a.asset_type.value,
                    "canonical_key": a.canonical_key,
                    "display_value": a.display_value,
                    "origins": a.origins,
                    "owner": a.owner,
                    "attributes": a.attributes,
                    "version": a.version,
                }
                for a in assets
            ],
            "relations": relations,
        }

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> AssetRecord:
        return AssetRecord(
            asset_id=row["asset_id"],
            asset_type=AssetType(row["asset_type"]),
            canonical_key=row["canonical_key"],
            display_value=row["display_value"],
            origins=json.loads(row["origins_json"]),
            owner=row["owner"],
            attributes=json.loads(row["attributes_json"]),
            version=int(row["version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
