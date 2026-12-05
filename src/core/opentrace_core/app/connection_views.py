"""Multi-BOM Stage 1/2: the read-only cross-BOM connection projection of the bound discovery assessment.

The same binding, session and artifact-digest checks as the other BOM v1 projections run first (``project_bom_connections`` ->
``_bom_source``). Kept out of ``views.py`` (a protected surface) and called by the server's own route handler.
"""
from opentrace_core.bombridge_adapter import AdapterError
from opentrace_core.bombridge_adapter.gaps import project_bom_connections

from .views import ViewError
from .workbench_binding import build_binding


def bom_connections(analysis, *, kind=None, family_pair=None, query="", candidate_id=None, connection_id=None, offset=0):
    g = analysis.gaps
    if not isinstance(g, dict) or g.get("status") != "compared":
        raise ViewError("not_found", "no bound discovery comparison is available")
    try:
        return project_bom_connections(g["assessment"], context=analysis.context, workbench_binding=build_binding(analysis),
                                       artifacts=analysis.records, read_artifact=analysis.read, kind=kind, family_pair=family_pair,
                                       query=query, candidate_id=candidate_id, connection_id=connection_id, offset=offset)
    except AdapterError as exc:
        err = exc.errors[0]
        if err.detail in ("unknown_candidate", "unknown_record"):
            raise ViewError("not_found", "BOM connection or candidate not found")
        if err.code in ("session_mismatch", "configuration_mismatch", "revision_mismatch", "artifact_digest_mismatch"):
            raise ViewError("binding_mismatch", "BOM assessment binding changed")
        raise ViewError("invalid_request" if err.detail.startswith("invalid_projection_request") else "projection_failed", err.detail)
