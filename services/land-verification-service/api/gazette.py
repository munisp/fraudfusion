"""Gazette / excision coverage and survey charting (Round 30).

Two checks from the Lands Bureau playbook that buyers skip most — and lose
land to:

  1. Excision coverage. For family/community land released by government,
     legitimacy lives in the Gazette — and only for the GAZETTED
     COORDINATES. A gazette that exists but covers different coordinates is
     the classic Ibeju-Lekki/Epe scam. ``excision_coverage`` verifies the
     gazetted polygon CONTAINS the surveyed parcel polygon (geospatial
     containment, not document presence).

  2. Survey charting. The Surveyor-General charts a survey plan against
     government overlays — acquisition, roads, canals, committed schemes.
     "A survey that won't chart = don't buy." ``chart_survey`` replicates
     the mechanics against caller-fed overlay polygons: any overlap with a
     committed overlay means the coordinates are not free.

Both are honest about data provenance: no gazette record or no overlay data
configured -> "unavailable" with the manual fallback named (Surveyor-
General's office, Alausa). Nothing is assumed free.
"""

from __future__ import annotations

from typing import Any, Optional

from api import geospatial

_OVERLAY_TYPES = {"acquisition", "road", "canal", "committed_scheme", "railway",
                  "pipeline", "urban_renewal"}


def excision_coverage(
    parcel_beacons: Any,
    gazette_record: Optional[dict[str, Any]],
    excision_applicable: bool = True,
) -> dict[str, Any]:
    """Verify the gazetted excision polygon contains the parcel polygon.

    gazette_record: {"gazette_ref", "gazette_date", "polygon" (beacon text
    or JSON [[lat, lon], ...]), "locality"}.

    excision_applicable (Round 32): False in states with no excision
    concept (e.g. the FCT, where all land is federal). The lane then
    reports not_applicable instead of penalizing a concept the state
    does not have.
    """
    if not excision_applicable:
        return {"status": "not_applicable",
                "reason": "excision is not a title concept in this state — "
                          "all land is administered by the state/federal "
                          "authority"}
    parcel = geospatial.parse_beacons(parcel_beacons)
    if len(parcel) < 3:
        return {"status": "unavailable",
                "reason": "parcel beacon polygon unavailable or unparseable "
                          "— coverage unmeasurable"}
    if not gazette_record:
        return {"status": "unavailable",
                "reason": "no gazette record supplied — excision coverage "
                          "unverifiable; obtain the Gazette and confirm at "
                          "the Lands Bureau"}
    gazette_poly = geospatial.parse_beacons(gazette_record.get("polygon"))
    if len(gazette_poly) < 3:
        return {"status": "unavailable",
                "reason": "gazette record carries no usable boundary polygon "
                          "— coverage unverifiable",
                "gazette_ref": gazette_record.get("gazette_ref")}
    contained = geospatial.polygon_contains(gazette_poly, parcel)
    if contained:
        return {"status": "covered",
                "gazette_ref": gazette_record.get("gazette_ref"),
                "gazette_date": gazette_record.get("gazette_date"),
                "detail": "surveyed parcel lies wholly inside the gazetted "
                          "excision boundary"}
    proximity = geospatial.centroid_geohash(gazette_poly)[:4] == \
        geospatial.centroid_geohash(parcel)[:4]
    return {"status": "outside_gazette",
            "gazette_ref": gazette_record.get("gazette_ref"),
            "gazette_date": gazette_record.get("gazette_date"),
            "near_gazette_boundary": proximity,
            "detail": "surveyed parcel is NOT contained in the gazetted "
                      "excision boundary — the gazette does not cover these "
                      "coordinates"}


def chart_survey(
    parcel_beacons: Any,
    overlays: Optional[list[dict[str, Any]]],
) -> dict[str, Any]:
    """Chart a surveyed parcel against government overlays.

    overlays: [{"type": acquisition|road|canal|committed_scheme|..., "name",
    "polygon"}] from the Surveyor-General / caller-fed GIS import. ``None``
    means no overlay source is configured (honest unavailable); an EMPTY
    list means overlays were checked and none intersect (free).
    """
    parcel = geospatial.parse_beacons(parcel_beacons)
    if len(parcel) < 3:
        return {"status": "unavailable",
                "reason": "parcel beacon polygon unavailable or unparseable "
                          "— charting impossible"}
    if overlays is None:
        return {"status": "unavailable",
                "reason": "no acquisition/road/canal overlay data configured "
                          "— charting incomplete; confirm at the Office of "
                          "the Surveyor-General, Alausa"}
    hits: list[dict[str, str]] = []
    for overlay in overlays:
        otype = str(overlay.get("type") or "").strip().lower()
        poly = geospatial.parse_beacons(overlay.get("polygon"))
        if len(poly) < 3 or otype not in _OVERLAY_TYPES:
            continue
        if geospatial.polygons_overlap(parcel, poly):
            hits.append({"type": otype,
                         "name": str(overlay.get("name") or "unnamed overlay"),
                         "detail": "parcel boundary intersects this overlay"})
    if hits:
        return {"status": "committed", "overlays_hit": hits,
                "detail": f"parcel intersects {len(hits)} committed "
                          "overlay(s) — the coordinates are NOT free"}
    return {"status": "free", "overlays_checked": len(overlays),
            "detail": "no overlap with any configured acquisition/road/"
                      "canal/scheme overlay"}
