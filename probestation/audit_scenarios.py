"""Assembly helpers that feed the existing certification station into the audit.

The reconstruction stage already produces, for every *named* slot, contact
evidence (supporting beats + exclusions) and the named probe.  These helpers
turn those verified facts into the audit layer's :class:`SlotBinding`,
:class:`CalibrationCertificate` and :class:`CertifiedReading` objects, applying
the *currently current* calibration curve at ingestion time.

Identity is still never invented here: every binding is copied from a
``Reconstruction.fixed`` entry that carries ``Reconstruction.evidence``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .audit_engine import ProbeAuditEngine
from .audit_types import (
    CalibrationCertificate,
    CertifiedReading,
    SlotBinding,
    Thresholds,
)
from .calibrate import CalibrationCurve


def binding_from_reconstruction(
    reconstruction,
    slot: str,
    from_tick: int,
    to_tick: Optional[int] = None,
    *,
    moved_same_probe: bool = False,
) -> SlotBinding:
    """Build a contact-evidenced binding for a slot the reconstruction named."""
    if slot not in reconstruction.fixed:
        raise ValueError(
            f"slot {slot} is not named by the reconstruction; no binding allowed"
        )
    evidence = reconstruction.evidence[slot]
    return SlotBinding(
        slot=slot,
        probe_id=reconstruction.fixed[slot],
        from_tick=from_tick,
        to_tick=to_tick,
        evidence=evidence.as_dict(),
        moved_same_probe=moved_same_probe,
    )


def certificate_for_probe(
    curve: CalibrationCurve, valid_from_tick: int, valid_to_tick: Optional[int] = None
) -> CalibrationCertificate:
    return CalibrationCertificate(
        certificate_id=f"cert-{curve.probe_id}-{curve.revision}",
        probe_id=curve.probe_id,
        revision=curve.revision,
        valid_from_tick=valid_from_tick,
        valid_to_tick=valid_to_tick,
    )


@dataclass
class AuditFixture:
    """A wired engine plus the curves/certificates used to build it."""

    engine: ProbeAuditEngine
    curves: Dict[str, CalibrationCurve]
    certificates: Dict[str, CalibrationCertificate]
    bindings: List[SlotBinding]


def build_fixture(
    reconstruction,
    curves: Dict[str, CalibrationCurve],
    named_slots: Sequence[str],
    from_tick: int = 1,
    to_tick: Optional[int] = None,
    thresholds: Optional[Thresholds] = None,
) -> AuditFixture:
    """Create an engine with a certificate and a contact binding per named slot."""
    engine = ProbeAuditEngine(thresholds)
    certs: Dict[str, CalibrationCertificate] = {}
    bindings: List[SlotBinding] = []
    for slot in named_slots:
        if slot not in reconstruction.fixed:
            continue
        probe_id = reconstruction.fixed[slot]
        curve = curves[probe_id]
        cert = certificate_for_probe(curve, from_tick, to_tick)
        if cert.certificate_id not in certs:
            engine.add_certificate(cert)
            certs[cert.certificate_id] = cert
        binding = binding_from_reconstruction(reconstruction, slot, from_tick, to_tick)
        engine.add_binding(binding)
        bindings.append(binding)
    return AuditFixture(engine, curves, certs, bindings)


def make_reading(
    reading_id: str,
    tick: int,
    slot: str,
    probe_id: str,
    engineering_value: float,
    certificate_id: str,
    contact_evidence: dict,
    received_at: int,
    *,
    replaces: Optional[str] = None,
    note: str = "",
) -> CertifiedReading:
    """Construct a certified (already converted) reading with full provenance."""
    return CertifiedReading(
        reading_id=reading_id,
        tick=tick,
        slot=slot,
        probe_id=probe_id,
        value=engineering_value,
        certificate_id=certificate_id,
        contact_evidence=dict(contact_evidence),
        received_at=received_at,
        replaces_reading_id=replaces,
        note=note,
    )


def reading_through_curve(
    reading_id: str,
    tick: int,
    slot: str,
    raw: int,
    fixture: AuditFixture,
    reconstruction,
    received_at: int,
) -> CertifiedReading:
    """Convert a raw integer under the named probe's current curve and certify."""
    probe_id = reconstruction.fixed[slot]
    curve = fixture.curves[probe_id]
    cert = next(c for c in fixture.certificates.values() if c.probe_id == probe_id)
    evidence = reconstruction.evidence[slot].as_dict()
    return make_reading(
        reading_id,
        tick,
        slot,
        probe_id,
        curve.convert(raw),
        cert.certificate_id,
        evidence,
        received_at,
    )


def feed_curve(
    engine: ProbeAuditEngine,
    fixture: AuditFixture,
    probe_id: str,
    slot: str,
    points: Sequence[Tuple[int, float]],
    contact_evidence: dict,
    *,
    id_prefix: str = "r",
    first_received_at: int = 1,
) -> List[CertifiedReading]:
    """Feed ``[(tick, engineering_value), ...]`` for one named probe in order.

    Desk receive time follows the tick order unless overridden, which is the
    normal live-watch ordering.
    """
    cert = next(c for c in fixture.certificates.values() if c.probe_id == probe_id)
    out: List[CertifiedReading] = []
    for offset, (tick, value) in enumerate(points):
        reading = make_reading(
            f"{id_prefix}-{probe_id}-{tick}",
            tick,
            slot,
            probe_id,
            value,
            cert.certificate_id,
            contact_evidence,
            first_received_at + offset,
        )
        engine.ingest(reading)
        out.append(reading)
    return out
