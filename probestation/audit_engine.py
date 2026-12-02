"""Named-probe state engine for the simulated accident alarm audit.

The engine is deterministic and *re-derivable*: it keeps the certified facts
(certificates, slot bindings, halt/hand-over boundaries, versioned readings)
and recomputes every proven state segment from them.  No state is ever mutated
in place -- a late correction adds a new reading version and the whole timeline
is rebuilt, so an old decision can always be re-examined against the new facts.

State rules (see :mod:`probestation.audit_types`)
-------------------------------------------------
* A certified reading is effective from its own tick up to the next reading
  (exclusive).
* value < low boundary  -> RELEASED (explicitly cleared).
* value > high boundary -> RINGING (a bell that must have rung).
* low <= value <= high  -> the probe keeps its most recent proven state.
* The first trustworthy reading after a halt / hand-over, if it only lands in
  the middle band, yields UNKNOWN until a later explicit reading resolves it.
* Replacing the probe in a device restarts that device's calibration history:
  the *new* named probe has no prior state.  A verified move of the *same*
  probe to a new slot keeps continuity along the named-probe history.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Dict, List, Optional, Sequence, Tuple

from .audit_types import (
    AlarmInterval,
    Band,
    CalibrationCertificate,
    CertifiedReading,
    ClearBack,
    Flip,
    ProbeState,
    ReadingVersion,
    SlotBinding,
    StateSegment,
    StreamBoundary,
    Thresholds,
)


class AuditReject(ValueError):
    """Raised when a fact cannot enter the certified audit trail."""


class ProbeAuditEngine:
    """Holds certified facts and derives named-probe state timelines."""

    def __init__(self, thresholds: Optional[Thresholds] = None):
        self.thresholds = thresholds or Thresholds()
        self._certs: Dict[str, CalibrationCertificate] = {}
        self._bindings: List[SlotBinding] = []           # chronological
        self._boundaries: List[StreamBoundary] = []
        self._readings: Dict[str, List[ReadingVersion]] = defaultdict(list)
        self._order: List[str] = []                      # reading ids, first-seen
        self._segments: Dict[str, List[StateSegment]] = {}
        self._flips: List[Flip] = []
        self._flip_seq = 0

    # ---------------------------------------------------------------- facts
    def add_certificate(self, cert: CalibrationCertificate) -> None:
        if cert.certificate_id in self._certs:
            raise AuditReject(f"duplicate certificate {cert.certificate_id}")
        self._certs[cert.certificate_id] = cert

    def add_binding(self, binding: SlotBinding) -> None:
        # A probe may not occupy two *slots at the same tick*.  The same probe
        # may legitimately move to another slot later (non-overlapping ranges);
        # that move keeps its named history.  Different probes may have
        # overlapping bindings because a re-probe restarts the device history.
        for b in self._bindings:
            if b.probe_id != binding.probe_id:
                continue
            if b.slot != binding.slot and self._ranges_overlap(
                (b.from_tick, b.to_tick), (binding.from_tick, binding.to_tick)
            ):
                raise AuditReject(
                    f"probe {binding.probe_id} bound to slots {b.slot} and "
                    f"{binding.slot} over an overlapping tick range"
                )
        self._bindings.append(binding)
        self._bindings.sort(key=lambda b: (b.from_tick, b.slot))

    def close_binding(self, probe_id: str, slot: str, to_tick: int) -> None:
        """Close an open-ended binding at ``to_tick`` (a move / re-probe event)."""
        for idx, b in enumerate(self._bindings):
            if (
                b.probe_id == probe_id
                and b.slot == slot
                and b.to_tick is None
            ):
                self._bindings[idx] = replace(b, to_tick=to_tick)
                return
        raise AuditReject(
            f"no open binding for probe {probe_id} in slot {slot}"
        )

    def add_boundary(self, boundary: StreamBoundary) -> None:
        self._boundaries.append(boundary)
        self._boundaries.sort(key=lambda x: x.tick)

    @staticmethod
    def _ranges_overlap(a: Tuple[int, Optional[int]], b: Tuple[int, Optional[int]]) -> bool:
        a_end = float("inf") if a[1] is None else a[1]
        b_end = float("inf") if b[1] is None else b[1]
        return a[0] <= b_end and b[0] <= a_end

    def _binding_for(self, probe_id: str, tick: int) -> Optional[SlotBinding]:
        matches = [
            b
            for b in self._bindings
            if b.probe_id == probe_id and b.covers(tick)
        ]
        if len(matches) > 1:
            raise AuditReject(
                f"probe {probe_id} has {len(matches)} covering bindings at tick {tick}"
            )
        return matches[0] if matches else None

    # ------------------------------------------------------------- readings
    def ingest(
        self,
        reading: CertifiedReading,
        *,
        correction_reason: str = "",
    ) -> List[Flip]:
        """Certify one reading (or add a correction version) and recompute.

        Returns the flips observed at this ingestion against the previous
        timeline.  A reading must reference a registered certificate covering
        its tick and a contact-verified binding covering it.
        """
        cert = self._certs.get(reading.certificate_id)
        if cert is None:
            raise AuditReject(
                f"reading {reading.reading_id}: unknown certificate "
                f"{reading.certificate_id}"
            )
        if cert.probe_id != reading.probe_id:
            raise AuditReject(
                f"reading {reading.reading_id}: certificate belongs to "
                f"{cert.probe_id}, not {reading.probe_id}"
            )
        if not cert.covers(reading.tick):
            raise AuditReject(
                f"reading {reading.reading_id}: certificate does not cover tick "
                f"{reading.tick}"
            )
        binding = self._binding_for(reading.probe_id, reading.tick)
        if binding is None:
            raise AuditReject(
                f"reading {reading.reading_id}: no contact-verified binding for "
                f"{reading.probe_id} at tick {reading.tick}"
            )
        if binding.slot != reading.slot:
            raise AuditReject(
                f"reading {reading.reading_id}: slot {reading.slot} disagrees with "
                f"bound slot {binding.slot}"
            )
        if not binding.evidence:
            raise AuditReject(
                f"reading {reading.reading_id}: binding carries no contact evidence"
            )

        versions = self._readings[reading.reading_id]
        if versions:
            if reading.replaces_reading_id is None:
                raise AuditReject(
                    f"reading id {reading.reading_id} already exists; corrections "
                    "must set replaces_reading_id"
                )
            if reading.replaces_reading_id != reading.reading_id:
                raise AuditReject(
                    "a correction keeps the same reading id it replaces"
                )
            if reading.received_at <= versions[-1].reading.received_at:
                raise AuditReject("a correction must arrive after the prior version")
            prior = versions[-1]
            versions.append(
                ReadingVersion(
                    reading=reading,
                    superseded_at=reading.received_at,
                    reason=correction_reason,
                )
            )
            # The replaced tick must keep referring to the same named probe.
            if prior.reading.probe_id != reading.probe_id:
                raise AuditReject(
                    "a correction cannot silently swap the named probe; re-bind first"
                )
        else:
            if reading.replaces_reading_id is not None:
                raise AuditReject("cannot replace a reading that does not exist")
            self._readings[reading.reading_id].append(ReadingVersion(reading))
            self._order.append(reading.reading_id)

        return self._rebuild(reading.received_at)

    def reading_versions(self, reading_id: str) -> List[ReadingVersion]:
        return list(self._readings.get(reading_id, ()))

    def current_reading(self, reading_id: str) -> Optional[CertifiedReading]:
        versions = self._readings.get(reading_id)
        return versions[-1].reading if versions else None

    # ------------------------------------------------------------ rebuild
    def _current_readings(self) -> List[CertifiedReading]:
        out = [self._readings[rid][-1].reading for rid in self._order]
        return sorted(out, key=lambda r: (r.tick, r.reading_id))

    def _rebuild(self, received_at: int) -> List[Flip]:
        previous = self._state_at_tick_map()
        new_segments: Dict[str, List[StateSegment]] = defaultdict(list)

        by_probe: Dict[str, List[CertifiedReading]] = defaultdict(list)
        for r in self._current_readings():
            by_probe[r.probe_id].append(r)

        for probe_id, readings in by_probe.items():
            readings = sorted(readings, key=lambda r: r.tick)
            for seg in self._segments_for_probe(probe_id, readings):
                new_segments[probe_id].append(seg)

        current = self._state_at_tick_map(new_segments)
        flips = self._diff_flips(previous, current, received_at)

        self._segments = {p: list(segs) for p, segs in new_segments.items()}
        self._flips.extend(flips)
        self._flip_seq += len(flips)
        return flips

    def _segments_for_probe(
        self, probe_id: str, readings: Sequence[CertifiedReading]
    ) -> List[StateSegment]:
        """Apply the state machine, splitting at boundaries and slot moves."""
        boundary_ticks = sorted({b.tick for b in self._boundaries})
        slot_bounds = sorted(
            {b.from_tick for b in self._bindings if b.probe_id == probe_id}
        )
        segments: List[StateSegment] = []
        current: Optional[ProbeState] = None  # None => nothing proven yet / reset

        def emit(state, start, end, reading, cert_id):
            if segments and segments[-1].state == state and segments[-1].end_tick == start - 1:
                # Extend the prior proven segment; keep its originating reading.
                last = segments[-1]
                segments[-1] = replace(last, end_tick=end)
            else:
                segments.append(
                    StateSegment(probe_id, reading.slot, state, start, end,
                                 reading.reading_id, cert_id)
                )

        for i, reading in enumerate(readings):
            next_tick = readings[i + 1].tick if i + 1 < len(readings) else None
            end_tick = None if next_tick is None else next_tick - 1

            cut_by_boundary = any(
                (i == 0 and reading.tick > bt)
                or (i > 0 and readings[i - 1].tick <= bt < reading.tick)
                for bt in boundary_ticks
            )
            moved_slot = (
                i > 0
                and reading.tick in slot_bounds
                and readings[i - 1].slot != reading.slot
            )
            if i == 0 or cut_by_boundary:
                # First reading of a fresh stretch: no carried state yet.
                current = None

            band = self.thresholds.band(reading.value)
            if band is Band.BELOW_LOW:
                current = ProbeState.RELEASED
                emit(current, reading.tick, end_tick, reading, reading.certificate_id)
            elif band is Band.ABOVE_HIGH:
                current = ProbeState.RINGING
                emit(current, reading.tick, end_tick, reading, reading.certificate_id)
            else:  # middle band: keep the most recent proven state, else unknown
                if current is None and not moved_slot:
                    segments.append(
                        StateSegment(
                            probe_id, reading.slot, ProbeState.UNKNOWN,
                            reading.tick, end_tick, None, None,
                        )
                    )
                else:
                    # A verified same-probe move carries the named state into
                    # the new slot; emit a slot-specific segment rather than
                    # silently extending the old slot's segment.
                    if moved_slot and segments and segments[-1].slot != reading.slot:
                        segments.append(
                            StateSegment(
                                probe_id, reading.slot, current, reading.tick,
                                end_tick, reading.reading_id,
                                reading.certificate_id,
                            )
                        )
                    else:
                        emit(current, reading.tick, end_tick, reading,
                             reading.certificate_id)
        return segments

    # ------------------------------------------------------------- flips
    def _state_at_tick_map(
        self, segments: Optional[Dict[str, List[StateSegment]]] = None
    ) -> Dict[Tuple[str, int], ProbeState]:
        segments = self._segments if segments is None else segments
        out: Dict[Tuple[str, int], ProbeState] = {}
        for probe_id, segs in segments.items():
            for seg in segs:
                end = seg.start_tick if seg.end_tick is None else seg.end_tick
                for tick in range(seg.start_tick, end + 1):
                    out[(probe_id, tick)] = seg.state
        return out

    def _diff_flips(
        self,
        old: Dict[Tuple[str, int], ProbeState],
        new: Dict[Tuple[str, int], ProbeState],
        received_at: int,
    ) -> List[Flip]:
        """Emit one flip per *state-change boundary* introduced or changed.

        A flip is reported at tick ``t`` only when the new timeline's state
        there differs from the new state at the preceding tick (a genuine
        boundary) and the old timeline did not already have that same
        boundary.  Extending a segment by one tick therefore emits nothing,
        while a late correction that moves a boundary is captured once.
        """
        flips: List[Flip] = []
        probes = sorted({probe_id for probe_id, _tick in set(old) | set(new)})
        for probe_id in probes:
            ticks = sorted({t for (p, t) in set(old) | set(new) if p == probe_id})
            prev_new: Optional[ProbeState] = None
            for tick in ticks:
                o = old.get((probe_id, tick))
                n = new.get((probe_id, tick))
                if n is not None and n != prev_new:
                    prev_old = old.get((probe_id, tick - 1)) if tick > 1 else None
                    # Suppress when the old timeline already had this exact edge.
                    already = (o == n and prev_old == prev_new)
                    if not already:
                        flips.append(
                            Flip(
                                probe_id=probe_id,
                                slot=self._slot_at(probe_id, tick),
                                tick=tick,
                                old_state=o,
                                new_state=n,
                                reading_id=self._governing_reading(probe_id, tick),
                                received_at=received_at,
                            )
                        )
                prev_new = n
        return flips

    def _slot_at(self, probe_id: str, tick: int) -> str:
        binding = self._binding_for(probe_id, tick)
        return binding.slot if binding else ""

    def _governing_reading(self, probe_id: str, tick: int) -> Optional[str]:
        candidates = [
            r
            for r in self._current_readings()
            if r.probe_id == probe_id and r.tick <= tick
        ]
        if not candidates:
            return None
        return candidates[-1].reading_id

    @property
    def flips(self) -> List[Flip]:
        return list(self._flips)

    # ------------------------------------------------------------ queries
    def segments(self, probe_id: str) -> List[StateSegment]:
        return list(self._segments.get(probe_id, ()))

    def all_segments(self) -> Dict[str, List[StateSegment]]:
        return {p: list(s) for p, s in self._segments.items()}

    def state_at(self, probe_id: str, tick: int) -> ProbeState:
        for seg in self._segments.get(probe_id, ()):
            if seg.start_tick <= tick and (seg.end_tick is None or tick <= seg.end_tick):
                return seg.state
        return ProbeState.UNKNOWN

    def alarm_intervals(self, probe_id: str) -> List[AlarmInterval]:
        out: List[AlarmInterval] = []
        for seg in self._segments.get(probe_id, ()):
            if seg.state is not ProbeState.RINGING:
                continue
            nxt = self._next_reading_id(probe_id, seg.start_tick)
            out.append(
                AlarmInterval(
                    probe_id=probe_id,
                    slot=seg.slot,
                    start_tick=seg.start_tick,
                    end_tick=seg.end_tick,
                    start_reading_id=seg.reading_id,  # type: ignore[arg-type]
                    end_reading_id=nxt,
                    certificate_id=seg.certificate_id,  # type: ignore[arg-type]
                )
            )
        return out

    def _next_reading_id(self, probe_id: str, start_tick: int) -> Optional[str]:
        later = [
            r
            for r in self._current_readings()
            if r.probe_id == probe_id and r.tick > start_tick
        ]
        return later[0].reading_id if later else None

    def clearbacks(self, probe_id: str) -> List[ClearBack]:
        """Every proven RINGING -> RELEASED transition with its evidence."""
        out: List[ClearBack] = []
        segs = self._segments.get(probe_id, ())
        for prev, cur in zip(segs, segs[1:]):
            if prev.state is ProbeState.RINGING and cur.state is ProbeState.RELEASED:
                reading = self.current_reading(cur.reading_id)  # type: ignore[arg-type]
                if reading is None:
                    continue
                out.append(
                    ClearBack(
                        probe_id=probe_id,
                        slot=cur.slot,
                        tick=cur.start_tick,
                        reading_id=cur.reading_id,  # type: ignore[arg-type]
                        value=reading.value,
                        certificate_id=cur.certificate_id,  # type: ignore[arg-type]
                        alarm_start_reading_id=prev.reading_id,  # type: ignore[arg-type]
                        received_at=reading.received_at,
                    )
                )
        return out

    # ------------------------------------------------- normal value entry
    def certified_value(self, probe_id: str, tick: int) -> Optional[CertifiedReading]:
        """The normal look-up: certified reading in effect at ``tick``."""
        candidates = [
            r
            for r in self._current_readings()
            if r.probe_id == probe_id and r.tick <= tick
        ]
        return candidates[-1] if candidates else None

    def last_covered_tick(self, probe_id: str) -> Optional[int]:
        """Latest tick for which this probe has any certified reading.

        An open-ended segment must not be treated as covering ticks beyond the
        evidence actually on hand; the desk uses this to bound open tails.
        """
        ticks = [r.tick for r in self._current_readings() if r.probe_id == probe_id]
        return max(ticks) if ticks else None

    def device_snapshot(self, tick: int) -> Dict[str, dict]:
        """Per-slot snapshot: which named probe is proven in what state."""
        result: Dict[str, dict] = {}
        for binding in self._bindings:
            if not binding.covers(tick):
                continue
            probe_id = binding.probe_id
            result[binding.slot] = {
                "slot": binding.slot,
                "probe_id": probe_id,
                "state": self.state_at(probe_id, tick).value,
            }
        return result
