"""The investigation desk: which alarm records can really back an accident case.

The desk independently holds the facts the audit engine cannot invent:

* presence tickets -- when a person was actually using a machine;
* the published accident requirement (minimum continuous overlap);
* presentation authority (who may do what).

A *real, signed investigation* that consumes a filing number is created only
when the three sides match exactly: calibration certificate, contact record
and accident requirement.  Under the chosen route (route A, live flips) the
desk may open a **pending** case early, while the watch is live; it can never
jump to a *confirmed* (proven) category while UNKNOWN states inside the
candidate interval have not been resolved.

Every transition is appended to an immutable decision log, so a case that
later moves pending -> confirmed (or -> rescinded) still shows its old
handling.  Late evidence arriving after a declared cutoff is held for
re-co-verification and does not trigger an immediate outward notice.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .audit_engine import ProbeAuditEngine
from .audit_types import (
    AlarmInterval,
    Case,
    CaseStatus,
    DecisionRecord,
    PresenceTicket,
    AccidentRequirement,
    ProbeState,
)


class AuditPermissionError(PermissionError):
    """Raised when a role attempts an action it has no authority to present."""


# Role -> permitted actions.  The operator runs the watch and ingests
# certified facts; the investigator presents cases; the audit role only reads.
_ROLE_CAN: Dict[str, Set[str]] = {
    "operator": {"ingest", "boundary", "seal", "read"},
    "investigator": {
        "ticket",
        "evaluate",
        "seal",
        "co_verify",
        "declare_cutoff",
        "read",
        "open_case",
        "confirm_case",
    },
    "auditor": {"read"},
}


@dataclass
class Notice:
    """An outward notification the desk actually emits."""

    at: int
    kind: str                 # "case_confirmed" / "case_rescinded"
    case_key: str
    message: str
    late: bool = False


class InvestigationDesk:
    """Owns cases, presence, requirements, authority and the desk clock."""

    def __init__(
        self,
        engine: ProbeAuditEngine,
        requirement: AccidentRequirement,
        route: str = "A",
    ):
        if route not in ("A", "B"):
            raise ValueError("route must be 'A' (live flips) or 'B' (seal-only)")
        self.engine = engine
        self.requirement = requirement
        self.route = route
        self._clock = 0
        self._tickets: List[PresenceTicket] = []
        self._sealed_shifts: Set[str] = set()
        self._cutoff_at: Dict[str, int] = {}     # shift -> desk-clock cutoff
        self._cases: Dict[str, Case] = {}
        self._decisions: List[DecisionRecord] = []
        self._notices: List[Notice] = []
        self._filing_seq = 0
        self._taken_numbers: Set[str] = set()
        self._decision_seq = 0
        self._pending_reeval: List[str] = []     # keys held after a cutoff

    # ------------------------------------------------------------ authority
    def _require(self, role: str, action: str) -> None:
        if action not in _ROLE_CAN.get(role, set()):
            raise AuditPermissionError(
                f"role {role!r} is not permitted to present action {action!r}"
            )

    def tick_clock(self, n: int = 1) -> int:
        self._clock += n
        return self._clock

    @property
    def clock(self) -> int:
        return self._clock

    # ----------------------------------------------------------- presence
    def add_ticket(self, role: str, ticket: PresenceTicket) -> None:
        self._require(role, "ticket")
        if any(t.ticket_id == ticket.ticket_id for t in self._tickets):
            raise ValueError(f"duplicate presence ticket {ticket.ticket_id}")
        self._tickets.append(ticket)

    def tickets(self, device_id: Optional[str] = None) -> List[PresenceTicket]:
        if device_id is None:
            return list(self._tickets)
        return [t for t in self._tickets if t.device_id == device_id]

    # ----------------------------------------------------------- ingestion
    def ingest_reading(self, role: str, reading) -> List[str]:
        """Ingest via the engine and re-evaluate affected cases.

        Returns the case keys touched.  Evidence landing after the shift's
        declared cutoff is applied (the audit trail must stay complete) but is
        held for re-co-verification and never raises an immediate notice.
        """
        self._require(role, "ingest")
        late = self._is_late(reading)
        self.engine.ingest(reading)
        # Re-evaluate every candidate touching this named probe, regardless of
        # whether a flip fired: an interval can simply grow tick by tick.
        touched = self._evaluate_probe(reading.probe_id, late=late)
        if late:
            for key in self._cases:
                case = self._cases[key]
                if case.probe_id == reading.probe_id and key not in self._pending_reeval:
                    self._pending_reeval.append(key)
            # Late facts change an old decision: record why, hold the notice.
            for key in [k for k in self._cases if self._cases[k].probe_id == reading.probe_id]:
                self._append_decision(
                    key,
                    self._cases[key].status,
                    self._cases[key].status,
                    reason=(
                        f"late reading {reading.reading_id} received at "
                        f"{reading.received_at} after cutoff; held for re-co-verification"
                    ),
                    late=True,
                )
        return sorted(set(touched))

    def mark_boundary(self, role: str, boundary) -> None:
        self._require(role, "boundary")
        self.engine.add_boundary(boundary)

    def _is_late(self, reading) -> bool:
        cutoff = self._cutoff_at.get(self._shift_for_probe(reading.probe_id))
        return cutoff is not None and reading.received_at > cutoff

    def _shift_for_probe(self, probe_id: str) -> str:
        for ticket in self._tickets:
            if self.engine._binding_for(probe_id, ticket.start_tick) is not None:
                return ticket.shift_id
        return "_default"

    # ------------------------------------------------------------ matching
    @staticmethod
    def _overlap(alarm: AlarmInterval, ticket: PresenceTicket) -> int:
        """Inclusive integer-tick overlap length (0 if disjoint)."""
        alarm_end = ticket.end_tick if alarm.end_tick is None else alarm.end_tick
        lo = max(alarm.start_tick, ticket.start_tick)
        hi = min(alarm_end, ticket.end_tick)
        return max(0, hi - lo + 1)

    def _proven_ringing_ticks(self, probe_id: str, start: int, end: int) -> List[int]:
        """Ticks inside [start, end] that are *proven* ringing (never unknown)."""
        out: List[int] = []
        for tick in range(start, end + 1):
            if self.engine.state_at(probe_id, tick) is ProbeState.RINGING:
                out.append(tick)
        return out

    def _ticket_for(self, alarm: AlarmInterval) -> Optional[PresenceTicket]:
        best: Optional[PresenceTicket] = None
        best_overlap = 0
        for ticket in self._tickets:
            if ticket.device_id != alarm.slot:
                continue
            overlap = self._overlap(alarm, ticket)
            if overlap > best_overlap:
                best, best_overlap = ticket, overlap
        return best

    # ------------------------------------------------------------ open/eval
    def _case_key(self, probe_id: str, ticket: PresenceTicket) -> str:
        # Stable natural identity: one named probe's alarm episode against one
        # presence ticket.  Two alarm segments separated by an UNKNOWN gap (or
        # confirmations received in different shifts) therefore resolve to the
        # *same* case -- never a duplicate.  Ticket ids stay on the case record.
        return f"{probe_id}|{ticket.ticket_id}"

    def _evaluate_probe(self, probe_id: str, *, late: bool) -> List[str]:
        """Aggregate every alarm segment of a probe against each presence ticket."""
        touched: List[str] = []
        alarms = self.engine.alarm_intervals(probe_id)
        if not alarms:
            return touched
        # Group by the ticket that actually overlaps each segment; one ticket
        # may span several segments split by an UNKNOWN / explicit gap.
        by_ticket: Dict[str, Tuple[PresenceTicket, List[AlarmInterval]]] = {}
        for alarm in alarms:
            ticket = self._ticket_for(alarm)
            if ticket is None:
                continue
            if self._overlap(alarm, ticket) == 0:
                continue
            bucket = by_ticket.get(ticket.ticket_id)
            if bucket is None:
                bucket = (ticket, [])
                by_ticket[ticket.ticket_id] = bucket
            bucket[1].append(alarm)

        for _ticket_id, (ticket, probe_alarms) in by_ticket.items():
            first_alarm = min(probe_alarms, key=lambda a: a.start_tick)
            lo = min(
                max(a.start_tick, ticket.start_tick) for a in probe_alarms
            )
            covered = self.engine.last_covered_tick(probe_id)
            evidence_end = covered if covered is not None else ticket.end_tick
            hi = min(evidence_end, ticket.end_tick)
            if hi < lo:
                continue
            # Only *proven* ringing ticks count; an UNKNOWN tick in the joined
            # window blocks confirmation rather than being treated as alarm.
            overlap = len(self._proven_ringing_ticks(probe_id, lo, hi))
            blockers = self._joined_blockers(probe_id, probe_alarms, ticket, lo, hi)
            complete = overlap >= self.requirement.min_overlap_ticks and not blockers
            key = self._case_key(probe_id, ticket)
            self._upsert_candidate(
                key, probe_id, first_alarm, ticket, overlap, complete,
                blockers, late,
            )
            touched.append(key)
        return touched

    def _joined_blockers(
        self,
        probe_id: str,
        alarms: Sequence[AlarmInterval],
        ticket: PresenceTicket,
        lo: int,
        hi: int,
    ) -> List[str]:
        blockers: List[str] = []
        ringing_ranges = [
            (max(a.start_tick, ticket.start_tick),
             min((a.end_tick if a.end_tick is not None else hi), ticket.end_tick))
            for a in alarms
        ]
        for tick in range(lo, hi + 1):
            state = self.engine.state_at(probe_id, tick)
            if state is ProbeState.UNKNOWN:
                blockers.append(
                    f"tick {tick}: state UNKNOWN not resolved by an explicit reading"
                )
                continue
            in_ringing_segment = any(s <= tick <= e for s, e in ringing_ranges)
            if not in_ringing_segment or state is not ProbeState.RINGING:
                # A non-ringing proven tick inside the joined window breaks the
                # continuous requirement.
                blockers.append(
                    f"tick {tick}: proven state is {state.value}, not ringing"
                )
                continue
            reading = self.engine.certified_value(probe_id, tick)
            if reading is None:
                blockers.append(f"tick {tick}: no certified reading in effect")
                continue
            cert = self.engine._certs.get(reading.certificate_id)
            if cert is None or not cert.covers(tick):
                blockers.append(
                    f"tick {tick}: calibration certificate missing or out of range"
                )
            binding = self.engine._binding_for(probe_id, tick)
            if binding is None or not binding.evidence:
                blockers.append(
                    f"tick {tick}: contact record missing or not name-bearing"
                )
            elif binding.slot != ticket.device_id:
                blockers.append(
                    f"tick {tick}: bound slot {binding.slot} != ticket device "
                    f"{ticket.device_id}"
                )
        return blockers

    def _upsert_candidate(
        self,
        key: str,
        probe_id: str,
        alarm: AlarmInterval,
        ticket: PresenceTicket,
        overlap: int,
        complete: bool,
        blockers: Sequence[str],
        late: bool,
    ) -> None:
        existing = self._cases.get(key)
        now = self._clock

        def build(status: CaseStatus, number: Optional[str]) -> Case:
            return Case(
                case_key=key,
                device_id=ticket.device_id,
                probe_id=probe_id,
                shift_id=ticket.shift_id,
                ticket_id=ticket.ticket_id,
                alarm=alarm,
                status=status,
                filing_number=number,
                overlap_ticks=overlap,
                requirement=self.requirement,
                complete_evidence=complete,
                blocked_reasons=tuple(blockers),
                created_at=existing.created_at if existing else now,
                updated_at=now,
            )

        sealed = ticket.shift_id in self._sealed_shifts
        if existing is None:
            if complete and (self.route == "A" or sealed):
                # Route A may confirm as soon as the evidence is complete;
                # route B only opens at seal time (whole-device evidence).
                number = self._take_number(key)
                case = build(CaseStatus.CONFIRMED, number)
                self._store(case, None, CaseStatus.CONFIRMED,
                            "three-way match complete: real investigation opened",
                            late=late)
            elif complete and self.route == "B":
                # Evidence is already sufficient, but route B waits for the
                # seal before opening anything.
                return
            else:
                # Route A may open a *pending* case while the watch is live so
                # the desk learns the running duration early, but only when at
                # least one tick is already proven ringing -- a pure UNKNOWN
                # stretch never opens anything and can never jump to proven.
                if self.route == "A" and overlap >= 1 and not sealed:
                    case = build(CaseStatus.PENDING, None)
                    self._store(case, None, CaseStatus.PENDING,
                                "early pending case: evidence not yet complete",
                                late=late)
            return

        # Existing case: refresh the snapshot, then apply legal transitions.
        if existing.status is CaseStatus.CONFIRMED and not complete:
            case = build(CaseStatus.RESCINDED, existing.filing_number)
            self._store(case, CaseStatus.CONFIRMED, CaseStatus.RESCINDED,
                        "later reading/correction removed the proven alarm",
                        late=late, notify=not late)
            return
        if existing.status is CaseStatus.PENDING and complete:
            number = self._take_number(key)
            case = build(CaseStatus.CONFIRMED, number)
            self._store(case, CaseStatus.PENDING, CaseStatus.CONFIRMED,
                        "later readings completed the evidence: pending -> confirmed",
                        late=late, notify=not late)
            return
        if existing.status in (CaseStatus.SUSPENDED, CaseStatus.PENDING) and complete:
            number = self._take_number(key)
            case = build(CaseStatus.CONFIRMED, number)
            self._store(case, existing.status, CaseStatus.CONFIRMED,
                        "re-co-verification after late evidence: confirmed",
                        late=late, notify=not late)
            return
        # No status change; still keep an updated snapshot on record.
        refreshed = build(existing.status, existing.filing_number)
        if refreshed != existing:
            self._store(refreshed, existing.status, existing.status,
                        "evidence snapshot refreshed (status unchanged)",
                        late=late)

    def _take_number(self, case_key: str) -> str:
        self._filing_seq += 1
        number = f"FILE-{self._filing_seq:04d}"
        if number in self._taken_numbers:  # defensive: numbers never reused
            raise RuntimeError("filing number collision")
        self._taken_numbers.add(number)
        return number

    def _store(
        self,
        case: Case,
        from_status: Optional[CaseStatus],
        to_status: CaseStatus,
        reason: str,
        *,
        late: bool,
        notify: bool = False,
    ) -> None:
        self._cases[case.case_key] = case
        self._append_decision(case.case_key, from_status, to_status, reason, late,
                              snapshot=case.as_dict())
        if notify and to_status is CaseStatus.CONFIRMED:
            self._notices.append(
                Notice(self._clock, "case_confirmed", case.case_key,
                       f"{case.case_key} confirmed as {case.filing_number}", late=late)
            )
        elif notify and to_status is CaseStatus.RESCINDED:
            self._notices.append(
                Notice(self._clock, "case_rescinded", case.case_key,
                       f"{case.case_key} rescinded", late=late)
            )

    def _append_decision(
        self,
        case_key: str,
        from_status: Optional[CaseStatus],
        to_status: CaseStatus,
        reason: str,
        late: bool,
        snapshot: Optional[dict] = None,
    ) -> None:
        self._decision_seq += 1
        self._decisions.append(
            DecisionRecord(
                seq=self._decision_seq,
                case_key=case_key,
                at=self._clock,
                from_status=from_status,
                to_status=to_status,
                reason=reason,
                late=late,
                snapshot=snapshot or {},
            )
        )

    # ------------------------------------------------------------ seal
    def seal_shift(self, role: str, shift_id: str) -> List[Case]:
        """Close a shift and judge every still-open candidate at inventory time.

        Under route B no case may be opened before the seal; the whole-device
        evidenced intervals are emitted here.  Under route A the pending cases
        already exist and simply get their final verdict.  Incomplete evidence
        is suspended (held) and never notified immediately.
        """
        self._require(role, "seal")
        # Mark the shift sealed *before* the final evaluation so route B opens
        # its whole-device evidenced cases here (never earlier).
        self._sealed_shifts.add(shift_id)
        # Re-evaluate every probe that has an alarm interval against tickets.
        probes = {c.probe_id for c in self._cases.values()}
        for alarm_probe in self._all_alarm_probes():
            probes.add(alarm_probe)
        for probe_id in probes:
            self._evaluate_probe(probe_id, late=False)

        affected: List[Case] = []
        for case in list(self._cases.values()):
            if case.shift_id != shift_id:
                continue
            if case.status is CaseStatus.PENDING and not case.complete_evidence:
                suspended = replace(case, status=CaseStatus.SUSPENDED,
                                    updated_at=self._clock)
                self._store(suspended, CaseStatus.PENDING, CaseStatus.SUSPENDED,
                            "sealed with incomplete evidence: suspended, no notice",
                            late=False)
                affected.append(self._cases[case.case_key])
            else:
                affected.append(case)
        return affected

    def _all_alarm_probes(self) -> List[str]:
        out: List[str] = []
        for probe_id, segs in self.engine.all_segments().items():
            if any(s.state is ProbeState.RINGING for s in segs):
                out.append(probe_id)
        return out

    def declare_cutoff(self, role: str, shift_id: str, cutoff_at: int) -> None:
        """Declare the boundary for late readings / corrections of a shift.

        Inventory-time adjudication: evidence received after ``cutoff_at`` is
        still recorded and recomputed, but only re-co-verified on request and
        never notifies immediately.
        """
        self._require(role, "declare_cutoff")
        self._cutoff_at[shift_id] = cutoff_at

    def co_verify_after_late(self, role: str, shift_id: str) -> List[Case]:
        """Re-run the full three-way match on cases held after the cutoff."""
        self._require(role, "co_verify")
        touched: List[Case] = []
        probes = {
            self._cases[key].probe_id
            for key in list(self._pending_reeval)
            if key in self._cases and self._cases[key].shift_id == shift_id
        }
        for probe_id in probes:
            # A late correction may have destroyed every alarm interval.
            if not self.engine.alarm_intervals(probe_id):
                for key in [k for k in self._pending_reeval if k in self._cases]:
                    case = self._cases[key]
                    if case.probe_id != probe_id or case.shift_id != shift_id:
                        continue
                    if case.status is CaseStatus.CONFIRMED:
                        rescinded = replace(
                            case, status=CaseStatus.RESCINDED,
                            complete_evidence=False, updated_at=self._clock,
                        )
                        self._store(rescinded, CaseStatus.CONFIRMED,
                                    CaseStatus.RESCINDED,
                                    "late correction destroyed the alarm interval",
                                    late=True, notify=False)
                        touched.append(self._cases[key])
                continue
            self._evaluate_probe(probe_id, late=True)
        for key in list(self._pending_reeval):
            if key in self._cases and self._cases[key].shift_id == shift_id:
                touched.append(self._cases[key])
        self._pending_reeval = [
            k for k in self._pending_reeval
            if k not in {c.case_key for c in touched}
        ]
        return touched

    # ------------------------------------------------------------ queries
    def cases(self, role: str, status: Optional[CaseStatus] = None) -> List[Case]:
        self._require(role, "read")
        out = list(self._cases.values())
        if status is not None:
            out = [c for c in out if c.status is status]
        return sorted(out, key=lambda c: c.case_key)

    def decisions(self, role: str, case_key: Optional[str] = None) -> List[DecisionRecord]:
        self._require(role, "read")
        out = self._decisions if case_key is None else [
            d for d in self._decisions if d.case_key == case_key
        ]
        return list(out)

    @property
    def notices(self) -> List[Notice]:
        return list(self._notices)

    def taken_filing_numbers(self, role: str) -> List[str]:
        self._require(role, "read")
        return sorted(self._taken_numbers)
