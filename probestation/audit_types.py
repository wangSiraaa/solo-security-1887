"""Core types for the simulated-accident alarm audit layer.

The audit layer sits *on top of* the certification station.  It only ever
consumes named, contact-verified, calibration-certified facts:

* a :class:`SlotBinding` says which *named* probe a real roll-call pinned to a
  physical slot, together with the contact evidence that supports the name;
* a :class:`CertifiedReading` is one converted engineering value at one tick,
  bound to the probe, the slot it was in, the calibration certificate used for
  the conversion and the contact evidence behind the name.

Nothing here re-derives an identity from a slot order or from raw values; the
identity always comes from the verified reconstruction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Tuple


# --------------------------------------------------------------------------
# The three evidence bands for a single trustworthy reading (example 4 / 8)
# --------------------------------------------------------------------------
class Band(str, Enum):
    """Where a converted value sits relative to the two boundaries.

    The band is inclusive on the inside: a value equal to a boundary is in the
    middle band and therefore neither clears nor alarms by itself.
    """

    BELOW_LOW = "below_low"      # value < 甲界  -> explicitly released
    MIDDLE = "middle"            # 甲界 <= value <= 乙界 -> hold last state
    ABOVE_HIGH = "above_high"    # value > 乙界  -> must ring


class ProbeState(str, Enum):
    """The state a named probe is *proven* to be in over a tick range.

    ``UNKNOWN`` is an explicit, first-class state: it is the state after a
    stopwatch halt / hand-over until an explicit reading arrives, and it must
    never be promoted to a proven alarm without later explicit evidence.
    """

    UNKNOWN = "unknown"
    RELEASED = "released"
    RINGING = "ringing"


# A device is the monitored station reached through a physical slot.  Probes
# can be moved between devices; the audit history follows the *named probe*,
# while the desk also keeps a per-device (slot) view.
DeviceId = str


@dataclass(frozen=True)
class Thresholds:
    """The two decision boundaries (defaults are the worked example 4 / 8)."""

    low: float = 4.0   # 甲界: below this is an explicit release
    high: float = 8.0  # 乙界: above this is a proven alarm

    def band(self, value: float) -> Band:
        if value < self.low:
            return Band.BELOW_LOW
        if value > self.high:
            return Band.ABOVE_HIGH
        return Band.MIDDLE


@dataclass(frozen=True)
class CalibrationCertificate:
    """The calibration revision that was current when a value was converted.

    ``valid_from_tick`` makes the certificate's effective range explicit; a
    reading converted under a revision that does not cover its tick cannot be
    co-verified and therefore cannot support a real case.
    """

    certificate_id: str
    probe_id: str
    revision: str
    valid_from_tick: int
    valid_to_tick: Optional[int] = None  # None = still current

    def covers(self, tick: int) -> bool:
        if tick < self.valid_from_tick:
            return False
        return self.valid_to_tick is None or tick <= self.valid_to_tick


@dataclass(frozen=True)
class SlotBinding:
    """A named probe pinned to a slot by a real, contact-verified roll-call.

    The binding is effective over an inclusive tick range.  ``evidence`` is
    the reconstruction evidence (supporting beats, exclusions) that makes the
    name re-checkable; the audit layer never names a slot without it.
    """

    slot: str
    probe_id: str
    from_tick: int
    to_tick: Optional[int]
    evidence: dict
    moved_same_probe: bool = False  # True when a verified probe is re-slotted

    def covers(self, tick: int) -> bool:
        if tick < self.from_tick:
            return False
        return self.to_tick is None or tick <= self.to_tick


@dataclass(frozen=True)
class CertifiedReading:
    """One trustworthy, already-converted reading.

    It carries everything needed for the later three-way match
    (certificate / contact record / accident requirement).
    """

    reading_id: str
    tick: int
    slot: str
    probe_id: str
    value: float
    certificate_id: str
    contact_evidence: dict
    received_at: int                 # desk clock when the evidence arrived
    replaces_reading_id: Optional[str] = None  # set on a late correction
    note: str = ""


@dataclass(frozen=True)
class StreamBoundary:
    """A stopwatch halt or shift hand-over that cuts a probe's continuity.

    The first trustworthy reading strictly after a boundary starts a new
    stretch: if it lands in the middle band, the state is UNKNOWN until an
    explicit reading later resolves it.
    """

    tick: int          # the halt/hand-over tick; the next reading must be > tick
    kind: str          # "halt" or "handover"
    note: str = ""


@dataclass(frozen=True)
class StateSegment:
    """An inclusive tick range over which a named probe holds one proven state.

    ``end_tick`` is None for an open-ended tail.  ``reading_id`` is the
    certified reading that established the state (None for an UNKNOWN segment
    opened by a boundary, since no reading established it).
    """

    probe_id: str
    slot: str
    state: ProbeState
    start_tick: int
    end_tick: Optional[int]
    reading_id: Optional[str]
    certificate_id: Optional[str] = None


@dataclass(frozen=True)
class Flip:
    """A state flip the desk observes while the watch is live (route A)."""

    probe_id: str
    slot: str
    tick: int
    old_state: Optional[ProbeState]
    new_state: ProbeState
    reading_id: Optional[str]
    received_at: int


@dataclass(frozen=True)
class AlarmInterval:
    """A proven ringing interval, in named-probe terms, for an investigator."""

    probe_id: str
    slot: str
    start_tick: int
    end_tick: Optional[int]
    start_reading_id: str
    end_reading_id: Optional[str]
    certificate_id: str

    def covers_tick(self, tick: int) -> bool:
        if tick < self.start_tick:
            return False
        return self.end_tick is None or tick <= self.end_tick


@dataclass(frozen=True)
class ClearBack:
    """Evidence of one return from ringing to explicitly released."""

    probe_id: str
    slot: str
    tick: int
    reading_id: str
    value: float
    certificate_id: str
    alarm_start_reading_id: str
    received_at: int


@dataclass(frozen=True)
class ReadingVersion:
    """A kept history row for a reading id (original plus every correction)."""

    reading: CertifiedReading
    superseded_at: Optional[int] = None
    reason: str = ""


# --------------------------------------------------------------------------
# Investigation room cases
# --------------------------------------------------------------------------
class CaseStatus(str, Enum):
    PENDING = "pending"        # early open (route A); evidence not yet complete
    CONFIRMED = "confirmed"    # co-verified, all requirements met, number taken
    RESCINDED = "rescinded"    # a later correction destroyed the proven alarm
    SUSPENDED = "suspended"    # evidence not complete at seal; held, no notice


@dataclass(frozen=True)
class PresenceTicket:
    """The independently held 'a person was actually using the machine' record."""

    ticket_id: str
    device_id: DeviceId
    start_tick: int
    end_tick: int
    shift_id: str
    contact_evidence: dict = field(default_factory=dict)

    def covers_tick(self, tick: int) -> bool:
        return self.start_tick <= tick <= self.end_tick


@dataclass(frozen=True)
class AccidentRequirement:
    """The published requirement an evidenced case must match."""

    min_overlap_ticks: int
    note: str = ""


@dataclass(frozen=True)
class DecisionRecord:
    """An append-only row of every decision (so old handling stays visible)."""

    seq: int
    case_key: str
    at: int
    from_status: Optional[CaseStatus]
    to_status: CaseStatus
    reason: str
    late: bool = False
    snapshot: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Case:
    case_key: str
    device_id: DeviceId
    probe_id: str
    shift_id: str
    ticket_id: str
    alarm: AlarmInterval
    status: CaseStatus
    filing_number: Optional[str]
    overlap_ticks: int
    requirement: AccidentRequirement
    complete_evidence: bool
    blocked_reasons: Tuple[str, ...]
    created_at: int
    updated_at: int

    def as_dict(self) -> dict:
        return {
            "case_key": self.case_key,
            "device_id": self.device_id,
            "probe_id": self.probe_id,
            "shift_id": self.shift_id,
            "ticket_id": self.ticket_id,
            "status": self.status.value,
            "filing_number": self.filing_number,
            "alarm": {
                "start_tick": self.alarm.start_tick,
                "end_tick": self.alarm.end_tick,
                "start_reading_id": self.alarm.start_reading_id,
                "end_reading_id": self.alarm.end_reading_id,
                "certificate_id": self.alarm.certificate_id,
            },
            "overlap_ticks": self.overlap_ticks,
            "required_overlap_ticks": self.requirement.min_overlap_ticks,
            "evidence_complete": self.complete_evidence,
            "blocked_reasons": list(self.blocked_reasons),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
