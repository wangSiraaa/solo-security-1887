"""Tests for the simulated-accident alarm audit layer (route A chosen).

These tests exercise the rules stated in the audit brief end to end:

* band classification (below low / middle inclusive / above high) and the
  hold-last-state rule;
* halt / hand-over boundaries resetting continuity to UNKNOWN;
* probe replacement restarting the device's calibration history while a
  verified move of the *same* probe keeps named continuity;
* the desk's three-way match (certificate / contact record / requirement),
  pending -> confirmed promotion, rescind, suspension and one-time filing
  numbers;
* duplicate protection across shifts and the late-reading / cutoff line.
"""

from __future__ import annotations

from contextlib import contextmanager

from probestation.audit_engine import AuditReject
from probestation.audit_investigation import (
    AuditPermissionError,
    InvestigationDesk,
)
from probestation.audit_scenarios import build_fixture, make_reading
from probestation.audit_types import (
    AccidentRequirement,
    Band,
    CalibrationCertificate,
    CaseStatus,
    PresenceTicket,
    ProbeState,
    SlotBinding,
    StreamBoundary,
    Thresholds,
)
from probestation.calibrate import default_curves
from probestation.rig import Session
from probestation.scenarios import INSERTION_B, run_preplan

TH = Thresholds(4.0, 8.0)
REQ = AccidentRequirement(min_overlap_ticks=2)


@contextmanager
def raises(exc_type):
    try:
        yield
    except exc_type:
        return
    raise AssertionError(f"expected {exc_type.__name__}")


# --------------------------------------------------------------------------
# fixtures / helpers
# --------------------------------------------------------------------------
def _recon():
    run = run_preplan(INSERTION_B, Session.new(), "AUDIT")
    return run.reconstruction


def _engine_for(slots, from_tick=1, to_tick=None, thresholds=TH):
    recon = _recon()
    fx = build_fixture(recon, default_curves(), slots, from_tick, to_tick, thresholds)
    return fx, recon


def _feed(engine, fx, recon, slot, points, prefix="r", first_received=1):
    pid = recon.fixed[slot]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence[slot].as_dict()
    made = []
    for offset, (tick, value) in enumerate(points):
        rd = make_reading(
            f"{prefix}-{pid}-{tick}", tick, slot, pid, value,
            cert.certificate_id, ev, first_received + offset,
        )
        engine.ingest(rd)
        made.append(rd)
    return made


def _desk(engine, requirement=REQ, route="A"):
    return InvestigationDesk(engine, requirement, route=route)


def _ticket(slot, start, end, shift="S1", tid="T1"):
    return PresenceTicket(
        ticket_id=tid, device_id=slot, start_tick=start, end_tick=end,
        shift_id=shift, contact_evidence={"source": "presence-book"},
    )


# --------------------------------------------------------------------------
# band + state machine
# --------------------------------------------------------------------------
def test_band_inclusive_boundaries_are_middle():
    assert TH.band(3.9) is Band.BELOW_LOW
    assert TH.band(4.0) is Band.MIDDLE
    assert TH.band(8.0) is Band.MIDDLE
    assert TH.band(8.1) is Band.ABOVE_HIGH


def test_middle_holds_last_proven_state():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    # 9 rings; the 6s and the boundary value 4 must all hold RINGING.
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 6), (3, 4), (4, 8)])
    assert [fx.engine.state_at(pid, t) for t in range(1, 5)] == [
        ProbeState.RINGING
    ] * 4


def test_middle_after_clear_keeps_released():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    _feed(fx.engine, fx, recon, "甲", [(1, 3), (2, 6), (3, 5)])
    assert [fx.engine.state_at(pid, t) for t in range(1, 4)] == [
        ProbeState.RELEASED
    ] * 3


def test_reading_effective_until_next_reading():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (4, 3)])
    # ticks 1..3 still governed by the tick-1 reading; tick 4 clears.
    assert fx.engine.state_at(pid, 3) is ProbeState.RINGING
    assert fx.engine.state_at(pid, 4) is ProbeState.RELEASED
    seg = fx.engine.segments(pid)[0]
    assert (seg.start_tick, seg.end_tick) == (1, 3)


def test_boundary_first_middle_reading_is_unknown_until_explicit():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 3)])
    # hand-over after tick 2; the next trustworthy reading lands middle-only
    fx.engine.add_boundary(StreamBoundary(tick=2, kind="handover"))
    _feed(fx.engine, fx, recon, "甲", [(3, 6), (4, 6), (5, 9)], prefix="p")
    assert fx.engine.state_at(pid, 3) is ProbeState.UNKNOWN
    assert fx.engine.state_at(pid, 4) is ProbeState.UNKNOWN
    assert fx.engine.state_at(pid, 5) is ProbeState.RINGING


def test_explicit_reading_after_boundary_resolves_unknown():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    fx.engine.add_boundary(StreamBoundary(tick=1, kind="halt"))
    _feed(fx.engine, fx, recon, "甲", [(2, 6), (3, 9)])
    assert fx.engine.state_at(pid, 2) is ProbeState.UNKNOWN
    assert fx.engine.state_at(pid, 3) is ProbeState.RINGING


def test_unknown_cannot_be_counted_as_alarm():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    fx.engine.add_boundary(StreamBoundary(tick=1, kind="halt"))
    _feed(fx.engine, fx, recon, "甲", [(2, 6), (3, 6)])
    assert fx.engine.alarm_intervals(pid) == []


# --------------------------------------------------------------------------
# probe replacement vs. same-probe move
# --------------------------------------------------------------------------
def _two_named_slots():
    return _engine_for(["甲", "乙"])


def test_replacing_probe_restarts_device_history():
    fx, recon = _two_named_slots()
    pa = recon.fixed["甲"]
    pb = recon.fixed["乙"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 9)])           # P-A1 ringing
    # Re-probe slot 甲 with P-B2 from tick 3 (new binding, fresh history).
    cert_b = next(c for c in fx.certificates.values() if c.probe_id == pb)
    ev_b = recon.evidence["乙"].as_dict()
    fx.engine.close_binding(pa, "甲", 2)
    fx.engine.close_binding(pb, "乙", 2)
    fx.engine.add_binding(
        SlotBinding("甲", pb, 3, None, ev_b, moved_same_probe=False)
    )
    rd = make_reading("new-3", 3, "甲", pb, 6, cert_b.certificate_id, ev_b, 3)
    fx.engine.ingest(rd)
    # The new probe's first reading is middle-only -> UNKNOWN, not inherited.
    assert fx.engine.state_at(pb, 3) is ProbeState.UNKNOWN
    # The old probe's history is untouched and still proven ringing at tick 2.
    assert fx.engine.state_at(pa, 2) is ProbeState.RINGING


def test_same_probe_verified_move_keeps_named_continuity():
    fx, recon = _two_named_slots()
    pa = recon.fixed["甲"]
    ev = recon.evidence["甲"].as_dict()
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 9)])
    # The same named probe is verified into slot 乙 from tick 3.
    fx.engine.close_binding(pa, "甲", 2)
    fx.engine.add_binding(
        SlotBinding("乙", pa, 3, None, ev, moved_same_probe=True)
    )
    cert = next(c for c in fx.certificates.values() if c.probe_id == pa)
    rd = make_reading("moved-3", 3, "乙", pa, 5, cert.certificate_id, ev, 3)
    fx.engine.ingest(rd)  # middle band, but named state carries over
    assert fx.engine.state_at(pa, 3) is ProbeState.RINGING
    # and the per-device snapshot reports it under the new slot
    assert fx.engine.device_snapshot(3)["乙"]["probe_id"] == pa


def test_reading_without_contact_binding_is_rejected():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["丙"]  # never bound in this fixture
    cert = CalibrationCertificate("cX", pid, "rev", 1)
    fx.engine.add_certificate(cert)
    with raises(AuditReject):
        fx.engine.ingest(
            make_reading("x", 1, "丙", pid, 9, "cX", {"kind": "direct"}, 1)
        )


def test_certificate_out_of_range_is_rejected():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    ev = recon.evidence["甲"].as_dict()
    fx.engine.add_certificate(CalibrationCertificate("old", pid, "old", 1, 1))
    with raises(AuditReject):
        fx.engine.ingest(make_reading("old-r", 2, "甲", pid, 9, "old", ev, 2))


# --------------------------------------------------------------------------
# alarm intervals + clearback evidence + normal value entry
# --------------------------------------------------------------------------
def test_alarm_interval_and_clearback_evidence():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    made = _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 6), (3, 6), (4, 3)])
    intervals = fx.engine.alarm_intervals(pid)
    assert len(intervals) == 1
    assert (intervals[0].start_tick, intervals[0].end_tick) == (1, 3)
    cb = fx.engine.clearbacks(pid)
    assert len(cb) == 1
    assert cb[0].tick == 4 and cb[0].value == 3
    assert cb[0].alarm_start_reading_id == made[0].reading_id
    # normal look-up entry still works
    assert fx.engine.certified_value(pid, 2).reading_id == made[1].reading_id


def test_investigator_views_are_named_not_slot_only():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 3)])
    interval = fx.engine.alarm_intervals(pid)[0]
    assert interval.probe_id == pid and interval.slot == "甲"


# --------------------------------------------------------------------------
# the three worked examples from the brief
# --------------------------------------------------------------------------
def _open_and_confirm(slot, points, ticket, requirement=REQ):
    fx, recon = _engine_for([slot])
    desk = _desk(fx.engine, requirement)
    desk.add_ticket("investigator", ticket)
    for i, (tick, value) in enumerate(points, start=1):
        desk.tick_clock()
        rd = make_reading(
            f"e-{tick}", tick, slot, recon.fixed[slot], value,
            next(c for c in fx.certificates.values()
                 if c.probe_id == recon.fixed[slot]).certificate_id,
            recon.evidence[slot].as_dict(), desk.clock,
        )
        desk.ingest_reading("operator", rd)
    return desk, recon


def test_example_one_confirmed_case_with_filing_number():
    desk, recon = _open_and_confirm(
        "甲", [(1, 9), (2, 6), (3, 6), (4, 3)], _ticket("甲", 1, 3)
    )
    confirmed = desk.cases("auditor", CaseStatus.CONFIRMED)
    assert len(confirmed) == 1
    case = confirmed[0]
    assert case.overlap_ticks == 3 and case.filing_number is not None
    assert case.probe_id == recon.fixed["甲"]
    # old handling (pending) remains visible in the decision log
    statuses = [(d.from_status and d.from_status.value, d.to_status.value)
                for d in desk.decisions("auditor", case.case_key)]
    assert (None, "pending") in statuses
    assert ("pending", "confirmed") in statuses


def test_example_rerecognised_curve_first_reading_seven_no_case():
    # re-recognised curve: first actual reading is 7 (middle), then 6, 6
    desk, _ = _open_and_confirm(
        "甲", [(1, 7), (2, 6), (3, 6)], _ticket("甲", 1, 3)
    )
    assert desk.cases("auditor") == []


def test_example_presence_shrunk_to_ticks_two_three_no_case():
    # Same 9/6/6/3 curve, but the person is present only ticks 2..3.  The
    # proven ringing interval is still ticks 1..3 (the middle-band 6s hold the
    # already-proven ringing state), so the overlap is only 2 ticks -- short of
    # the published 3-tick minimum for this case, hence no investigation.
    desk, _ = _open_and_confirm(
        "甲", [(1, 9), (2, 6), (3, 6), (4, 3)], _ticket("甲", 2, 3),
        requirement=AccidentRequirement(min_overlap_ticks=3),
    )
    assert desk.cases("auditor", CaseStatus.CONFIRMED) == []


def test_requirement_not_met_no_filing_number():
    desk, _ = _open_and_confirm(
        "甲", [(1, 9), (2, 3)], _ticket("甲", 1, 1),
        requirement=AccidentRequirement(2),
    )
    assert desk.cases("auditor", CaseStatus.CONFIRMED) == []
    assert desk.taken_filing_numbers("auditor") == []


# --------------------------------------------------------------------------
# unknown blocks promotion; later explicit reading completes the case
# --------------------------------------------------------------------------
def test_pending_unknown_blocks_confirmation_then_completes():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 4))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("u1", 1, "甲", pid, 9, cert.certificate_id, ev, 1)
    )
    desk.mark_boundary("operator", StreamBoundary(1, "handover"))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("u2", 2, "甲", pid, 6, cert.certificate_id, ev, 2)
    )
    pending = desk.cases("auditor", CaseStatus.PENDING)
    assert len(pending) == 1 and pending[0].complete_evidence is False
    assert any("UNKNOWN" in b for b in pending[0].blocked_reasons)
    # A later *explicit* reading back-fills the unknown tick (kept as a new
    # version); only then can the back stretch be proven ringing.
    desk.tick_clock()
    desk.ingest_reading(
        "operator",
        make_reading("u2", 2, "甲", pid, 9, cert.certificate_id, ev, desk.clock,
                     replaces="u2", note="late explicit reading clears UNKNOWN"),
    )
    confirmed = desk.cases("auditor", CaseStatus.CONFIRMED)
    assert len(confirmed) == 1
    # the back-filled reading keeps both versions and the decision history
    assert len(fx.engine.reading_versions("u2")) == 2
    assert len(desk.decisions("auditor", confirmed[0].case_key)) >= 2


# --------------------------------------------------------------------------
# duplicate protection across shifts
# --------------------------------------------------------------------------
def test_same_confirmation_from_two_shifts_opens_one_case():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    # two shifts' desks both point at the same named alarm start + presence.
    desk.add_ticket("investigator", _ticket("甲", 1, 2, shift="S1", tid="T9-S1"))
    desk.add_ticket("investigator", _ticket("甲", 1, 2, shift="S2", tid="T9-S2"))
    for tick, value in [(1, 9), (2, 9)]:
        desk.tick_clock()
        desk.ingest_reading(
            "operator",
            make_reading(f"d{tick}", tick, "甲", pid, value,
                         cert.certificate_id, ev, desk.clock),
        )
    confirmed = desk.cases("auditor", CaseStatus.CONFIRMED)
    assert len(confirmed) == 1
    assert len(desk.taken_filing_numbers("auditor")) == 1


# --------------------------------------------------------------------------
# late correction / cutoff / suspension / notices
# --------------------------------------------------------------------------
def test_correction_keeps_history_and_amends_decision():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 3))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("c1", 1, "甲", pid, 9, cert.certificate_id, ev, 1)
    )
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("c2", 2, "甲", pid, 9, cert.certificate_id, ev, 2)
    )
    assert len(desk.cases("auditor", CaseStatus.CONFIRMED)) == 1
    # re-recognised curve: tick 1 was actually 7 (middle) -> proven alarm gone
    desk.tick_clock()
    corrected = make_reading(
        "c1", 1, "甲", pid, 7, cert.certificate_id, ev, desk.clock,
        replaces="c1", note="re-recognised probe curve",
    )
    desk.ingest_reading("operator", corrected)
    assert desk.cases("auditor", CaseStatus.CONFIRMED) == []
    assert desk.cases("auditor", CaseStatus.RESCINDED)
    # both reading versions are retained
    versions = fx.engine.reading_versions("c1")
    assert len(versions) == 2 and versions[0].reading.value == 9
    assert versions[1].reading.value == 7
    # an amendment decision explaining the change is on the log
    assert any("removed the proven alarm" in d.reason
               for d in desk.decisions("auditor"))


def test_late_clear_after_cutoff_is_held_no_immediate_notice():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 4))
    for tick, value in [(1, 9), (2, 9), (3, 9)]:
        desk.tick_clock()
        desk.ingest_reading(
            "operator",
            make_reading(f"L{tick}", tick, "甲", pid, value,
                         cert.certificate_id, ev, desk.clock),
        )
    case = desk.cases("auditor", CaseStatus.CONFIRMED)[0]
    notices_before = len(desk.notices)
    desk.declare_cutoff("investigator", "S1", desk.clock)
    desk.seal_shift("investigator", "S1")
    # a whole session later, an explicit clear for a covered tick arrives
    desk.tick_clock(5)
    late = make_reading(
        "L2", 2, "甲", pid, 3, cert.certificate_id, ev, desk.clock,
        replaces="L2", note="late explicit release after the session",
    )
    desk.ingest_reading("operator", late)
    # no immediate outward notice for the late fact
    assert len(desk.notices) == notices_before
    # the late decision is recorded as late and held
    late_decisions = [d for d in desk.decisions("auditor", case.case_key) if d.late]
    assert late_decisions and "late" in late_decisions[0].reason
    # re-co-verify: the proven alarm is now broken (tick 2 released)
    desk.co_verify_after_late("investigator", "S1")
    assert desk.cases("auditor", CaseStatus.RESCINDED)


def test_incomplete_evidence_at_seal_suspends_without_notice():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 3))
    # one proven ringing tick, then a hand-over whose next reading is
    # middle-only -> UNKNOWN inside the window, evidence incomplete.
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("s1", 1, "甲", pid, 9, cert.certificate_id, ev, 1)
    )
    desk.mark_boundary("operator", StreamBoundary(1, "handover"))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("s2", 2, "甲", pid, 6, cert.certificate_id, ev, 2)
    )
    desk.seal_shift("investigator", "S1")
    suspended = desk.cases("auditor", CaseStatus.SUSPENDED)
    assert len(suspended) == 1
    assert desk.notices == []


def test_late_completion_promotes_suspended_on_reverify():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine)
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 3))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("g1", 1, "甲", pid, 9, cert.certificate_id, ev, 1)
    )
    desk.mark_boundary("operator", StreamBoundary(1, "handover"))
    desk.tick_clock()
    desk.ingest_reading(
        "operator", make_reading("g2", 2, "甲", pid, 6, cert.certificate_id, ev, 2)
    )
    desk.seal_shift("investigator", "S1")
    assert desk.cases("auditor", CaseStatus.SUSPENDED)
    desk.declare_cutoff("investigator", "S1", desk.clock)
    # a late explicit high reading back-fills the unknown tick 2, completing
    # the two-tick continuous overlap (ticks 1..2).
    desk.tick_clock(3)
    late = make_reading("g2", 2, "甲", pid, 9, cert.certificate_id, ev,
                        desk.clock, replaces="g2",
                        note="late explicit alarm back-fills the unknown tick")
    desk.ingest_reading("operator", late)
    desk.co_verify_after_late("investigator", "S1")
    confirmed = desk.cases("auditor", CaseStatus.CONFIRMED)
    assert len(confirmed) == 1 and confirmed[0].filing_number


# --------------------------------------------------------------------------
# authority
# --------------------------------------------------------------------------
def test_roles_are_enforced():
    fx, _ = _engine_for(["甲"])
    desk = _desk(fx.engine)
    with raises(AuditPermissionError):
        desk.add_ticket("operator", _ticket("甲", 1, 1))
    with raises(AuditPermissionError):
        desk.declare_cutoff("auditor", "S1", 0)
    # read-only auditor is allowed to read
    assert desk.cases("auditor") == []


def test_filing_numbers_are_taken_once_and_never_reused():
    fx, recon = _engine_for(["甲", "乙"])
    desk = _desk(fx.engine)
    for slot in ("甲", "乙"):
        pid = recon.fixed[slot]
        cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
        ev = recon.evidence[slot].as_dict()
        desk.add_ticket("investigator", _ticket(slot, 1, 2, tid=f"T-{slot}"))
        for tick in (1, 2):
            desk.tick_clock()
            desk.ingest_reading(
                "operator",
                make_reading(f"{slot}-{tick}", tick, slot, pid, 9,
                             cert.certificate_id, ev, desk.clock),
            )
    numbers = desk.taken_filing_numbers("auditor")
    assert len(numbers) == 2 and len(set(numbers)) == 2


def test_route_b_does_not_open_before_seal():
    fx, recon = _engine_for(["甲"])
    desk = _desk(fx.engine, route="B")
    pid = recon.fixed["甲"]
    cert = next(c for c in fx.certificates.values() if c.probe_id == pid)
    ev = recon.evidence["甲"].as_dict()
    desk.add_ticket("investigator", _ticket("甲", 1, 2))
    for tick in (1, 2):
        desk.tick_clock()
        desk.ingest_reading(
            "operator", make_reading(f"b{tick}", tick, "甲", pid, 9,
                                     cert.certificate_id, ev, desk.clock)
        )
    # route B: nothing the watch can open early
    assert desk.cases("auditor") == []
    desk.seal_shift("investigator", "S1")
    assert len(desk.cases("auditor", CaseStatus.CONFIRMED)) == 1


# --------------------------------------------------------------------------
# extra boundary / isolation guarantees
# --------------------------------------------------------------------------
def test_boundary_values_hold_state_without_new_alarm():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    # 9 rings; values exactly on 8 and exactly on 4 keep the proven state.
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 8), (3, 4)])
    assert all(
        fx.engine.state_at(pid, t) is ProbeState.RINGING for t in (1, 2, 3)
    )
    # one continuous interval (open tail after the last reading), no extra
    # flips at the held boundary ticks
    intervals = fx.engine.alarm_intervals(pid)
    assert len(intervals) == 1
    assert intervals[0].start_tick == 1 and intervals[0].end_tick is None


def test_two_devices_keep_independent_state_histories():
    fx, recon = _engine_for(["甲", "乙"])
    pa, pb = recon.fixed["甲"], recon.fixed["乙"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 3)])  # ring then clear
    _feed(fx.engine, fx, recon, "乙", [(1, 3), (2, 9)])  # clear then ring
    assert fx.engine.state_at(pa, 2) is ProbeState.RELEASED
    assert fx.engine.state_at(pb, 2) is ProbeState.RINGING
    snap = fx.engine.device_snapshot(2)
    assert snap["甲"]["state"] == "released"
    assert snap["乙"]["state"] == "ringing"


def test_three_way_match_blocks_when_certificate_would_be_missing():
    # A reading whose certificate is not registered cannot even be ingested,
    # so an evidenced case can never be built on an uncertified value.
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    ev = recon.evidence["甲"].as_dict()
    with raises(AuditReject):
        fx.engine.ingest(
            make_reading("ghost", 1, "甲", pid, 9, "cert-not-registered", ev, 1)
        )
    assert fx.engine.alarm_intervals(pid) == []


def test_flip_short_messages_fire_only_on_real_boundaries():
    fx, recon = _engine_for(["甲"])
    pid = recon.fixed["甲"]
    _feed(fx.engine, fx, recon, "甲", [(1, 9), (2, 6), (3, 6), (4, 3), (5, 9)])
    kinds = [(f.tick, f.new_state.value) for f in fx.engine.flips]
    # ring at 1, clear at 4, ring again at 5; nothing at the held ticks 2/3
    assert kinds == [(1, "ringing"), (4, "released"), (5, "ringing")]


def test_decision_log_is_append_only_and_keeps_every_transition():
    desk, _ = _open_and_confirm(
        "甲", [(1, 9), (2, 9)], _ticket("甲", 1, 2)
    )
    case = desk.cases("auditor", CaseStatus.CONFIRMED)[0]
    seqs = [d.seq for d in desk.decisions("auditor", case.case_key)]
    assert seqs == sorted(seqs) and len(seqs) >= 2
    # the original pending transition is still present after confirmation
    assert any(d.to_status is CaseStatus.PENDING for d in
               desk.decisions("auditor", case.case_key))
