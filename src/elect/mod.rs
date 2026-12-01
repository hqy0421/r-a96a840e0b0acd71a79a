use crate::error::{Error, Result};
use crate::types::SourceId;
use crate::wire::ClockQuality;
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceDataset {
    pub identity: SourceId,
    pub quality: ClockQuality,
    pub time_source: u8,
}

impl Ord for SourceDataset {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            self.quality.priority1,
            self.quality.class,
            self.quality.accuracy,
            self.quality.variance,
            self.quality.priority2,
            self.quality.steps_removed,
            self.identity,
        )
            .cmp(&(
                other.quality.priority1,
                other.quality.class,
                other.quality.accuracy,
                other.quality.variance,
                other.quality.priority2,
                other.quality.steps_removed,
                other.identity,
            ))
    }
}

impl PartialOrd for SourceDataset {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceHealth {
    Qualifying,
    Active,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub dataset: SourceDataset,
    /// Source-confirmed timestamp of the newest *applied* announce for this source.
    pub last_announce_ns: i64,
    /// Local arrival timestamp of the newest applied announce (evidence only).
    pub last_arrival_ns: i64,
    pub announce_interval_ns: i64,
    pub consecutive_announces: u16,
    pub health: SourceHealth,
    pub quarantine_until_ns: Option<i64>,
    pub last_sequence: Option<u16>,
    pub restart_generation: u32,
}

impl Candidate {
    /// A candidate counts as an effective election option only while it is not
    /// timed out or quarantined and has accumulated enough confirms.
    pub fn is_effective(&self, qualify_announces: u16) -> bool {
        matches!(self.health, SourceHealth::Qualifying | SourceHealth::Active)
            && self.consecutive_announces >= qualify_announces
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElectionReason {
    Initial,
    BetterDataset,
    ActiveTimedOut,
    ActiveQuarantined,
    Recovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ElectionDecision {
    pub epoch: u64,
    pub previous: Option<SourceId>,
    pub selected: Option<SourceId>,
    pub reason: ElectionReason,
    pub at_ns: i64,
}

/// Why an announce was observed without becoming the source's newest confirm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IgnoredAnnounce {
    /// Arrived late: its source-confirmed timestamp is older than one already applied.
    Late { confirmed_ns: i64, latest_ns: i64 },
    /// Same sequence number as the newest applied announce (retransmit / duplicate delivery).
    Duplicate { sequence: u16 },
    /// Source is currently quarantined; the report is kept but does not qualify it.
    Quarantined { until_ns: i64 },
}

/// Outcome of feeding one announce to the elector.
#[derive(Clone, Debug)]
pub struct AnnounceOutcome {
    /// The retained record of this observation (late and duplicate reports are
    /// stored too, so history stays complete).
    pub record: AnnounceRecord,
    /// A decision is emitted only when the effective candidate set actually changes
    /// the active source. Late and duplicate reports never produce one.
    pub decision: Option<ElectionDecision>,
    /// Set when the announce could not advance the source's confirmed state. The
    /// report is retained in the announce history for later explanation.
    pub ignored: Option<IgnoredAnnounce>,
}

/// One observed announce, including reports that never changed any trust state.
/// Keeping the full stream is what lets a capture replay reconstruct the exact
/// candidate set that each decision saw.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnnounceRecord {
    pub dataset: SourceDataset,
    pub sequence: u16,
    /// Timestamp asserted by the source itself. All election state keys off this.
    pub origin_ns: i64,
    /// Local receive timestamp; arrival order may differ from origin order.
    pub arrival_ns: i64,
    pub announce_interval_ns: i64,
    pub ignored: Option<IgnoredAnnounce>,
}

/// Immutable view of every candidate at one point on the source-confirmed
/// timeline. `effective` mirrors the filter used by the election itself, so a
/// replay can prove which options were actually selectable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateSnapshot {
    pub identity: SourceId,
    pub health: SourceHealth,
    pub last_announce_ns: i64,
    pub consecutive_announces: u16,
    pub effective: bool,
}

#[derive(Clone, Debug)]
pub struct ElectionConfig {
    pub qualify_announces: u16,
    pub timeout_multiplier: u16,
    pub switch_holdoff_ns: i64,
}

impl Default for ElectionConfig {
    fn default() -> Self {
        Self { qualify_announces: 3, timeout_multiplier: 3, switch_holdoff_ns: 500_000_000 }
    }
}

pub struct Elector {
    config: ElectionConfig,
    candidates: BTreeMap<SourceId, Candidate>,
    active: Option<SourceId>,
    epoch: u64,
    active_since_ns: i64,
    decisions: Vec<ElectionDecision>,
    history: Vec<AnnounceRecord>,
}

impl Elector {
    pub fn new(config: ElectionConfig) -> Self {
        Self {
            config,
            candidates: BTreeMap::new(),
            active: None,
            epoch: 0,
            active_since_ns: i64::MIN,
            decisions: Vec::new(),
            history: Vec::new(),
        }
    }

    /// Feed one announce. `origin_ns` is the timestamp confirmed by the source;
    /// `arrival_ns` is when the local network stack delivered it. Congestion can
    /// deliver reports out of origin order, and a late older report must neither
    /// roll trust state backwards nor suppress a newer one.
    pub fn observe_announce(
        &mut self,
        dataset: SourceDataset,
        sequence: u16,
        announce_interval_ns: i64,
        origin_ns: i64,
        arrival_ns: i64,
    ) -> AnnounceOutcome {
        if let Some(candidate) = self.candidates.get(&dataset.identity) {
            if let Some(previous) = candidate.last_sequence {
                if sequence == previous {
                    let record = AnnounceRecord {
                        dataset, sequence, origin_ns, arrival_ns,
                        announce_interval_ns,
                        ignored: Some(IgnoredAnnounce::Duplicate { sequence }),
                    };
                    self.history.push(record.clone());
                    return AnnounceOutcome {
                        record,
                        decision: None,
                        ignored: Some(IgnoredAnnounce::Duplicate { sequence }),
                    };
                }
            }
            if origin_ns < candidate.last_announce_ns {
                // Old precision arriving after a newer report was already confirmed:
                // retain it for history, but never move trust state backwards.
                let record = AnnounceRecord {
                    dataset, sequence, origin_ns, arrival_ns,
                    announce_interval_ns,
                    ignored: Some(IgnoredAnnounce::Late {
                        confirmed_ns: origin_ns,
                        latest_ns: candidate.last_announce_ns,
                    }),
                };
                self.history.push(record.clone());
                return AnnounceOutcome {
                    record,
                    decision: None,
                    ignored: Some(IgnoredAnnounce::Late {
                        confirmed_ns: origin_ns,
                        latest_ns: candidate.last_announce_ns,
                    }),
                };
            }
        }

        let candidate = self.candidates.entry(dataset.identity).or_insert(Candidate {
            dataset,
            last_announce_ns: origin_ns,
            last_arrival_ns: arrival_ns,
            announce_interval_ns: announce_interval_ns.max(1),
            consecutive_announces: 0,
            health: SourceHealth::Qualifying,
            quarantine_until_ns: None,
            last_sequence: None,
            restart_generation: 0,
        });
        if let Some(last) = candidate.last_sequence {
            let forward = sequence.wrapping_sub(last);
            if forward > 0x8000 {
                candidate.restart_generation = candidate.restart_generation.saturating_add(1);
                candidate.consecutive_announces = 0;
            }
        }
        candidate.last_sequence = Some(sequence);
        candidate.dataset = dataset;
        candidate.last_announce_ns = origin_ns;
        candidate.last_arrival_ns = arrival_ns;
        candidate.announce_interval_ns = announce_interval_ns.max(1);
        let ignored = if candidate.quarantine_until_ns.is_some_and(|until| origin_ns < until) {
            candidate.health = SourceHealth::Quarantined;
            Some(IgnoredAnnounce::Quarantined { until_ns: candidate.quarantine_until_ns.unwrap() })
        } else {
            candidate.quarantine_until_ns = None;
            candidate.consecutive_announces = candidate.consecutive_announces.saturating_add(1);
            if candidate.consecutive_announces >= self.config.qualify_announces {
                candidate.health = if self.active == Some(dataset.identity) {
                    SourceHealth::Active
                } else {
                    SourceHealth::Qualifying
                };
            }
            None
        };
        let record = AnnounceRecord {
            dataset, sequence, origin_ns, arrival_ns,
            announce_interval_ns, ignored,
        };
        self.history.push(record.clone());
        let decision = if ignored.is_none() {
            self.recompute(origin_ns, ElectionReason::BetterDataset)
        } else {
            None
        };
        AnnounceOutcome { record, decision, ignored }
    }

    /// Advance the source-confirmed timeline. A source with no effective report
    /// by its own deadline times out even when later arrivals are still buffered
    /// in the network.
    pub fn tick(&mut self, now_ns: i64) -> Option<ElectionDecision> {
        let mut active_timed_out = false;
        for (identity, candidate) in &mut self.candidates {
            if candidate.health == SourceHealth::Quarantined
                && candidate.quarantine_until_ns.is_some_and(|until| now_ns >= until)
            {
                candidate.health = SourceHealth::Qualifying;
                candidate.consecutive_announces = 0;
                candidate.quarantine_until_ns = None;
            }
            let deadline = candidate.last_announce_ns.saturating_add(
                candidate.announce_interval_ns.saturating_mul(self.config.timeout_multiplier as i64),
            );
            if now_ns > deadline && candidate.health != SourceHealth::Quarantined {
                if self.active == Some(*identity) { active_timed_out = true; }
                candidate.health = SourceHealth::TimedOut;
                candidate.consecutive_announces = 0;
            }
        }
        self.recompute(now_ns, if active_timed_out { ElectionReason::ActiveTimedOut } else { ElectionReason::Recovery })
    }

    pub fn quarantine(&mut self, source: SourceId, until_ns: i64, now_ns: i64) -> Option<ElectionDecision> {
        let candidate = self.candidates.get_mut(&source)?;
        candidate.health = SourceHealth::Quarantined;
        candidate.quarantine_until_ns = Some(until_ns);
        candidate.consecutive_announces = 0;
        self.recompute(now_ns, ElectionReason::ActiveQuarantined)
    }

    fn recompute(&mut self, now_ns: i64, reason: ElectionReason) -> Option<ElectionDecision> {
        let best = self.candidates.values()
            .filter(|candidate| candidate.is_effective(self.config.qualify_announces))
            .min_by_key(|candidate| candidate.dataset)
            .map(|candidate| candidate.dataset.identity);
        if best == self.active { return None; }
        let active_is_usable = self.active.and_then(|id| self.candidates.get(&id))
            .is_some_and(|candidate| candidate.health == SourceHealth::Active);
        if active_is_usable && now_ns.saturating_sub(self.active_since_ns) < self.config.switch_holdoff_ns {
            return None;
        }
        let previous = self.active;
        if let Some(old) = previous.and_then(|id| self.candidates.get_mut(&id)) {
            if old.health == SourceHealth::Active { old.health = SourceHealth::Qualifying; }
        }
        self.active = best;
        if let Some(new) = best.and_then(|id| self.candidates.get_mut(&id)) { new.health = SourceHealth::Active; }
        self.epoch = self.epoch.saturating_add(1);
        self.active_since_ns = now_ns;
        let decision = ElectionDecision {
            epoch: self.epoch,
            previous,
            selected: best,
            reason: if previous.is_none() && best.is_some() { ElectionReason::Initial } else { reason },
            at_ns: now_ns,
        };
        self.decisions.push(decision);
        Some(decision)
    }

    /// Snapshot of the effective candidate set exactly as the last decision (or
    /// the current point in time) would evaluate it. Recorded beside every
    /// decision so a replay can reproduce both the choice and the options.
    pub fn candidate_snapshot(&self) -> Vec<CandidateSnapshot> {
        self.candidates.values()
            .map(|candidate| CandidateSnapshot {
                identity: candidate.dataset.identity,
                health: candidate.health,
                last_announce_ns: candidate.last_announce_ns,
                consecutive_announces: candidate.consecutive_announces,
                effective: candidate.is_effective(self.config.qualify_announces),
            })
            .collect()
    }

    pub fn active(&self) -> Option<SourceId> { self.active }
    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> { self.candidates.values() }
    pub fn decisions(&self) -> &[ElectionDecision] { &self.decisions }
    pub fn announce_history(&self) -> &[AnnounceRecord] { &self.history }
    pub fn config(&self) -> &ElectionConfig { &self.config }

    pub fn require_active(&self) -> Result<(SourceId, u64)> {
        self.active.map(|source| (source, self.epoch)).ok_or(Error::NoSource)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dataset(id: u64, priority: u8) -> SourceDataset {
        let mut quality = ClockQuality::default();
        quality.priority1 = priority;
        SourceDataset { identity: SourceId::from_u64(id), quality, time_source: 0x20 }
    }

    #[test]
    fn qualifies_then_fails_over_with_new_epoch() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 2, timeout_multiplier: 2, switch_holdoff_ns: 0 });
        assert!(elector.observe_announce(dataset(1, 10), 1, 100, 0, 0).decision.is_none());
        assert_eq!(elector.observe_announce(dataset(1, 10), 2, 100, 10, 11).decision.unwrap().selected, Some(SourceId::from_u64(1)));
        elector.observe_announce(dataset(2, 20), 1, 100, 20, 21);
        elector.observe_announce(dataset(2, 20), 2, 100, 30, 31);
        let decision = elector.tick(225).unwrap();
        assert_eq!(decision.selected, Some(SourceId::from_u64(2)));
        assert_eq!(decision.epoch, 2);
    }

    #[test]
    fn quarantine_forces_a_decision() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 1, timeout_multiplier: 3, switch_holdoff_ns: 0 });
        elector.observe_announce(dataset(1, 10), 1, 100, 0, 0);
        elector.observe_announce(dataset(2, 20), 1, 100, 1, 1);
        let decision = elector.quarantine(SourceId::from_u64(1), 500, 2).unwrap();
        assert_eq!(decision.selected, Some(SourceId::from_u64(2)));
    }

    #[test]
    fn late_old_report_is_retained_without_lowering_trust() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 2, timeout_multiplier: 3, switch_holdoff_ns: 0 });
        // Newer report first (congestion delivered it ahead of the older one).
        elector.observe_announce(dataset(1, 10), 2, 100, 20, 20);
        // Older report for the same source arrives afterwards.
        let outcome = elector.observe_announce(dataset(1, 10), 1, 100, 10, 25);
        assert!(outcome.decision.is_none());
        assert!(matches!(outcome.ignored, Some(IgnoredAnnounce::Late { confirmed_ns: 10, latest_ns: 20 })));
        // Confirmed state still reflects the newer report.
        let candidate = elector.candidates().next().unwrap();
        assert_eq!(candidate.last_announce_ns, 20);
        assert_eq!(candidate.consecutive_announces, 1);
        assert_eq!(elector.announce_history().len(), 2);
        assert!(elector.announce_history()[1].ignored.is_some());
        // The late report does not count as a confirm, so no premature activation.
        assert!(elector.active().is_none());
        // And it cannot push the timeout deadline into the past.
        elector.observe_announce(dataset(1, 10), 3, 100, 30, 35);
        assert_eq!(elector.active(), Some(SourceId::from_u64(1)));
        assert!(elector.tick(329).is_none());
        assert!(elector.tick(331).is_some());
    }

    #[test]
    fn duplicate_sequence_is_kept_but_ignored() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 1, timeout_multiplier: 3, switch_holdoff_ns: 0 });
        elector.observe_announce(dataset(1, 10), 7, 100, 0, 0);
        let outcome = elector.observe_announce(dataset(1, 10), 7, 100, 0, 5);
        assert!(matches!(outcome.ignored, Some(IgnoredAnnounce::Duplicate { sequence: 7 })));
        assert_eq!(elector.announce_history().len(), 2);
        assert_eq!(elector.candidates().next().unwrap().consecutive_announces, 1);
    }

    #[test]
    fn source_without_effective_reports_still_times_out_on_source_time() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 1, timeout_multiplier: 2, switch_holdoff_ns: 0 });
        elector.observe_announce(dataset(1, 10), 1, 100, 0, 0);
        assert_eq!(elector.active(), Some(SourceId::from_u64(1)));
        // A late, stale report arriving at local time 150 must not refresh liveness.
        let outcome = elector.observe_announce(dataset(1, 10), 0, 100, -10, 150);
        assert!(matches!(outcome.ignored, Some(IgnoredAnnounce::Late { .. })));
        // Deadline is still based on the newest confirmed origin time (0 + 2*100).
        let decision = elector.tick(201).unwrap();
        assert_eq!(decision.selected, None);
        assert_eq!(decision.reason, ElectionReason::ActiveTimedOut);
        assert_eq!(elector.candidates().next().unwrap().health, SourceHealth::TimedOut);
    }

    #[test]
    fn snapshot_reports_exactly_the_effective_candidate_set() {
        let mut elector = Elector::new(ElectionConfig { qualify_announces: 2, timeout_multiplier: 3, switch_holdoff_ns: 0 });
        elector.observe_announce(dataset(1, 10), 1, 100, 0, 0);
        elector.observe_announce(dataset(2, 20), 1, 100, 0, 0);
        let snapshot = elector.candidate_snapshot();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.iter().all(|entry| !entry.effective));
        elector.observe_announce(dataset(1, 10), 2, 100, 10, 10);
        let snapshot = elector.candidate_snapshot();
        let effective: Vec<_> = snapshot.iter().filter(|entry| entry.effective).collect();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].identity, SourceId::from_u64(1));
    }
}
