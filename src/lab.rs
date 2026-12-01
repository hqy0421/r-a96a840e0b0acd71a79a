use crate::clock::{ClockConfig, ClockEvidence, DisciplinedClock};
use crate::correlate::{Correlator, CorrelatorConfig, TimestampSample};
use crate::elect::{ElectionConfig, ElectionDecision, Elector, IgnoredAnnounce, SourceDataset};
use crate::error::{Error, Result};
use crate::servo::{Servo, ServoConfig, ServoDecision};
use crate::trace::{TraceEvent, TraceVersion, TraceWriter};
use crate::types::{ClockDomain, ExchangeKey, SourceId, Timestamp};
use crate::wire::{ClockQuality, Header, Message};
use std::path::Path;

#[derive(Clone, Copy, Debug)]
pub struct SimulatedSource {
    pub id: SourceId,
    pub priority: u8,
    pub phase_offset_ns: i64,
    pub frequency_ppb: i64,
    pub forward_delay_ns: i64,
    pub reverse_delay_ns: i64,
}

impl SimulatedSource {
    pub fn master_time(&self, local_ns: i64) -> i64 {
        let drift = ((local_ns as i128 * self.frequency_ppb as i128) / 1_000_000_000) as i64;
        local_ns.saturating_sub(self.phase_offset_ns).saturating_add(drift)
    }

    pub fn dataset(&self) -> SourceDataset {
        SourceDataset { identity: self.id, quality: ClockQuality { priority1: self.priority, class: 6, accuracy: 0x21, variance: 100,
            priority2: self.priority, steps_removed: 0 }, time_source: 0x20 }
    }
}

#[derive(Clone, Debug)]
pub struct ScenarioReport {
    pub name: String,
    pub elections: Vec<ElectionDecision>,
    pub samples: Vec<TimestampSample>,
    pub servo_decisions: Vec<ServoDecision>,
    pub clock_reads: Vec<ClockEvidence>,
    pub trace_records: usize,
    pub late_announces: u64,
    pub duplicate_announces: u64,
    pub notes: Vec<String>,
}

impl ScenarioReport {
    fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), elections: Vec::new(), samples: Vec::new(), servo_decisions: Vec::new(),
            clock_reads: Vec::new(), trace_records: 0, late_announces: 0, duplicate_announces: 0, notes: Vec::new() }
    }

    pub fn render(&self) -> String {
        let mut output = format!("scenario={} elections={} samples={} decisions={} reads={} trace_records={} late_announces={} duplicate_announces={}\n",
            self.name, self.elections.len(), self.samples.len(), self.servo_decisions.len(), self.clock_reads.len(),
            self.trace_records, self.late_announces, self.duplicate_announces);
        for election in &self.elections {
            output.push_str(&format!("election epoch={} previous={:?} selected={:?} reason={:?} at={}\n",
                election.epoch, election.previous, election.selected, election.reason, election.at_ns));
        }
        if let Some(sample) = self.samples.last() {
            output.push_str(&format!("last_sample source={} seq={} offset_ns={} delay_ns={}\n",
                sample.key.source, sample.key.sequence, sample.offset_ns, sample.mean_path_delay_ns));
        }
        if let Some(read) = self.clock_reads.last() {
            output.push_str(&format!("clock corrected_ns={} error_ns={} revision={} state={:?}\n",
                read.corrected_ns, read.error_bound_ns, read.estimate_revision, read.state));
        }
        for note in &self.notes { output.push_str(&format!("note={note}\n")); }
        output
    }
}

pub struct Laboratory {
    domain_number: u8,
    domain: ClockDomain,
    elector: Elector,
    correlator: Correlator,
    servo: Servo,
    clock: DisciplinedClock,
    trace: Option<TraceWriter>,
}

impl Laboratory {
    pub fn new(trace_path: Option<&Path>) -> Result<Self> {
        Ok(Self {
            domain_number: 7,
            domain: ClockDomain::Simulated,
            elector: Elector::new(ElectionConfig { qualify_announces: 2, timeout_multiplier: 3, switch_holdoff_ns: 0 }),
            correlator: Correlator::new(CorrelatorConfig::default()),
            servo: Servo::new(ServoConfig::default()),
            clock: DisciplinedClock::new(ClockDomain::Simulated, ClockConfig::default()),
            trace: trace_path.map(|path| TraceWriter::create(path, TraceVersion::V2)).transpose()?,
        })
    }

    fn append(&mut self, event: TraceEvent, report: &mut ScenarioReport) -> Result<()> {
        if let Some(trace) = &mut self.trace { trace.append(&event)?; report.trace_records += 1; }
        Ok(())
    }

    /// Deliver one announce. `origin_ns` is the time confirmed by the source;
    /// `arrival_ns` is the local delivery time, which may lag behind the origin
    /// ordering under congestion.
    pub fn announce(
        &mut self,
        source: SimulatedSource,
        sequence: u16,
        origin_ns: i64,
        arrival_ns: i64,
        report: &mut ScenarioReport,
    ) -> Result<()> {
        let interval_ns = 250_000_000;
        let outcome = self.elector.observe_announce(source.dataset(), sequence, interval_ns, origin_ns, arrival_ns);
        self.append(TraceEvent::Announce(outcome.record.clone()), report)?;
        match outcome.record.ignored {
            Some(IgnoredAnnounce::Late { .. }) => report.late_announces += 1,
            Some(IgnoredAnnounce::Duplicate { .. }) => report.duplicate_announces += 1,
            Some(IgnoredAnnounce::Quarantined { .. }) | None => {}
        }
        if let Some(decision) = outcome.decision {
            self.apply_election(decision, report)?;
        }
        Ok(())
    }

    pub fn tick(&mut self, now_ns: i64, report: &mut ScenarioReport) -> Result<()> {
        self.append(TraceEvent::ElectionTick { at_ns: now_ns }, report)?;
        if let Some(decision) = self.elector.tick(now_ns) { self.apply_election(decision, report)?; }
        if let Some(estimate) = self.servo.tick(now_ns, 1_000_000_000) {
            self.clock.publish(estimate, Timestamp::new(self.domain, now_ns))?;
            self.append(TraceEvent::Estimate(estimate), report)?;
        }
        Ok(())
    }

    fn apply_election(&mut self, decision: ElectionDecision, report: &mut ScenarioReport) -> Result<()> {
        self.correlator.set_active_source(decision.selected, decision.epoch, decision.at_ns);
        self.servo.select_source(decision.selected, decision.epoch, decision.at_ns);
        report.elections.push(decision);
        // Snapshot first so the capture carries the effective candidate set that
        // this exact decision was taken against, then the decision itself.
        let snapshot = self.elector.candidate_snapshot();
        self.append(TraceEvent::CandidateSet { at_ns: decision.at_ns, snapshot }, report)?;
        self.append(TraceEvent::Election(decision), report)
    }

    pub fn exchange(&mut self, source: SimulatedSource, sequence: u16, local_start_ns: i64, report: &mut ScenarioReport) -> Result<()> {
        let (active, epoch) = self.elector.require_active()?;
        if active != source.id { return Err(Error::InvalidData("exchange source is not elected".into())); }
        let t1 = source.master_time(local_start_ns);
        let t2 = local_start_ns.saturating_add(source.forward_delay_ns);
        let t3 = t2.saturating_add(100_000);
        let t4 = source.master_time(t3).saturating_add(source.reverse_delay_ns);
        let header = |correction| Header { domain: self.domain_number, sequence, source: source.id, flags: Header::TWO_STEP, correction_nanos: correction };
        let messages = [
            (Message::Sync { header: header(0), origin: None }, Timestamp::new(self.domain, t2)),
            (Message::FollowUp { header: header(0), precise_origin: Timestamp::new(self.domain, t1) }, Timestamp::new(self.domain, t2)),
            (Message::DelayReq { header: header(0), sent_at: Timestamp::new(self.domain, t3) }, Timestamp::new(self.domain, t3)),
            (Message::DelayResp { header: header(0), request_received_at: Timestamp::new(self.domain, t4), requester: SourceId::from_u64(0xfeed) }, Timestamp::new(self.domain, t3)),
        ];
        for (message, local_timestamp) in messages {
            let result = self.correlator.ingest(&message, local_timestamp, t3)?;
            if let Some(sample) = result.sample {
                if sample.key.epoch != epoch { return Err(Error::StaleEpoch { expected: epoch, actual: sample.key.epoch }); }
                report.samples.push(sample);
                self.append(TraceEvent::Sample(sample), report)?;
                let decision = self.servo.ingest(sample);
                report.servo_decisions.push(decision);
                self.append(TraceEvent::Servo { decision }, report)?;
                if let Some(estimate) = decision.estimate {
                    self.clock.publish(estimate, Timestamp::new(self.domain, t3))?;
                    self.append(TraceEvent::Estimate(estimate), report)?;
                    let evidence = self.clock.read(Timestamp::new(self.domain, t3.saturating_add(1_000_000)))?;
                    report.clock_reads.push(evidence);
                    self.append(TraceEvent::Clock(evidence), report)?;
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        if let Some(trace) = &mut self.trace { trace.flush_durable()?; }
        Ok(())
    }
}

pub fn run_scenario(name: &str, trace_path: Option<&Path>) -> Result<ScenarioReport> {
    let primary = SimulatedSource { id: SourceId::from_u64(0x1001), priority: 10, phase_offset_ns: 40_000,
        frequency_ppb: 1_200, forward_delay_ns: 80_000, reverse_delay_ns: 120_000 };
    let backup = SimulatedSource { id: SourceId::from_u64(0x2002), priority: 20, phase_offset_ns: -90_000,
        frequency_ppb: -800, forward_delay_ns: 100_000, reverse_delay_ns: 100_000 };
    let mut lab = Laboratory::new(trace_path)?;
    let mut report = ScenarioReport::new(name);
    for sequence in 1..=2 { let at = sequence as i64 * 10_000_000; lab.announce(primary, sequence, at, at, &mut report)?; }
    for sequence in 1..=2 { let at = 30_000_000 + sequence as i64 * 10_000_000; lab.announce(backup, sequence, at, at, &mut report)?; }
    match name {
        "baseline" => {
            for sequence in 1..=12 { lab.exchange(primary, sequence, 1_000_000_000 * sequence as i64, &mut report)?; }
        }
        "delay-step" => {
            for sequence in 1..=6 { lab.exchange(primary, sequence, 1_000_000_000 * sequence as i64, &mut report)?; }
            let changed = SimulatedSource { forward_delay_ns: 2_500_000, ..primary };
            lab.exchange(changed, 7, 7_000_000_000, &mut report)?;
            for sequence in 8..=12 { lab.exchange(primary, sequence, 1_000_000_000 * sequence as i64, &mut report)?; }
            report.notes.push("one path-delay spike is retained in trace and rejected by the servo".into());
        }
        "source-failover" => {
            for sequence in 1..=6 { lab.exchange(primary, sequence, 1_000_000_000 * sequence as i64, &mut report)?; }
            for sequence in 3..=5 { let at = 6_500_000_000 + sequence as i64; lab.announce(backup, sequence, at, at, &mut report)?; }
            lab.tick(7_000_000_000, &mut report)?;
            for sequence in 20..=27 { lab.exchange(backup, sequence, 8_000_000_000 + sequence as i64 * 1_000_000_000, &mut report)?; }
            report.notes.push("old-source exchanges are orphaned at the election epoch boundary".into());
        }
        "sequence-wrap" => {
            for (index, sequence) in [65534u16, 65535, 0, 1, 2, 3, 4].into_iter().enumerate() {
                lab.exchange(primary, sequence, 1_000_000_000 * (index as i64 + 1), &mut report)?;
            }
        }
        "reorder" => {
            // Both sources qualify on their source-confirmed timestamps. The
            // primary (lower priority value) wins while both are healthy.
            for sequence in 1..=2 { let at = sequence as i64 * 250_000_000; lab.announce(primary, sequence, at, at, &mut report)?; }
            for sequence in 1..=2 { let at = sequence as i64 * 250_000_000; lab.announce(backup, sequence, at, at, &mut report)?; }
            // Congestion delivers the primary's newer report first, then its older
            // report. The late one is retained without rolling trust backwards.
            lab.announce(primary, 4, 1_000_000_000, 1_000_000_000, &mut report)?;
            lab.announce(primary, 3, 750_000_000, 1_250_000_000, &mut report)?;
            // Duplicate delivery of the newest report must not count as a confirm.
            lab.announce(primary, 4, 1_000_000_000, 1_300_000_000, &mut report)?;
            assert_eq!(lab.elector.active(), Some(primary.id));
            // No fresh primary report past origin 1.0s: timeout at 1.75s
            // (interval 250ms * multiplier 3) even though arrivals continue late.
            lab.tick(1_750_000_001, &mut report)?;
            // Backup keeps confirming on its own timeline and takes over.
            for sequence in 3..=5 {
                let at = 500_000_000 + sequence as i64 * 250_000_000;
                lab.announce(backup, sequence, at, at, &mut report)?;
            }
            assert_eq!(lab.elector.active(), Some(backup.id));
            report.notes.push("late and duplicate announces are retained in the trace but never move trust state backwards".into());
            report.notes.push("timeout is measured from the newest source-confirmed report, not local arrival order".into());
        }
        other => return Err(Error::InvalidData(format!("unknown scenario {other}"))),
    }
    lab.finish()?;
    Ok(report)
}

pub fn write_v1_sample(path: &Path) -> Result<usize> {
    let source = SourceId::from_u64(0x0102_0304_0506_0708);
    let mut writer = TraceWriter::create(path, TraceVersion::V1)?;
    for sequence in 1..=8u16 {
        let start = sequence as i64 * 1_000_000_000;
        let sample = TimestampSample::calculate(
            ExchangeKey { source, domain: 7, sequence, epoch: 1 },
            Timestamp::new(ClockDomain::Simulated, start), Timestamp::new(ClockDomain::Simulated, start + 120_000),
            Timestamp::new(ClockDomain::Simulated, start + 220_000), Timestamp::new(ClockDomain::Simulated, start + 300_000),
            0, 0, start + 220_000,
        )?;
        writer.append(&TraceEvent::Sample(sample))?;
    }
    writer.flush_durable()?;
    Ok(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_reaches_locked_clock() {
        let report = run_scenario("baseline", None).unwrap();
        assert_eq!(report.samples.len(), 12);
        assert_eq!(report.clock_reads.last().unwrap().state, crate::types::LockState::Locked);
        assert!(report.clock_reads.windows(2).all(|pair| pair[1].corrected_ns >= pair[0].corrected_ns));
    }

    #[test]
    fn failover_changes_epoch_and_source() {
        let report = run_scenario("source-failover", None).unwrap();
        assert!(report.elections.len() >= 2);
        assert_ne!(report.elections.first().unwrap().selected, report.elections.last().unwrap().selected);
    }

    #[test]
    fn reorder_keeps_late_precision_but_times_out_on_source_time() {
        let report = run_scenario("reorder", None).unwrap();
        assert_eq!(report.late_announces, 1);
        assert_eq!(report.duplicate_announces, 1);
        // The primary is dropped for missing source-confirmed reports and the
        // backup eventually takes over; every transition is one decision.
        let selected: Vec<_> = report.elections.iter().map(|decision| decision.selected).collect();
        assert_eq!(*selected.last().unwrap(), Some(SourceId::from_u64(0x2002)));
        assert!(selected.contains(&None));
        // Each epoch appears exactly once: a switch emits a single decision.
        let mut epochs: Vec<_> = report.elections.iter().map(|decision| decision.epoch).collect();
        let unique = epochs.clone();
        epochs.sort_unstable();
        epochs.dedup();
        assert_eq!(epochs, unique);
    }
}
