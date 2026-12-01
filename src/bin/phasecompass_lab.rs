use phasecompass::elect::ElectionConfig;
use phasecompass::lab::run_scenario;
use phasecompass::trace::{inspect, migrate_v1_to_v2, verify_election_replay, TraceReader};
use phasecompass::SourceId;
use std::path::PathBuf;

fn usage() {
    eprintln!("usage:\n  phasecompass-lab <baseline|delay-step|source-failover|sequence-wrap|reorder> [--trace FILE]\n  phasecompass-lab make-v1 FILE\n  phasecompass-lab inspect FILE\n  phasecompass-lab replay FILE\n  phasecompass-lab verify-replay FILE\n  phasecompass-lab migrate-v1 INPUT OUTPUT SOURCE_HEX EPOCH");
}

fn main() {
    if let Err(error) = run() { eprintln!("phasecompass-lab: {error}"); std::process::exit(1); }
}

fn run() -> phasecompass::Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else { usage(); std::process::exit(2) };
    match command.as_str() {
        "baseline" | "delay-step" | "source-failover" | "sequence-wrap" | "reorder" => {
            let mut trace = None;
            while let Some(arg) = args.next() {
                if arg == "--trace" { trace = args.next().map(PathBuf::from); } else { usage(); std::process::exit(2); }
            }
            let report = run_scenario(&command, trace.as_deref())?;
            print!("{}", report.render());
        }
        "make-v1" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            println!("wrote {} v1 records to {}", phasecompass::lab::write_v1_sample(&path)?, path.display());
        }
        "inspect" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let report = inspect(&path)?;
            println!("valid_records={} valid_bytes={} truncated_at={:?} checksum_error_at={:?}", report.valid_records, report.valid_bytes, report.truncated_at, report.checksum_error_at);
        }
        "replay" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let reader = TraceReader::open(&path)?;
            let version = reader.version();
            let records = reader.read_all()?;
            println!("version={version:?} records={}", records.len());
            for record in records { println!("offset={} event={:?}", record.offset, record.event); }
        }
        "verify-replay" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let records = TraceReader::open(&path)?.read_all()?;
            // Same configuration the laboratory uses when it produces a capture.
            let config = ElectionConfig { qualify_announces: 2, timeout_multiplier: 3, switch_holdoff_ns: 0 };
            let report = verify_election_replay(&records, config)?;
            println!(
                "election_replay reproduced={} input_events={} decision_events={} checks={}",
                report.reproduced, report.input_events, report.decision_events, report.checks.len()
            );
            for check in &report.checks {
                println!(
                    "  check at={} decisions_match={} candidates_match={} expected={:?} replayed={:?}",
                    check.at_ns, check.decisions_match, check.candidates_match, check.expected, check.replayed
                );
            }
            if !report.reproduced {
                return Err(phasecompass::Error::InvalidData("election replay diverged from the capture".into()));
            }
        }
        "migrate-v1" => {
            let input = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let output = PathBuf::from(args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }));
            let source_text = args.next().unwrap_or_else(|| { usage(); std::process::exit(2) });
            let source = u64::from_str_radix(source_text.trim_start_matches("0x"), 16)
                .map_err(|_| phasecompass::Error::InvalidData("invalid source hex".into()))?;
            let epoch: u64 = args.next().unwrap_or_else(|| { usage(); std::process::exit(2) }).parse()
                .map_err(|_| phasecompass::Error::InvalidData("invalid epoch".into()))?;
            println!("migrated {} records", migrate_v1_to_v2(input, output, SourceId::from_u64(source), epoch)?);
        }
        _ => { usage(); std::process::exit(2); }
    }
    Ok(())
}
