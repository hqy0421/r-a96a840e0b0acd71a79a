# PhaseCompass

PhaseCompass is a PTP-style clock discipline laboratory for a closed loopback network. It pairs two-way packet timestamps, elects a primary time source, estimates offset, path delay and frequency error, then exposes a monotonic corrected clock with an explicit error bound. Binary captures retain enough identity and decision evidence to reproduce source changes and estimator results.

The product has six production responsibilities under `src/`: `wire`, `elect`, `correlate`, `servo`, `clock` and `trace`. `lab` connects them for deterministic scenarios. The UDP binary uses the same wire codec on a real non-privileged loopback socket.

## Build and test

```bash
cargo test --all-targets
cargo build --release --locked
```

The author verification runs these commands in the pinned remote Linux Docker environment. The repository has no third-party Rust dependencies.

## Deterministic scenarios

```bash
cargo run --bin phasecompass-lab -- baseline --trace /tmp/baseline.pccap
cargo run --bin phasecompass-lab -- delay-step --trace /tmp/delay-step.pccap
cargo run --bin phasecompass-lab -- source-failover --trace /tmp/failover.pccap
cargo run --bin phasecompass-lab -- sequence-wrap
cargo run --bin phasecompass-lab -- reorder --trace /tmp/reorder.pccap
cargo run --bin phasecompass-lab -- inspect /tmp/failover.pccap
cargo run --bin phasecompass-lab -- replay /tmp/failover.pccap
cargo run --bin phasecompass-lab -- verify-replay /tmp/reorder.pccap
```

`delay-step` injects a single path-delay spike and keeps the raw sample while the servo rejects it. `source-failover` lets the primary expire, advances the election epoch and reacquires using a backup with a different phase and rate. `sequence-wrap` covers overlapping 16-bit sequence values without using the sequence alone as identity.

### Source-confirmed election time

Primary and backup announces arrive over a congested loopback and can be delivered out of order, so every `Announce` frame carries the source-confirmed origin timestamp alongside the local arrival time. The elector keys all trust state off the origin timestamp:

- a report whose origin is older than the newest already-confirmed report is **late**: it is retained in the announce history and the capture for later explanation, but it never rolls `last_announce_ns`, the confirm counter or health backwards and never triggers a switch;
- a retransmitted sequence is a **duplicate** and is likewise retained without counting as a new confirm;
- a source with no effective report before `interval * timeout_multiplier` on its own origin timeline still times out, no matter how many late frames keep arriving;
- a source switch emits exactly one `ElectionDecision` with a fresh epoch.

`reorder` delivers the primary's newer report before its older one, then a duplicate, and finally lets the primary time out on source time so the backup takes over. The report prints the retained late/duplicate counts.

### Replay reproduction

Each capture stores the complete election input stream — every announce (late and duplicate included), every timeout tick and quarantine — plus a `CandidateSet` snapshot beside each decision recording which candidates were actually selectable. `verify-replay` re-drives that stream through a fresh elector with the same configuration and fails unless every decision, epoch and effective candidate set reproduces exactly. A capture without election records (for example a v1 migration) reports `reproduced=true` with zero checks because there is nothing election-specific to contradict.

## v1 stock capture and migration

The v1 format stores fixed-source timestamp samples. It intentionally has no election, decision or clock-evidence records. Generate a native v1 stock file and migrate it without changing the four raw timestamps:

```bash
cargo run --bin phasecompass-lab -- make-v1 fixtures/v1-primary.pccap
cargo run --bin phasecompass-lab -- migrate-v1 fixtures/v1-primary.pccap /tmp/v2.pccap 0102030405060708 1
cargo run --bin phasecompass-lab -- replay /tmp/v2.pccap
```

The migration assigns the supplied source and election epoch. It does not infer those values from packet arrival order.

## Real loopback UDP

In one process, bind a non-privileged master port:

```bash
cargo run --bin phasecompass-udp -- master 127.0.0.1:43190
```

Then send a probe from another process:

```bash
cargo run --bin phasecompass-udp -- probe 127.0.0.1:43190
```

The exchange prints decoded request and response frames. It does not set the host clock, open a raw socket or contact an external service.

## Trace recovery

Each capture has a versioned file header and length-delimited CRC-protected records. `inspect` reports the last valid record boundary. The library recovery API truncates only a partial tail and never silently skips a checksum failure in a complete record.

