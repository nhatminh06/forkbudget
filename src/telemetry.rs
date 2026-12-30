//! Optional, bounded observations of a single owned job.
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

type Values = BTreeMap<String, u64>;
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn pressure(text: &str) -> Option<Values> {
    let mut values = Values::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let kind = fields.next()?;
        if !matches!(kind, "some" | "full") {
            return None;
        }
        for key in ["avg10", "avg60", "avg300", "total"] {
            let raw = fields.next()?.strip_prefix(key)?.strip_prefix('=')?;
            let (suffix, value) = if key == "total" {
                ("us", number(raw)?)
            } else {
                let (whole, fraction) = raw.split_once('.')?;
                if fraction.len() != 2 {
                    return None;
                }
                let basis_points = number(whole)?
                    .checked_mul(100)?
                    .checked_add(number(fraction)?)?;
                if basis_points > 10000 {
                    return None;
                }
                ("bp", basis_points)
            };
            if values
                .insert(format!("{kind}_{key}_{suffix}"), value)
                .is_some()
            {
                return None;
            }
        }
        if fields.next().is_some() {
            return None;
        }
    }
    values.contains_key("some_total_us").then_some(values)
}

fn device_io(text: &str) -> Option<Values> {
    let mut values = Values::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let device = fields.next()?;
        let (major, minor) = device.split_once(':')?;
        number(major)?;
        number(minor)?;
        for field in fields {
            let (key, raw) = field.split_once('=')?;
            if !matches!(
                key,
                "rbytes" | "wbytes" | "rios" | "wios" | "dbytes" | "dios"
            ) {
                continue;
            }
            if values
                .insert(format!("{device}.{key}"), number(raw)?)
                .is_some()
                || values.len() > 256
            {
                return None;
            }
        }
    }
    Some(values)
}

fn delta(before: &Values, after: &Values) -> Option<Values> {
    if before.keys().ne(after.keys()) {
        return None;
    }
    after
        .iter()
        .map(|(k, v)| Some((k.clone(), v.checked_sub(before[k])?)))
        .collect()
}

fn memory_stat(text: &str) -> Option<Values> {
    let mut values = crate::limits::parse_counters(text).ok()?;
    values.retain(|key, _| {
        matches!(
            key.as_str(),
            "anon" | "file" | "kernel" | "pagetables" | "slab" | "shmem"
        )
    });
    (!values.is_empty()).then_some(values)
}

fn proc_memory(path: &Path) -> io::Result<Values> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path.join("smaps_rollup"))?
        .take(16385)
        .read_to_string(&mut text)?;
    if text.len() > 16384 {
        return Err(io::Error::other("rollup too large"));
    }
    let mut values = Values::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if !matches!(
            key,
            "Rss" | "Pss" | "Shared_Clean" | "Shared_Dirty" | "Private_Clean" | "Private_Dirty"
        ) {
            continue;
        }
        let mut parts = rest.split_ascii_whitespace();
        let value = parts
            .next()
            .and_then(number)
            .ok_or_else(|| io::Error::other("invalid rollup"))?;
        if parts.next() != Some("kB")
            || parts.next().is_some()
            || values
                .insert(format!("{}_kib", key.to_ascii_lowercase()), value)
                .is_some()
        {
            return Err(io::Error::other("malformed rollup"));
        }
    }
    if values.len() != 6 {
        return Err(io::Error::other("partial rollup"));
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn psi_keeps_windows_separate_from_cumulative_time() {
        let text = "some avg10=1.25 avg60=0.08 avg300=0.00 total=31\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=9";
        let values = pressure(text).unwrap();
        assert_eq!(values["some_avg10_bp"], 125);
        assert_eq!(values["some_avg60_bp"], 8);
        assert_eq!(values["full_total_us"], 9);
        assert!(pressure("some avg10=NaN avg60=0.00 avg300=0.00 total=30").is_none());
        assert!(pressure("some avg10=0.00 avg60=0.00 total=1").is_none());
        assert!(pressure(&format!("{text}\n{text}")).is_none());
    }
    #[test]
    fn device_deltas_never_merge_disks_or_wrap() {
        let before = device_io("8:0 rbytes=4 wbytes=5\n8:1 rbytes=2").unwrap();
        let after = device_io("8:0 rbytes=9 wbytes=5\n8:1 rbytes=3").unwrap();
        let d = delta(&before, &after).unwrap();
        assert_eq!(d["8:0.rbytes"], 5);
        assert_eq!(d["8:1.rbytes"], 1);
        assert!(delta(&after, &before).is_none());
        assert!(device_io("8:0 rbytes=bad").is_none());
    }
    #[test]
    fn memory_fields_are_independent_and_missing_is_not_zero() {
        let values =
            memory_stat("anon 11\nfile 13\nkernel 7\npagetables 2\nslab 4\nother 1").unwrap();
        assert_eq!(values["kernel"], 7);
        assert_eq!(values["pagetables"], 2);
        assert!(!values.contains_key("other"));
        assert!(memory_stat("anon bad").is_none());
        assert!(!memory_stat("anon 0").unwrap().contains_key("file"));
    }
    #[test]
    fn disappearing_process_is_an_error() {
        let error = proc_memory(Path::new("/proc/0")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
    #[test]
    fn self_rollup_is_diagnostic_and_has_units() {
        let values = proc_memory(Path::new("/proc/self")).unwrap();
        assert!(values["rss_kib"] > 0);
        assert!(values.contains_key("private_dirty_kib"));
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    #[test]
    fn intervals_skip_missed_ticks_and_cap_retained_rows() {
        let mut timer = Timer::new(50);
        assert!(timer.due(0));
        assert!(!timer.due(49));
        assert!(timer.due(200));
        assert!(!timer.due(201));
        for n in 1..=50 {
            timer.due(200 + n * 50);
        }
        assert_eq!(timer.count, 40);
        assert_eq!(timer.dropped, 12);
    }
}
struct Timer {
    next: u128,
    interval: u128,
    count: usize,
    dropped: usize,
}
impl Timer {
    fn new(interval: u128) -> Self {
        Self {
            next: 0,
            interval,
            count: 0,
            dropped: 0,
        }
    }
    fn due(&mut self, millis: u128) -> bool {
        if millis < self.next {
            return false;
        }
        self.next = millis + self.interval;
        if self.count == 40 {
            self.dropped += 1;
            return false;
        }
        self.count += 1;
        true
    }
}

use crate::cgroup::OwnedRoot;
use crate::constrained::json_map;
use std::io::Write;
use std::time::Instant;

#[derive(Clone, Copy)]
pub struct Mode {
    interval: u128,
    proc: bool,
}
impl Mode {
    pub fn parse(value: &str) -> io::Result<Self> {
        let interval = match value {
            "final" => 0,
            "50" => 50,
            "100" | "proc100" => 100,
            "250" => 250,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "telemetry requires final, 50, 100, 250 or proc100",
                ));
            }
        };
        Ok(Self {
            interval,
            proc: value == "proc100",
        })
    }
}

const PRESSURE: [&str; 3] = ["cpu.pressure", "memory.pressure", "io.pressure"];
struct Snapshot {
    pressure: [Option<Values>; 3],
    io: Option<Values>,
}
impl Snapshot {
    fn read(group: &OwnedRoot) -> Self {
        Self {
            pressure: PRESSURE.map(|key| pressure(&group.resource_read(key).ok()?)),
            io: group
                .resource_read("io.stat")
                .ok()
                .and_then(|s| device_io(&s)),
        }
    }
}

pub struct Telemetry {
    mode: Mode,
    start: Instant,
    timer: Timer,
    before: Snapshot,
    after: Option<Snapshot>,
    final_memory: Option<Values>,
    samples: Vec<Values>,
    sampled_peak: Option<u64>,
}
impl Telemetry {
    pub fn start(mode: Mode, group: &OwnedRoot) -> Self {
        Self {
            mode,
            start: Instant::now(),
            timer: Timer::new(mode.interval),
            before: Snapshot::read(group),
            after: None,
            final_memory: None,
            samples: Vec::new(),
            sampled_peak: None,
        }
    }
    pub fn sample(&mut self, group: &OwnedRoot, pid: i32) {
        let elapsed = self.start.elapsed();
        if self.mode.interval == 0 || !self.timer.due(elapsed.as_millis()) {
            return;
        }
        let mut row = Values::new();
        row.insert("elapsed_us".into(), elapsed.as_micros() as u64);
        for (file, field) in [
            ("memory.current", "memory_bytes"),
            ("pids.current", "tasks"),
            ("memory.swap.current", "swap_bytes"),
        ] {
            if let Some(value) = group
                .resource_read(file)
                .ok()
                .and_then(|s| number(s.trim()))
            {
                row.insert(field.into(), value);
                if file == "memory.current" {
                    self.sampled_peak = Some(self.sampled_peak.unwrap_or(0).max(value));
                }
            }
        }
        if let Some(cpu) = group
            .resource_read("cpu.stat")
            .ok()
            .and_then(|s| crate::limits::parse_counters(&s).ok())
            && let Some(usage) = cpu.get("usage_usec")
        {
            row.insert("cpu_usage_us".into(), *usage);
        }
        if let Some(memory) = group
            .resource_read("memory.stat")
            .ok()
            .and_then(|s| memory_stat(&s))
        {
            row.extend(memory);
        }
        if self.mode.proc {
            // The caller holds the unreaped direct-child lease throughout this read.
            match proc_memory(&Path::new("/proc").join(pid.to_string())) {
                Ok(memory) => row.extend(memory),
                Err(err) => {
                    row.insert("proc_unavailable".into(), 1);
                    if let Some(errno) = err.raw_os_error() {
                        row.insert("proc_errno".into(), errno as u64);
                    }
                }
            }
        }
        self.samples.push(row);
    }
    pub fn finish(&mut self, group: &OwnedRoot) {
        self.after = Some(Snapshot::read(group));
        self.final_memory = group
            .resource_read("memory.stat")
            .ok()
            .and_then(|s| memory_stat(&s));
    }
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        fn optional(out: &mut impl Write, values: Option<&Values>) -> io::Result<()> {
            match values {
                Some(v) => json_map(out, v),
                None => write!(out, "null"),
            }
        }
        let after = self
            .after
            .as_ref()
            .ok_or_else(|| io::Error::other("missing final telemetry"))?;
        write!(
            out,
            "{{\"interval_ms\":{},\"proc_rollup\":{},\"dropped\":{},\"sampled_memory_peak_bytes\":{},\"memory_stat_bytes\":",
            self.mode.interval,
            self.mode.proc,
            self.timer.dropped,
            crate::constrained::number(self.sampled_peak)
        )?;
        optional(out, self.final_memory.as_ref())?;
        write!(out, ",\"samples\":[")?;
        for (i, row) in self.samples.iter().enumerate() {
            if i > 0 {
                write!(out, ",")?;
            }
            json_map(out, row)?;
        }
        write!(out, "],\"pressure\":{{")?;
        for (i, name) in PRESSURE.iter().enumerate() {
            if i > 0 {
                write!(out, ",")?;
            }
            let before = self.before.pressure[i].as_ref();
            let final_values = after.pressure[i].as_ref();
            write!(out, "\"{name}\":{{\"before\":")?;
            optional(out, before)?;
            write!(out, ",\"after\":")?;
            optional(out, final_values)?;
            write!(out, ",\"delta_us\":")?;
            let differences = before.zip(final_values).and_then(|(a, b)| {
                let mut totals = Values::new();
                for (key, value) in b.iter().filter(|(k, _)| k.ends_with("_total_us")) {
                    totals.insert(key.clone(), value.checked_sub(*a.get(key)?)?);
                }
                Some(totals)
            });
            optional(out, differences.as_ref())?;
            write!(out, "}}")?;
        }
        write!(out, "}},\"io_before\":")?;
        optional(out, self.before.io.as_ref())?;
        write!(out, ",\"io_after\":")?;
        optional(out, after.io.as_ref())?;
        write!(out, ",\"io_delta\":")?;
        optional(
            out,
            self.before
                .io
                .as_ref()
                .zip(after.io.as_ref())
                .and_then(|(a, b)| delta(a, b))
                .as_ref(),
        )?;
        write!(out, "}}")
    }
}
