use crate::cgroup::OwnedRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

pub const MIB: u64 = 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub quota: u64,
    pub period: u64,
    pub memory: u64,
    pub high: Option<u64>,
    pub pids: u64,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn decimal(value: &str) -> io::Result<u64> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("expected unsigned decimal integer, no units"));
    }
    value.parse().map_err(|_| invalid("integer overflow"))
}
impl Limits {
    pub fn parse(cpu: &str, memory: &str, high: Option<&str>, pids: &str) -> io::Result<Self> {
        let (q, p) = cpu
            .split_once('/')
            .ok_or_else(|| invalid("CPU must be quota_us/period_us"))?;
        let quota = decimal(q)?;
        let period = decimal(p)?;
        let memory = decimal(memory)?;
        let pids = decimal(pids)?;
        let high = high.map(decimal).transpose()?;
        if !(1000..=1_000_000).contains(&period) || quota < 1000 || quota > period {
            return Err(invalid(
                "CPU period 1000..1000000 us, quota 1000..period (at most one CPU)",
            ));
        }
        if !(16 * MIB..=128 * MIB).contains(&memory) {
            return Err(invalid("job memory.max must be 16..128 MiB in bytes"));
        }
        if high.is_some_and(|h| h == 0 || h > memory) {
            return Err(invalid(
                "memory.high must be positive and no larger than memory.max",
            ));
        }
        if !(1..=16).contains(&pids) {
            return Err(invalid("pids.max must be 1..16 tasks"));
        }
        Ok(Self {
            quota,
            period,
            memory,
            high,
            pids,
        })
    }
    pub fn aggregate() -> Self {
        Self {
            quota: 100000,
            period: 100000,
            memory: 256 * MIB,
            high: None,
            pids: 32,
        }
    }
    pub fn require_controllers(&self, available: &BTreeSet<String>) -> io::Result<()> {
        if ["cpu", "memory", "pids"]
            .iter()
            .all(|c| available.contains(*c))
        {
            Ok(())
        } else {
            Err(invalid("cpu, memory and pids controllers all required"))
        }
    }
    pub fn verify(
        &self,
        cpu: &str,
        memory: &str,
        high: &str,
        swap: &str,
        pids: &str,
    ) -> io::Result<()> {
        let cpu: Vec<_> = cpu.split_ascii_whitespace().collect();
        if cpu.len() != 2
            || decimal(cpu[0])? != self.quota
            || decimal(cpu[1])? != self.period
            || decimal(memory.trim())? != self.memory
            || decimal(swap.trim())? != 0
            || decimal(pids.trim())? != self.pids
        {
            return Err(invalid("resource readback mismatch; workload not admitted"));
        }
        if match self.high {
            Some(h) => decimal(high.trim())? != h,
            None => high.trim() != "max",
        } {
            return Err(invalid("memory.high readback mismatch"));
        }
        Ok(())
    }
    pub fn apply(&self, group: &OwnedRoot) -> io::Result<()> {
        self.require_controllers(&group.controllers()?)?;
        // Configure a verified no-swap policy before memory fixtures may execute.
        group.resource_write("memory.swap.max", "0")?;
        group.resource_write("memory.max", &self.memory.to_string())?;
        group.resource_write(
            "memory.high",
            &self.high.map_or_else(|| "max".into(), |v| v.to_string()),
        )?;
        group.resource_write("pids.max", &self.pids.to_string())?;
        group.resource_write("cpu.max", &format!("{} {}", self.quota, self.period))?;
        self.verify_group(group)
    }
    pub fn verify_group(&self, group: &OwnedRoot) -> io::Result<()> {
        self.verify(
            &group.resource_read("cpu.max")?,
            &group.resource_read("memory.max")?,
            &group.resource_read("memory.high")?,
            &group.resource_read("memory.swap.max")?,
            &group.resource_read("pids.max")?,
        )
    }
}

pub fn parse_counters(text: &str) -> io::Result<BTreeMap<String, u64>> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        if f.len() != 2
            || !f[0]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(invalid("malformed event counter"));
        }
        if map.insert(f[0].into(), decimal(f[1])?).is_some() {
            return Err(invalid("duplicate event counter"));
        }
    }
    Ok(map)
}
#[derive(Debug, Clone)]
pub struct Counters {
    pub cpu: BTreeMap<String, u64>,
    pub memory: BTreeMap<String, u64>,
    pub pids: BTreeMap<String, u64>,
}
impl Counters {
    pub fn parse(cpu: &str, memory: &str, pids: &str) -> io::Result<Self> {
        let result = Self {
            cpu: parse_counters(cpu)?,
            memory: parse_counters(memory)?,
            pids: parse_counters(pids)?,
        };
        if !result.cpu.contains_key("usage_usec")
            || !result.cpu.contains_key("nr_throttled")
            || !["max", "oom", "oom_kill"]
                .iter()
                .all(|k| result.memory.contains_key(*k))
            || !result.pids.contains_key("max")
        {
            return Err(invalid("required resource event counters missing"));
        }
        Ok(result)
    }
    pub fn read(group: &OwnedRoot) -> io::Result<Self> {
        Self::parse(
            &group.resource_read("cpu.stat")?,
            &group.resource_read("memory.events")?,
            &group.resource_read("pids.events")?,
        )
    }
    pub fn delta(&self, baseline: &Self) -> io::Result<Self> {
        fn diff(
            final_values: &BTreeMap<String, u64>,
            before: &BTreeMap<String, u64>,
        ) -> io::Result<BTreeMap<String, u64>> {
            if final_values.keys().ne(before.keys()) {
                return Err(invalid("event counter schema changed"));
            }
            final_values
                .iter()
                .map(|(k, v)| {
                    Ok((
                        k.clone(),
                        v.checked_sub(before[k])
                            .ok_or_else(|| invalid("event counter decreased"))?,
                    ))
                })
                .collect()
        }
        Ok(Self {
            cpu: diff(&self.cpu, &baseline.cpu)?,
            memory: diff(&self.memory, &baseline.memory)?,
            pids: diff(&self.pids, &baseline.pids)?,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn valid() -> Limits {
        Limits::parse("50000/100000", "67108864", None, "16").unwrap()
    }
    #[test]
    fn valid_cpu_memory_and_pid_configuration() {
        let l = valid();
        assert_eq!(l.quota, 50000);
        assert_eq!(l.period, 100000);
        assert_eq!(l.memory, 64 * 1024 * 1024);
        assert_eq!(l.pids, 16);
        assert_eq!(l.high, None);
    }
    #[test]
    fn cpu_invalid_period_quota_and_overflow() {
        for v in [
            "0/100000",
            "500/100000",
            "1000/999",
            "100001/100000",
            "1.5/100000",
            "max/100000",
            "9999999999999999999999/100000",
            "50000/100000/1",
        ] {
            assert!(Limits::parse(v, "67108864", None, "16").is_err(), "{v}");
        }
    }
    #[test]
    fn memory_invalid_units_bounds_and_high() {
        for v in [
            "0",
            "128MiB",
            "-1",
            "18446744073709551616",
            "16777215",
            "134217729",
        ] {
            assert!(Limits::parse("50000/100000", v, None, "16").is_err(), "{v}");
        }
        assert!(Limits::parse("50000/100000", "67108864", Some("67108865"), "16").is_err());
        assert!(Limits::parse("50000/100000", "67108864", Some("0"), "16").is_err());
        assert_eq!(
            Limits::parse("50000/100000", "67108864", Some("33554432"), "16")
                .unwrap()
                .high,
            Some(33554432)
        );
    }
    #[test]
    fn pid_limits_are_small_positive_task_counts() {
        for v in ["0", "17", "-1", "max", "1GiB", "18446744073709551616"] {
            assert!(Limits::parse("50000/100000", "67108864", None, v).is_err());
        }
    }
    #[test]
    fn missing_required_controller_prevents_admission() {
        let l = valid();
        assert!(
            l.require_controllers(&["cpu", "memory"].map(str::to_owned).into_iter().collect())
                .is_err()
        );
        assert!(
            l.require_controllers(
                &["cpu", "memory", "pids"]
                    .map(str::to_owned)
                    .into_iter()
                    .collect()
            )
            .is_ok()
        );
    }
    #[test]
    fn normalized_readback_rejects_mismatch() {
        let l = valid();
        assert!(
            l.verify(" 50000 100000\n", "67108864\n", "max\n", "0\n", "16\n")
                .is_ok()
        );
        assert!(
            l.verify("max 100000", "67108864", "max", "0", "16")
                .is_err()
        );
        assert!(
            l.verify("50000 100000", "134217728", "max", "0", "16")
                .is_err()
        );
        assert!(
            l.verify("50000 100000", "67108864", "max", "1", "16")
                .is_err()
        );
    }
    #[test]
    fn counter_deltas_distinguish_oom_max_and_pid() {
        let a = Counters::parse(
            "usage_usec 10\nnr_throttled 2\n",
            "max 5\noom 0\noom_kill 0\n",
            "max 3\n",
        )
        .unwrap();
        let b = Counters::parse(
            "usage_usec 30\nnr_throttled 4\n",
            "max 8\noom 0\noom_kill 0\n",
            "max 4\n",
        )
        .unwrap();
        let d = b.delta(&a).unwrap();
        assert_eq!(d.cpu["nr_throttled"], 2);
        assert_eq!(d.memory["max"], 3);
        assert_eq!(d.memory["oom_kill"], 0);
        assert_eq!(d.pids["max"], 1);
        assert!(a.delta(&b).is_err());
    }
    #[test]
    fn malformed_duplicate_or_missing_counter_is_an_error() {
        for s in ["x bad", "x 1\nx 2", "missing"] {
            assert!(parse_counters(s).is_err());
        }
        assert!(Counters::parse("usage_usec 1", "max 0", "max 0").is_err());
    }
}

#[cfg(test)]
mod kernel_key_regression {
    #[test]
    fn cpu_stat_supports_dotted_core_scheduling_key() {
        let values =
            super::parse_counters("usage_usec 10\nnr_throttled 0\ncore_sched.force_idle_usec 0\n")
                .unwrap();
        assert_eq!(values["core_sched.force_idle_usec"], 0);
    }
}
