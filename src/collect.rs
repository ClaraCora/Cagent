//! Linux-only metric collection, read directly from /proc and statvfs.
//! sysinfo is not used: it misreports memory and disk for this purpose.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

use serde::Serialize;

/// Interfaces that carry neither this machine's traffic nor its identity:
/// loopback, container and VM networks, and tunnels whose bytes reach the wire
/// a second time inside their carrier.
///
/// `tailscale` belongs to the tunnel group for the same reason `wg` does: it is
/// WireGuard under another name, on an interface not called `wg0`.
///
/// Automatic byte accounting also consults the kernel topology. These names
/// remain useful on hosts that restrict access to sysfs.
const SKIP_IFACES: &[&str] = &[
    "lo",
    "docker",
    "veth",
    "br-",
    "virbr",
    "tap",
    "tun",
    "wg",
    "tailscale",
    "cni",
    "flannel",
    "podman",
    "fwbr",
    "fwpr",
    "kube",
    "cali",
    "nerdctl",
    "zt",
];

/// Pseudo/virtual filesystems that must not count toward disk totals.
const SKIP_FSTYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "binfmt_misc",
    "autofs",
    "squashfs",
    "ramfs",
    "efivarfs",
    "nsfs",
    "overlay",
    "fuse",
    "rpc_pipefs",
    // Remote storage. `//server/share` passes the device check that excludes
    // `server:/export`, so only the type list keeps a NAS out of this machine's
    // capacity. Each spelling needs its own entry: the flavour rule below
    // matches on a dot, so "nfs" does not cover "nfs4".
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "ceph",
    "glusterfs",
    "9p",
];

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub virt: String,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub mem_total: u64,
    pub swap_total: u64,
    pub disk_total: u64,
    pub agent_version: String,
    /// The host's own addresses. The hub sees only the family the agent
    /// connected over, which on a dual-stack host is usually v6.
    pub ipv4: String,
    pub ipv6: String,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    /// Identifies this boot. It changes on reboot, which is how the hub knows
    /// the kernel's byte counters restarted at zero.
    pub boot_id: String,
    pub uptime: u64,
    pub cpu: f32,
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    /// Kernel lifetime byte counters. The hub accumulates these; the agent
    /// stores nothing and does not attempt to survive a reboot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_rx_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_tx_total: Option<u64>,
    /// The last successful disk sample remains visible while a mount is
    /// temporarily unavailable. The flags let the hub suppress recovery
    /// notifications for a partial or stale sample.
    pub disk_sample_age: Option<u64>,
    pub disk_sample_complete: bool,
    pub disk_failed_mounts: u32,
    pub net_rx: u64,
    pub net_tx: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct DiskMeasure {
    total: u64,
    used: u64,
    failed_mounts: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct DiskSnapshot {
    total: u64,
    used: u64,
    age_secs: Option<u64>,
    complete: bool,
    failed_mounts: u32,
}

#[derive(Default)]
struct DiskStatus {
    complete: bool,
    last_good: Option<(Instant, (u64, u64))>,
    failed_mounts: u32,
}

impl DiskStatus {
    fn record(&mut self, measured: Option<DiskMeasure>, now: Instant) {
        self.complete = false;
        self.failed_mounts = measured.map_or(0, |m| m.failed_mounts);
        if let Some(m) = measured.filter(|m| m.failed_mounts == 0) {
            self.last_good = Some((now, (m.total, m.used)));
            self.complete = m.total > 0;
        }
    }
}

type DiskReading = std::sync::Arc<std::sync::Mutex<DiskStatus>>;
struct DiskSampler {
    reading: DiskReading,
    _stop: std::sync::mpsc::Sender<()>,
}
impl Default for DiskSampler {
    fn default() -> Self {
        let mut mounts = MountTable::default();
        Self::start(move || mounts.paths("/proc/self/mounts").ok().map(disk_usage))
    }
}
impl DiskSampler {
    fn start(mut sample: impl FnMut() -> Option<DiskMeasure> + Send + 'static) -> Self {
        let reading = std::sync::Arc::new(std::sync::Mutex::new(DiskStatus::default()));
        let (stop, receiver) = std::sync::mpsc::channel();
        let cache = reading.clone();
        let worker = std::thread::Builder::new().name("disk-sample".into()).spawn(move || loop {
            let measured = sample();
            let now = Instant::now();
            {
                let mut status = cache.lock().unwrap_or_else(|e| e.into_inner());
                status.record(measured, now);
            }
            if !matches!(
                receiver.recv_timeout(std::time::Duration::from_secs(5)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                break;
            }
        });
        if let Err(error) = worker {
            eprintln!("disk sampling unavailable: {error}");
        }
        Self { reading, _stop: stop }
    }
    fn latest(&self) -> DiskSnapshot {
        let status = self.reading.lock().unwrap_or_else(|e| e.into_inner());
        let Some((sampled, (total, used))) = status.last_good else {
            return DiskSnapshot { failed_mounts: status.failed_mounts, ..DiskSnapshot::default() };
        };
        DiskSnapshot {
            total,
            used,
            age_secs: Some(sampled.elapsed().as_secs()),
            complete: status.complete && sampled.elapsed().as_secs() <= 120,
            failed_mounts: status.failed_mounts,
        }
    }
    #[cfg(test)]
    fn wait_for_first(&self) {
        for _ in 0..100 {
            if self.latest().total > 0 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

#[derive(Default)]
pub struct Collector {
    disk: DiskSampler,
    boot_id: Option<String>,
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(Instant, u64, u64)>,
    net_scope: NetScope,
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn facts(&mut self) -> Facts {
        let (v4, v6) = addresses();
        let mem = meminfo();
        let (cpu_name, cpu_cores) = cpuinfo();
        let disk = self.disk.latest();
        Facts {
            hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "unknown".into()),
            os: os_pretty_name(),
            kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into()),
            arch: std::env::consts::ARCH.into(),
            virt: virtualization(),
            cpu_name,
            cpu_cores,
            mem_total: mem.total,
            swap_total: mem.swap_total,
            disk_total: disk.total,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            ipv4: v4,
            ipv6: v6,
        }
    }

    pub fn collect(&mut self) -> Metrics {
        let mem = meminfo();
        let (mem_total, mem_used) = mem_used(&mem);
        let (swap_total, swap_used) = swap_used(&mem);
        let disk = self.disk.latest();
        let mut boot = self.boot_id(|| read_trim("/proc/sys/kernel/random/boot_id"));
        let net = fs::read_to_string("/proc/net/dev").ok();
        let (include, exclude) = accounting_config();
        let sample = net.as_deref().and_then(|s| parse_net_dev_with(s, include, exclude, Path::new(SYS_NET)));
        let totals = self.net_scope.observe(sample);
        if let Some(scope) = self.net_scope.active {
            use std::fmt::Write;
            let _ = write!(boot, ":if:{scope:x}");
        }
        let (rx, tx) = self.net_rate(totals, Instant::now());
        let (tcp, udp) = conn_counts();

        Metrics {
            boot_id: boot,
            uptime: uptime(),
            cpu: self.cpu_percent(),
            load: loadavg(),
            mem_total,
            mem_used,
            swap_total,
            swap_used,
            disk_total: disk.total,
            disk_used: disk.used,
            disk_sample_age: disk.age_secs,
            disk_sample_complete: disk.complete,
            disk_failed_mounts: disk.failed_mounts,
            net_rx_total: totals.map(|(rx, _)| rx),
            net_tx_total: totals.map(|(_, tx)| tx),
            net_rx: rx,
            net_tx: tx,
            tcp,
            udp,
            procs: proc_count(),
        }
    }

    // A process cannot survive a host reboot. Cache only a successful read so
    // a transiently missing procfs file is retried at the next report.
    fn boot_id(&mut self, read: impl FnOnce() -> Option<String>) -> String {
        if let Some(value) = &self.boot_id {
            return value.clone();
        }
        let raw = read().unwrap_or_default();
        let cacheable = !raw.is_empty();
        let value = accounting_boot_id(raw);
        if cacheable {
            self.boot_id = Some(value.clone());
        }
        value
    }

    /// CPU busy share since the previous call. The first call has no baseline
    /// and reports 0 rather than a since-boot average.
    fn cpu_percent(&mut self) -> f32 {
        let Some(now) = cpu_jiffies() else {
            return 0.0;
        };
        let pct = self.prev_cpu.map_or(0.0, |prev| busy_percent(prev, now));
        self.prev_cpu = Some(now);
        pct
    }

    fn net_rate(&mut self, totals: Option<(u64, u64)>, now: Instant) -> (u64, u64) {
        let Some((rx, tx)) = totals else {
            self.prev_net = None;
            return (0, 0);
        };
        let rate = match self.prev_net {
            Some((t, prx, ptx)) => {
                let secs = now.saturating_duration_since(t).as_secs_f64();
                if secs <= 0.0 {
                    (0, 0)
                } else {
                    // A counter that moved backwards means a reboot or a wrap:
                    // report no rate rather than a spurious spike.
                    (
                        (rx.saturating_sub(prx) as f64 / secs) as u64,
                        (tx.saturating_sub(ptx) as f64 / secs) as u64,
                    )
                }
            }
            None => (0, 0),
        };
        self.prev_net = Some((now, rx, tx));
        rate
    }
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

#[derive(Default)]
struct MemInfo {
    total: u64,
    free: u64,
    available: Option<u64>,
    buffers: u64,
    cached: u64,
    swap_total: u64,
    swap_free: u64,
}

fn meminfo() -> MemInfo {
    parse_meminfo(&fs::read_to_string("/proc/meminfo").unwrap_or_default())
}

fn parse_meminfo(text: &str) -> MemInfo {
    let mut m = MemInfo::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        let bytes = || rest.split_whitespace().next()?.parse::<u64>().ok()?.checked_mul(1024);
        let slot = match key {
            "MemTotal" => &mut m.total,
            "MemFree" => &mut m.free,
            "MemAvailable" => {
                if let Some(value) = bytes() {
                    m.available = Some(value);
                }
                continue;
            }
            "Buffers" => &mut m.buffers,
            "Cached" => &mut m.cached,
            "SwapTotal" => &mut m.swap_total,
            "SwapFree" => &mut m.swap_free,
            _ => continue,
        };
        if let Some(value) = bytes() {
            *slot = value;
        }
    }
    m
}

/// Matches free(1). Only older kernels with no MemAvailable field get the
/// fallback. Zero is a valid reading on a host under pressure.
fn mem_used(m: &MemInfo) -> (u64, u64) {
    let available = m.available.unwrap_or_else(|| m.free.saturating_add(m.buffers).saturating_add(m.cached));
    (m.total, m.total.saturating_sub(available))
}

/// SwapCached still occupies device blocks, so it is included in used swap.
fn swap_used(m: &MemInfo) -> (u64, u64) {
    (m.swap_total, m.swap_total.saturating_sub(m.swap_free))
}

/// Busy share between two `(total, idle)` jiffy readings.
///
/// Split out of [`Collector::cpu_percent`] so the arithmetic can be asserted
/// directly rather than only against a live machine.
fn busy_percent(prev: (u64, u64), now: (u64, u64)) -> f32 {
    let ((pt, pi), (total, idle)) = (prev, now);
    if total <= pt {
        return 0.0;
    }
    let dt = (total - pt) as f32;
    let di = idle.saturating_sub(pi) as f32;
    ((dt - di) / dt * 100.0).clamp(0.0, 100.0)
}

fn cpu_jiffies() -> Option<(u64, u64)> {
    // Only the aggregate row is used. The rest grows with CPU and IRQ count.
    let mut reader = BufReader::with_capacity(256, fs::File::open("/proc/stat").ok()?);
    let mut line = String::with_capacity(128);
    reader.read_line(&mut line).ok()?;
    parse_cpu_jiffies(&line)
}

fn parse_cpu_jiffies(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().next()?.strip_prefix("cpu ")?;
    let mut values = line.split_whitespace().filter_map(|f| f.parse::<u64>().ok());
    let user = values.next()?;
    let nice = values.next()?;
    let system = values.next()?;
    // Idle includes iowait. The next three fields are irq, softirq and steal.
    // Guest time is already included in user and nice.
    let idle = values.next()? + values.next()?;
    Some((user + nice + system + idle + values.take(3).sum::<u64>(), idle))
}

fn loadavg() -> [f32; 3] {
    let text = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut it = text.split_whitespace();
    let mut next = || it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    [next(), next(), next()]
}

fn uptime() -> u64 {
    #[cfg(target_os = "linux")]
    {
        // The first /proc/uptime column uses the boot clock, including suspend.
        // Reading that file also asks the kernel to sum idle time over every CPU.
        let mut value = std::mem::MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: on success clock_gettime initializes the supplied timespec.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, value.as_mut_ptr()) } == 0 {
            return unsafe { value.assume_init() }.tv_sec.max(0) as u64;
        }
    }
    proc_uptime()
}

fn proc_uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}

/// The first real address of each family the kernel reports. On a VPS these
/// are the public ones; behind NAT the v4 is private, which is what the machine
/// actually holds -- no external service is consulted.
///
/// Filtered by [`SKIP_IFACES`] alone, so a docker bridge cannot pass for the
/// machine's address. [`is_stacked`] is not applied here: it answers whether
/// bytes were already counted lower down, and a bridge holding the host address
/// is both stacked and this machine.
fn addresses() -> (String, String) {
    let (mut v4, mut v6) = (String::new(), String::new());
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        if skip_iface(&iface.name) || iface.is_link_local() || !iface.is_oper_up() {
            continue;
        }
        match iface.ip() {
            std::net::IpAddr::V4(ip) if v4.is_empty() => v4 = ip.to_string(),
            std::net::IpAddr::V6(ip) if v6.is_empty() => v6 = ip.to_string(),
            _ => {}
        }
    }
    (v4, v6)
}

/// The Hub keys its last raw counters by boot ID. Include the actual set of
/// interfaces in that identity so hotplug and Agent restarts cannot turn an
/// interface's pre-existing lifetime bytes into a positive billing delta.
#[derive(Default)]
struct NetScope {
    active: Option<u64>,
    previous: Option<u64>,
}

impl NetScope {
    fn observe(&mut self, sample: Option<(u64, (u64, u64))>) -> Option<(u64, u64)> {
        let scope = sample.map(|(scope, _)| scope);
        let previous = std::mem::replace(&mut self.previous, scope);
        let (scope, totals) = sample?;
        // Omit transitional and incomplete frames. Two matching reads also
        // permit a permanent topology change to resume without intervention.
        if self.active.is_some() && previous != Some(scope) {
            return None;
        }
        self.active = Some(scope);
        Some(totals)
    }
}

fn parse_net_dev_with(text: &str, include: &str, exclude: &str, sys: &Path) -> Option<(u64, (u64, u64))> {
    let mut rx = 0u64;
    let mut tx = 0u64;
    let mut names = Vec::new();
    for line in text.lines().skip(2).filter(|l| !l.trim().is_empty()) {
        let (name, rest) = line.split_once(':')?;
        let name = name.trim();
        if !interface_selected(name, include, exclude, sys) {
            continue;
        }
        names.push(name);
        let mut columns = rest.split_whitespace();
        rx = rx.checked_add(columns.next()?.parse::<u64>().ok()?)?;
        tx = tx.checked_add(columns.nth(7)?.parse::<u64>().ok()?)?;
    }
    names.sort_unstable();
    if names.is_empty() || names.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    // An explicitly named interface is required even on the very first read.
    if include.split(',').map(str::trim).any(|n| {
        !n.is_empty()
            && !n.ends_with('*')
            && interface_selected(n, include, exclude, sys)
            && !names.contains(&n)
    }) {
        return None;
    }
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    names.hash(&mut hasher);
    Some((hasher.finish(), (rx, tx)))
}

fn accounting_config() -> &'static (String, String) {
    static CONFIG: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    CONFIG.get_or_init(|| {
        (
            std::env::var("MONITOR_NET_INCLUDE").unwrap_or_default(),
            std::env::var("MONITOR_NET_EXCLUDE").unwrap_or_default(),
        )
    })
}
fn interface_selected(name: &str, include: &str, exclude: &str, sys: &Path) -> bool {
    let matches = |list: &str| {
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|s| s.strip_suffix('*').map_or(name == s, |prefix| name.starts_with(prefix)))
    };
    if matches(exclude) {
        return false;
    }
    if !include.trim().is_empty() {
        matches(include)
    } else {
        !skip_iface(name) && !is_stacked(name) && !counted_on_carrier(sys, name)
    }
}
pub fn active_interfaces() -> Vec<String> {
    let (include, exclude) = accounting_config();
    fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(n, _)| n.trim()))
        .filter(|n| interface_selected(n, include, exclude, Path::new(SYS_NET)))
        .map(str::to_owned)
        .collect()
}
fn accounting_boot_id(boot: String) -> String {
    let (include, exclude) = accounting_config();
    if include.is_empty() && exclude.is_empty() {
        return boot;
    }
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    (include, exclude).hash(&mut hash);
    format!("{boot}:net:{:x}", hash.finish())
}

fn skip_iface(name: &str) -> bool {
    SKIP_IFACES.iter().any(|p| name.starts_with(p))
}

/// Stacked on top of another interface: bonds, bridges, VLAN children. The
/// kernel books one packet on both, so counting these would double the traffic
/// the hub bills.
///
/// A traffic rule only. These interfaces are where a host's own address most
/// often sits -- `vmbr0` on Proxmox, `bond0` where two ports form one link --
/// and whether bytes were already counted says nothing about address
/// ownership.
fn is_stacked(name: &str) -> bool {
    name.contains('.') || ["bond", "br", "vlan", "vmbr"].iter().any(|p| name.starts_with(p))
}

const SYS_NET: &str = "/sys/class/net";

/// Count a carrier in this namespace once, regardless of what its upper
/// interfaces are named. A lone container veth/macvlan has neither a visible
/// lower link nor a bridge-port entry; lack of a hardware device alone is
/// not evidence that another interface counted its bytes.
fn counted_on_carrier(sys: &Path, name: &str) -> bool {
    let dev = sys.join(name);
    let uevent = fs::read_to_string(dev.join("uevent")).unwrap_or_default();
    let devtype = uevent.lines().find_map(|line| line.strip_prefix("DEVTYPE="));
    if matches!(devtype, Some("bridge" | "bond"))
        || fs::read_dir(&dev).is_ok_and(|mut entries| {
            entries.any(|e| e.is_ok_and(|e| e.file_name().as_encoded_bytes().starts_with(b"lower_")))
        })
    {
        return true;
    }
    if dev.join("device").exists() {
        return false; // A raw-IP hardware modem may share WireGuard's link type.
    }
    if dev.join("brport").exists() || matches!(devtype, Some("vxlan" | "geneve" | "wireguard")) {
        return true;
    }
    // ARPHRD_NONE, TUNNEL/TUNNEL6, SIT, IPGRE and IP6GRE (linux/if_arp.h).
    fs::read_to_string(dev.join("type"))
        .is_ok_and(|raw| matches!(raw.trim(), "65534" | "768" | "769" | "776" | "778" | "823"))
}

/// A pseudo filesystem, named outright or as a flavour of one such as
/// `fuse.lxcfs`. Matched against the field rather than by building `"{s}."` per
/// candidate, which would allocate a few hundred strings per second.
fn skip_fstype(fstype: &str) -> bool {
    SKIP_FSTYPES.iter().any(|s| fstype == *s || fstype.strip_prefix(s).is_some_and(|r| r.starts_with('.')))
}

/// poll(2) on an open /proc/self/mounts reports changes in this mount
/// namespace. Cache only the paths: statvfs still reads capacity every tick.
#[derive(Default)]
struct MountTable {
    paths: Vec<String>,
    watch: Option<(fs::File, Instant)>,
}

impl MountTable {
    fn paths(&mut self, path: &str) -> std::io::Result<&[String]> {
        #[cfg(target_os = "linux")]
        if let Some((file, opened)) = self.watch.as_ref() {
            // Periodically reopen as a backstop for restricted or emulated procfs.
            if opened.elapsed().as_secs() < 60 && mounts_unchanged(file) {
                return Ok(&self.paths);
            }
        }
        self.watch = None;
        // Open before reading: any change racing this read is already pending
        // on the new descriptor. A failed read retries on the next sample.
        let mut text = String::new();
        self.paths = fs::File::open(path).and_then(|mut file| {
            std::io::Read::read_to_string(&mut file, &mut text)?;
            #[cfg(target_os = "linux")]
            if rustix::fs::fstatfs(&file).is_ok_and(|fs| fs.f_type == rustix::fs::PROC_SUPER_MAGIC) {
                self.watch = Some((file, Instant::now()));
            }
            Ok(parse_mounts(&text))
        })?;
        Ok(&self.paths)
    }
}

#[cfg(target_os = "linux")]
fn mounts_unchanged(file: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let mut pollfd = libc::pollfd { fd: file.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
    // SAFETY: the descriptor and one-element array remain valid for this call.
    // POLLPRI | POLLERR signals a new mount table. Errors also force a fresh read.
    unsafe { libc::poll(&mut pollfd, 1, 0) == 0 }
}

fn mount_rows(text: &str) -> impl DoubleEndedIterator<Item = (&str, &str, &str)> {
    text.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        Some((fields.next()?, fields.next()?, fields.next()?))
    })
}

fn parse_mounts(text: &str) -> Vec<String> {
    // A path resolves to its last mount. Walking backwards visits that mount
    // first, including pseudo filesystems that cover an earlier real disk.
    let mut paths = HashSet::new();
    let mut visible = Vec::new();
    for (dev, mount, fstype) in mount_rows(text).rev() {
        if !paths.insert(mount) || skip_fstype(fstype) {
            continue;
        }
        if !dev.starts_with('/') && fstype != "zfs" && fstype != "btrfs" {
            continue;
        }
        // A mounted snapshot may precede the live dataset and report its own
        // space view. It must never become the representative for the pool.
        if fstype == "zfs" && dev.contains('@') {
            continue;
        }
        let device = if fstype == "zfs" { dev.split('/').next().unwrap_or(dev) } else { dev };
        visible.push((device, mount));
    }

    // Restore mount order so the first visible path of each device/pool wins.
    let mut devices = HashSet::new();
    visible
        .into_iter()
        .rev()
        .filter(|(dev, _)| devices.insert(*dev))
        .map(|(_, mount)| mount.replace("\\040", " "))
        .collect()
}

/// Mount points where a real filesystem sits beneath one this agent does not
/// count, so `statvfs` answers for the layer on top and the one below is absent
/// from the totals.
///
/// The `install.sh` unit sets `ProtectHome=yes`, which mounts a tmpfs over
/// /home. Where /home is its own filesystem, `df` on the host and the panel then
/// disagree by its entire size. Reported once at startup, since the discrepancy
/// is otherwise visible only in the totals themselves.
pub fn shadowed_mounts(text: &str) -> Vec<String> {
    let rows: Vec<_> = mount_rows(text).collect();
    rows.iter()
        .enumerate()
        .filter(|(i, (dev, mount, fstype))| {
            dev.starts_with('/')
                && !skip_fstype(fstype)
                && rows[i + 1..]
                    .iter()
                    .find(|(_, m, _)| m == mount)
                    .is_some_and(|(_, _, top)| skip_fstype(top))
        })
        .map(|(_, (_, mount, _))| mount.replace("\\040", " "))
        .collect()
}

/// `used = total - free`, exactly what df reports. `total - available` would
/// charge ext4's 5% root reserve to the user and show a fresh disk several
/// percent full.
///
/// Blocking, on the dedicated disk sampler. [`SKIP_FSTYPES`]
/// is what makes that safe: the mounts that hang in D state until a server
/// answers -- nfs, cifs, ceph, fuse -- never reach this call. Removing an entry
/// from that list would let a dead NAS freeze the agent, watchdog included.
fn disk_usage(mounts: &[String]) -> DiskMeasure {
    let mut total = 0u64;
    let mut used = 0u64;
    let mut failed_mounts = 0u32;
    for m in mounts {
        let Ok(s) = rustix::fs::statvfs(m.as_str()) else {
            failed_mounts = failed_mounts.saturating_add(1);
            continue;
        };
        let bs = if s.f_frsize > 0 { s.f_frsize } else { s.f_bsize };
        total = total.saturating_add(s.f_blocks.saturating_mul(bs));
        used = used.saturating_add(s.f_blocks.saturating_sub(s.f_bfree).saturating_mul(bs));
    }
    DiskMeasure { total, used, failed_mounts }
}

/// Socket counts from /proc/net/sockstat, a handful of short lines. Counting
/// lines in /proc/net/tcp would read the whole connection table once a second --
/// hundreds of kilobytes on a busy host, for a number the kernel already keeps.
/// TIME_WAIT sockets live in the v4 `tw` counter for both families, so they are
/// added once.
fn conn_counts() -> (u32, u32) {
    parse_sockstat(
        &fs::read_to_string("/proc/net/sockstat").unwrap_or_default(),
        &fs::read_to_string("/proc/net/sockstat6").unwrap_or_default(),
    )
}

fn parse_sockstat(v4: &str, v6: &str) -> (u32, u32) {
    let stat = |text: &str, prefix: &str, key: &str| {
        text.lines()
            .find_map(|line| {
                let mut fields = line.strip_prefix(prefix)?.split_whitespace();
                while let Some(word) = fields.next() {
                    if word == key {
                        return fields.next()?.parse::<u32>().ok();
                    }
                }
                None
            })
            .unwrap_or(0)
    };
    (
        stat(v4, "TCP:", "inuse") + stat(v4, "TCP:", "tw") + stat(v6, "TCP6:", "inuse"),
        stat(v4, "UDP:", "inuse") + stat(v6, "UDP6:", "inuse"),
    )
}

#[cfg(target_os = "linux")]
fn proc_count() -> u32 {
    count_pids(std::path::Path::new("/proc"))
}

#[cfg(target_os = "linux")]
fn count_pids(directory: &std::path::Path) -> u32 {
    use rustix::fs::RawDir;
    use std::mem::MaybeUninit;

    let Ok(file) = fs::File::open(directory) else { return 0 };
    // Count the visible top-level PIDs in this namespace. Each name borrows
    // from one batch of directory entries, including on high-process hosts.
    let mut buffer = [MaybeUninit::<u8>::uninit(); 8192];
    let mut entries = RawDir::new(file, &mut buffer);
    let mut count = 0;
    while let Some(entry) = entries.next() {
        match entry {
            Ok(entry) => count += u32::from(entry.file_name().to_bytes().iter().all(u8::is_ascii_digit)),
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => break,
        }
    }
    count
}

#[cfg(not(target_os = "linux"))]
fn proc_count() -> u32 {
    fs::read_dir("/proc")
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
                .count() as u32
        })
        .unwrap_or(0)
}

fn cpuinfo() -> (String, u32) {
    let text = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let name = text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            matches!(k.trim(), "model name" | "Model" | "cpu model").then(|| v.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into());
    let cores = text.lines().filter(|l| l.starts_with("processor")).count().max(1) as u32;
    (name, cores)
}

fn os_pretty_name() -> String {
    fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| Some(l.strip_prefix("PRETTY_NAME=")?.trim_matches('"').to_owned()))
        })
        .unwrap_or_else(|| "Linux".into())
}

fn virtualization() -> String {
    if fs::metadata("/proc/vz").is_ok() {
        return "openvz".into();
    }
    if fs::metadata("/proc/xen").is_ok() {
        return "xen".into();
    }
    if fs::metadata("/.dockerenv").is_ok() {
        return "docker".into();
    }
    if let Some(t) = read_trim("/sys/hypervisor/type") {
        return t.to_lowercase();
    }
    for path in ["/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor"] {
        let Some(v) = read_trim(path) else { continue };
        let l = v.to_lowercase();
        for k in ["kvm", "vmware", "virtualbox", "qemu", "hyper-v", "xen", "bochs", "amazon", "google"] {
            if l.contains(k) {
                return k.into();
            }
        }
    }
    if fs::read_to_string("/proc/cpuinfo").is_ok_and(|t| t.contains("hypervisor")) {
        "vm".into()
    } else {
        "none".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic procfs rows must not depend on the runner's own net devices.
    fn parse_net_dev(text: &str) -> Option<(u64, (u64, u64))> {
        parse_net_dev_with(text, "", "", Path::new("/dev/null"))
    }

    #[test]
    fn memory_matches_free_not_sysinfo() {
        // Real /proc/meminfo from a 3.8 GiB host holding 2.5 GiB of cache.
        let m = parse_meminfo(
            "MemTotal:        4008884 kB\nMemFree:          602756 kB\nMemAvailable:    2947484 kB\n\
             Buffers:          129100 kB\nCached:          2351560 kB\nSReclaimable:     154008 kB\n\
             Shmem:              2176 kB\nSwapTotal:       1048572 kB\nSwapFree:         987264 kB\n\
             SwapCached:        13280 kB\n",
        );
        let (total, used) = mem_used(&m);
        assert_eq!(total, 4008884 * 1024);
        assert_eq!(used, (4008884 - 2947484) * 1024, "must match the `free` used column");
        // Counting cache as used would report ~3.3 GiB here.
        assert!(used < (total - m.cached), "page cache must not count as used");

        // free's Swap used column is total - free. SwapCached is not
        // subtracted: those pages still occupy their blocks on the device.
        let (st, su) = swap_used(&m);
        assert_eq!(st, 1048572 * 1024);
        assert_eq!(su, (1048572 - 987264) * 1024, "must match the `free` swap used column");
    }

    #[test]
    fn memory_falls_back_when_memavailable_is_absent() {
        let m = parse_meminfo("MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 300 kB\n");
        assert_eq!(mem_used(&m), (1000 * 1024, 400 * 1024));
        assert_eq!(mem_used(&MemInfo::default()), (0, 0));
    }

    #[test]
    fn zero_available_memory_is_distinct_from_a_missing_estimate() {
        let m = parse_meminfo("Cached: 400 kB\nMemAvailable: 0 kB\nMemTotal: 1000 kB\n");
        assert_eq!(mem_used(&m), (1000 * 1024, 1000 * 1024));
    }

    #[test]
    fn boot_id_retries_after_failure_and_reuses_the_successful_accounting_id() {
        let mut c = Collector::new();
        assert_eq!(c.boot_id(|| None), accounting_boot_id(String::new()));
        let expected = accounting_boot_id("kernel-boot".into());
        assert_eq!(c.boot_id(|| Some("kernel-boot".into())), expected);
        assert_eq!(c.boot_id(|| panic!("boot_id is constant for the life of this process")), expected);
    }

    #[test]
    fn cpu_percent_needs_a_baseline_then_uses_deltas() {
        assert_eq!(parse_cpu_jiffies("cpu  40 0 35 925 0 0 0 0 0 0\n"), Some((1000, 925)));
        // The last two columns are guest and guest_nice, already counted in
        // user and nice: 80 busy jiffies, not 1080.
        assert_eq!(parse_cpu_jiffies("cpu  10 10 10 10 10 10 10 10 500 500\n"), Some((80, 20)));
        assert!(parse_cpu_jiffies("garbage").is_none());

        // 100 more jiffies since the baseline, 25 idle => 75% busy. Asserted
        // against the function the binary runs rather than a copy of the
        // formula, which would not catch busy and idle being swapped.
        assert_eq!(busy_percent((1000, 925), (1100, 950)), 75.0);
        assert_eq!(busy_percent((1000, 925), (1100, 1025)), 0.0, "a fully idle interval is 0% busy");
        // A counter that moved backwards indicates a reboot, not 100% busy.
        assert_eq!(busy_percent((1000, 925), (500, 400)), 0.0);
        // The first call has no baseline, so it reports 0.
        assert_eq!(Collector::new().cpu_percent(), 0.0);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn boot_clock_matches_the_proc_uptime_column() {
        let before = proc_uptime();
        let sampled = uptime();
        let after = proc_uptime();
        assert!(before > 0 && (before..=after).contains(&sampled));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn process_count_spans_batches_and_skips_nonnumeric_names() {
        use std::os::unix::ffi::OsStrExt;
        let root = std::env::temp_dir().join(format!("cagent-pids-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        for id in 1..=400 {
            fs::create_dir(root.join(id.to_string())).unwrap();
        }
        for name in [b"self".as_slice(), b"12x", b"x12", b"\xff"] {
            fs::create_dir(root.join(std::ffi::OsStr::from_bytes(name))).unwrap();
        }
        assert_eq!(count_pids(&root), 400);
        fs::remove_dir(root.join("400")).unwrap();
        assert_eq!(count_pids(&root), 399);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(count_pids(&root), 0);
    }

    #[test]
    fn socket_counts_come_from_sockstat_not_the_connection_table() {
        let v4 = "sockets: used 226\nTCP: inuse 78 orphan 1 tw 7 alloc 85 mem 119\nUDP: inuse 2 mem 150\n";
        let v6 = "TCP6: inuse 1\nUDP6: inuse 4\n";
        // Matches counting lines in /proc/net/tcp{,6}: TIME_WAIT sockets are
        // held in the v4 `tw` field for both families.
        assert_eq!(parse_sockstat(v4, v6), (86, 6));
        assert_eq!(parse_sockstat("", ""), (0, 0));
    }

    /// One byte on the wire, counted once. Every line but eth0 is that same
    /// byte booked a second time: bond, bridge and VLAN are stacked over it,
    /// and a tunnel's payload leaves inside a packet eth0 has already counted.
    ///
    /// `tailscale0` is listed because it is the same tunnel as `wg0` under a
    /// different name.
    #[test]
    fn net_counts_a_wire_byte_once_however_many_devices_book_it() {
        let dev = "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n\
                   eth0: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n\
                     lo: 9999 1 0 0 0 0 0 0 9999 2 0 0 0 0 0 0\n\
              docker0: 5555 1 0 0 0 0 0 0 5555 2 0 0 0 0 0 0\n\
            veth9a1b2c: 5555 1 0 0 0 0 0 0 5555 2 0 0 0 0 0 0\n\
                  wg0: 300 1 0 0 0 0 0 0 400 2 0 0 0 0 0 0\n\
           tailscale0: 300 1 0 0 0 0 0 0 400 2 0 0 0 0 0 0\n\
                 tun0: 300 1 0 0 0 0 0 0 400 2 0 0 0 0 0 0\n\
                 tap0: 300 1 0 0 0 0 0 0 400 2 0 0 0 0 0 0\n\
                bond0: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n\
                  br0: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n\
                vmbr0: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n\
             eth0.100: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n\
              vlan100: 1000 1 0 0 0 0 0 0 2000 2 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(dev).map(|(_, totals)| totals), Some((1000, 2000)));

        let incomplete = dev.replace("eth0: 1000", "eth0: invalid");
        assert_eq!(parse_net_dev(&incomplete), None, "a partial procfs row is not a zero sample");
        assert_eq!(parse_net_dev("Inter-|\n face |bytes\n"), None, "no interface is not zero traffic");
    }

    #[test]
    fn two_nics_disappear_and_return_without_billing_their_lifetime_twice() {
        let mut scope = NetScope::default();
        let read = |first: u64, second: Option<u64>| {
            let row = |name, n| format!("{name}: {n} 0 0 0 0 0 0 0 {n} 0 0 0 0 0 0 0\n");
            parse_net_dev(&format!(
                "header\nheader\n{}{}",
                row("eth0", first),
                second.map(|n| row("eth1", n)).unwrap_or_default()
            ))
        };
        let dual = read(3000, Some(9000));
        assert_eq!(scope.observe(dual), Some((12000, 12000)));
        let original = scope.active;
        assert_eq!(scope.observe(read(3010, None)), None);
        assert_eq!(scope.observe(read(3020, None)), Some((3020, 3020)));
        assert_ne!(scope.active, original);
        assert_eq!(scope.observe(read(3030, Some(9020))), None);
        assert_eq!(scope.observe(read(3040, Some(9020))), Some((12060, 12060)));
        assert_eq!(scope.active, original);
        assert_eq!(scope.observe(read(3050, Some(9030))), Some((12080, 12080)));
    }

    #[test]
    fn failed_mount_table_invalidates_recent_capacity_until_success() {
        let mut status = DiskStatus::default();
        let now = Instant::now();
        status.record(Some(DiskMeasure { total: 20, used: 5, failed_mounts: 0 }), now);
        status.record(None, now);
        assert!(!status.complete);
        assert_eq!(status.last_good, Some((now, (20, 5))));
        status.record(Some(DiskMeasure::default()), now);
        assert!(!status.complete);
        assert_eq!(status.last_good, Some((now, (0, 0))));
        status.record(Some(DiskMeasure { total: 30, used: 10, failed_mounts: 0 }), now);
        assert!(status.complete);
    }

    /// The two questions asked of an interface name, and why one list cannot
    /// answer both: a bridge's bytes are a duplicate, while a bridge's address
    /// may be this machine's only address.
    #[test]
    fn a_stacked_device_loses_its_bytes_but_keeps_its_address() {
        for name in ["bond0", "br0", "vmbr0", "eth0.100", "vlan100"] {
            assert!(is_stacked(name), "{name}: the lower device already counted these bytes");
            assert!(!skip_iface(name), "{name} is where a host address lives");
        }
        // Neither this machine's traffic nor its address: container networks,
        // and tunnels whose payload leaves inside a packet eth0 has counted.
        for name in ["lo", "docker0", "veth9a1b2c", "br-6cd9538131d7", "virbr0", "wg0", "tun0", "tap0"] {
            assert!(skip_iface(name), "{name} is not this machine");
        }
        assert!(!skip_iface("eth0") && !is_stacked("eth0"), "the wire itself is what gets counted");
    }

    #[test]
    fn net_rate_is_zero_on_first_sample_and_after_a_reboot() {
        let mut c = Collector::new();
        let t0 = Instant::now();
        assert_eq!(c.net_rate(Some((1000, 2000)), t0), (0, 0));
        let t1 = t0 + std::time::Duration::from_secs(2);
        assert_eq!(c.net_rate(Some((1200, 2400)), t1), (100, 200));
        assert_eq!(c.net_rate(None, t1 + std::time::Duration::from_secs(2)), (0, 0));
        // Counter restarted: no negative value, no spurious spike.
        let t2 = t1 + std::time::Duration::from_secs(2);
        assert_eq!(c.net_rate(Some((50, 60)), t2), (0, 0));
    }

    #[test]
    fn missing_network_sample_is_omitted_but_zero_is_kept() {
        let missing = serde_json::to_value(Metrics::default()).unwrap();
        assert!(missing.get("net_rx_total").is_none());
        assert!(missing.get("net_tx_total").is_none());
        let zero = Metrics { net_rx_total: Some(0), net_tx_total: Some(0), ..Metrics::default() };
        let zero = serde_json::to_value(zero).unwrap();
        assert_eq!(zero["net_rx_total"], 0);
        assert_eq!(zero["net_tx_total"], 0);
    }

    /// Two independent guards reject a mount: its filesystem type, and whether
    /// its source looks like a device. Most entries trip both, so the table
    /// includes a line that only one of them catches.
    #[test]
    fn mount_table_reopens_a_plain_file_and_recovers_after_a_missing_read() {
        let path = std::env::temp_dir().join(format!("monitor-mounts-{}", std::process::id()));
        let path = path.to_str().unwrap();
        let mut mounts = MountTable::default();
        fs::write(path, "/dev/a /one ext4 rw 0 0\n").unwrap();
        assert_eq!(mounts.paths(path).unwrap(), ["/one"]);
        fs::remove_file(path).unwrap();
        assert!(mounts.paths(path).is_err());
        fs::write(path, "/dev/b /two xfs rw 0 0\n").unwrap();
        assert_eq!(mounts.paths(path).unwrap(), ["/two"]);
        fs::remove_file(path).unwrap();
    }

    /// Run using `unshare --mount --propagation private`: the temporary
    /// mounts must never propagate to the host.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a private Linux mount namespace with CAP_SYS_ADMIN"]
    fn a_private_mount_change_is_visible_on_the_next_sample() {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            fs::metadata("/proc/self/ns/mnt").unwrap().ino(),
            fs::metadata("/proc/1/ns/mnt").unwrap().ino()
        );
        let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(!info.lines().any(|l| l
            .split(" - ")
            .next()
            .unwrap()
            .split_whitespace()
            .any(|f| f.starts_with("shared:"))));
        let base = std::env::temp_dir().join(format!("monitor-mount-changes-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let dst = base.to_str().unwrap();
        let mut mounts = MountTable::default();
        let table = "/proc/self/mounts";
        let initial = mounts.paths(table).unwrap().to_vec();
        assert!(mounts_unchanged(&mounts.watch.as_ref().unwrap().0));
        assert!(std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=1m", "none", dst])
            .status()
            .unwrap()
            .success());
        let mounted = fs::read_to_string(table).unwrap();
        assert!(mounted.lines().any(|l| l.split_whitespace().nth(1) == Some(dst)));
        let opened = mounts.watch.as_ref().unwrap().1;
        assert_eq!(mounts.paths(table).unwrap(), parse_mounts(&mounted));
        assert!(mounts.watch.as_ref().unwrap().1 > opened);
        assert!(mounts_unchanged(&mounts.watch.as_ref().unwrap().0));
        assert!(std::process::Command::new("umount").arg(dst).status().unwrap().success());
        let opened = mounts.watch.as_ref().unwrap().1;
        assert_eq!(mounts.paths(table).unwrap(), initial);
        assert!(mounts.watch.as_ref().unwrap().1 > opened);
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn mounts_drop_pseudo_filesystems_and_duplicate_devices() {
        let mounts = parse_mounts(
            "/dev/vda1 / ext4 rw 0 0\n\
             proc /proc proc rw 0 0\n\
             tmpfs /run tmpfs rw 0 0\n\
             /dev/loop0 /snap/core24/1 squashfs ro 0 0\n\
             none /mnt/scratch ext4 rw 0 0\n\
             /dev/vda1 /var/lib/bind ext4 rw 0 0\n\
             overlay /var/lib/docker/overlay2/x/merged overlay rw 0 0\n\
             /dev/vdb1 /data xfs rw 0 0\n\
             /mnt/disk1:/mnt/disk2 /pool fuse.mergerfs rw 0 0\n\
             //nas/backup /mnt/nas cifs rw 0 0\n\
             tank/set1 /tank zfs rw 0 0\n\
             tank/set2 /tank/sub zfs rw 0 0\n",
        );
        // /snap/... is a real device holding a pseudo filesystem, rejected only
        // by the fstype list; one squashfs per snap would otherwise add a full
        // copy of each to the disk total. /mnt/scratch is the inverse, a real
        // filesystem whose source is not a path, caught only by the device
        // check. //nas/backup and the mergerfs pool are a third case: sources
        // that pass for a device while holding either remote storage or a second
        // view of mounts already counted. Only the fstype list excludes those,
        // and only `fuse` as a whole covers the pool. A block device behind a
        // fuse driver mounts as `fuseblk` and still counts.
        assert_eq!(mounts, vec!["/", "/data", "/tank"]);
    }

    #[test]
    fn mounted_zfs_snapshots_never_stand_in_for_a_live_pool() {
        let mounts = "tank@weekly /top zfs rw 0 0\n\
                      tank/home@daily /snapshot zfs ro 0 0\n\
                      archive/only@snap /only zfs ro 0 0\n\
                      tank/home /home zfs rw 0 0\n\
                      tank /tank zfs rw 0 0\n\
                      /dev/disk@name /data ext4 rw 0 0\n";
        assert_eq!(parse_mounts(mounts), vec!["/home", "/data"]);
    }

    #[test]
    fn a_device_uses_its_first_visible_path_after_multiple_overmounts() {
        let mounts = "/dev/vda1 / ext4 rw 0 0\n\
                      /dev/vdb1 /data ext4 rw 0 0\n\
                      /dev/vdc1 /data ext4 rw 0 0\n\
                      /dev/vdb1 /my\\040data ext4 rw 0 0\n\
                      tmpfs /data tmpfs rw 0 0\n\
                      /dev/vdc1 /other ext4 rw 0 0\n\
                      /dev/vdb1 /later ext4 rw 0 0\n";
        assert_eq!(parse_mounts(mounts), ["/", "/my data", "/other"]);
    }

    /// `install.sh` runs this agent with `ProtectHome=yes`, which systemd
    /// implements by mounting a tmpfs over /home. Both rows remain in the table,
    /// but a path resolves to the upper one, so counting the row underneath
    /// would book the tmpfs's size -- half of RAM by default -- as that of a
    /// filesystem statvfs is never asked about.
    #[test]
    fn a_shadowed_filesystem_is_not_counted_as_the_one_mounted_over_it() {
        let table = "/dev/vda1 / ext4 rw 0 0\n\
                     /dev/vdb1 /home ext4 rw 0 0\n\
                     tmpfs /home tmpfs ro,size=409600k 0 0\n";
        assert_eq!(parse_mounts(table), vec!["/"]);
        // The shadowed mount is named, or the panel simply disagrees with df.
        assert_eq!(shadowed_mounts(table), vec!["/home"]);
        // A point mounted once is not shadowed, however many others exist.
        assert!(shadowed_mounts("/dev/vda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n").is_empty());
    }

    #[test]
    fn blocked_disk_sampling_does_not_block_reports_or_start_more_workers() {
        let (started, entered) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let disk = DiskSampler::start(move || {
            started.send(()).unwrap();
            blocked.recv().unwrap();
            Some(DiskMeasure { total: 20, used: 5, failed_mounts: 0 })
        });
        entered.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        for _ in 0..100 {
            assert_eq!(disk.latest().total, 0);
        }
        assert!(entered.try_recv().is_err());
        release.send(()).unwrap();
        disk.wait_for_first();
        assert_eq!(disk.latest().total, 20);
    }

    #[test]
    fn one_failed_mount_keeps_the_last_complete_sample_and_marks_it_stale() {
        let good = disk_usage(&["/".to_owned()]);
        assert!(good.total > 0 && good.failed_mounts == 0);
        let partial = disk_usage(&["/".to_owned(), "/path/that/does/not/exist".to_owned()]);
        assert!(partial.total > 0 && partial.failed_mounts == 1);
    }

    #[test]
    fn real_host_collection_is_sane() {
        let mut c = Collector::new();
        c.disk.wait_for_first();
        let f = c.facts();
        assert!(!f.hostname.is_empty() && f.cpu_cores >= 1 && f.mem_total > 0);
        // Whatever this host reports must parse, and a virtual bridge must not
        // be selected.
        assert!(f.ipv4.is_empty() || f.ipv4.parse::<std::net::Ipv4Addr>().is_ok());
        assert!(f.ipv6.is_empty() || f.ipv6.parse::<std::net::Ipv6Addr>().is_ok());
        assert!(!f.ipv4.is_empty() || !f.ipv6.is_empty(), "a reachable host has at least one address");
        // The prefix filter is the only guard keeping a docker bridge out.
        assert!(!f.ipv4.starts_with("172.17."), "a virtual bridge is not this machine's address");
        let m = c.collect();
        assert!(!m.boot_id.is_empty(), "boot_id drives reboot detection");
        assert!(m.mem_used > 0 && m.mem_used < m.mem_total);
        assert!(m.disk_used <= m.disk_total && m.disk_total > 0);
        assert!((0.0..=100.0).contains(&m.cpu));
    }
}

#[cfg(test)]
mod crosscheck {
    use super::*;

    /// The accuracy rule, checked against the tools it names. Constructed /proc
    /// text can only show that the arithmetic is right; it cannot show that the
    /// right field was read, which is the failure this agent exists to prevent.
    ///
    /// Every figure `free` and `df` report is compared, swap included: an
    /// omitted metric is one nothing verifies.
    ///
    /// The tolerance covers movement between the two readings and sits an order
    /// of magnitude below every wrong answer -- the root reserve `df` excludes
    /// and the page cache sysinfo counts as used are both gigabytes.
    ///
    /// Values are printed, so `cargo test crosscheck -- --nocapture` shows them.
    #[test]
    fn memory_and_disk_agree_with_free_and_df_on_this_machine() {
        let mut c = Collector::new();
        c.disk.wait_for_first();
        let m = c.collect();
        let gib = |b: u64| b as f64 / 1024.0 / 1024.0 / 1024.0;
        println!("mem  used={:.2}G total={:.2}G", gib(m.mem_used), gib(m.mem_total));
        println!("disk used={:.2}G total={:.2}G", gib(m.disk_used), gib(m.disk_total));
        println!("swap used={:.2}G total={:.2}G", gib(m.swap_used), gib(m.swap_total));
        println!("net  rx_total={:?} tx_total={:?}", m.net_rx_total, m.net_tx_total);

        const TOLERANCE: u64 = 64 * 1024 * 1024;
        let close = |ours: u64, theirs: u64, what: &str| {
            let drift = ours.abs_diff(theirs);
            assert!(drift < TOLERANCE, "{what}: ours={ours} theirs={theirs} drift={drift}");
        };

        // free(1) row "Mem:": its used column is total - available, which is
        // what MemAvailable reports.
        let free = tool("free", &["-b"]);
        let mut row = free.lines().nth(1).expect("free prints a Mem: row").split_whitespace().skip(1);
        let parse = |v: Option<&str>| v.expect("free column").parse::<u64>().expect("a byte count");
        assert_eq!(m.mem_total, parse(row.next()), "MemTotal is not free's total");
        close(m.mem_used, parse(row.next()), "memory");

        // free(1) row "Swap:": total, used, free. The tolerance is far tighter
        // than for memory because the miscount it catches -- subtracting
        // SwapCached -- is single-digit MiB, which the memory tolerance would
        // admit. Swap moves slowly enough for a megabyte to suffice.
        const SWAP_TOLERANCE: u64 = 1024 * 1024;
        let mut row = free.lines().nth(2).expect("free prints a Swap: row").split_whitespace().skip(1);
        assert_eq!(m.swap_total, parse(row.next()), "SwapTotal is not free's swap total");
        let theirs = parse(row.next());
        let drift = m.swap_used.abs_diff(theirs);
        assert!(drift < SWAP_TOLERANCE, "swap: ours={} theirs={theirs} drift={drift}", m.swap_used);

        // df(1) counts the root reserve as free, which is f_bfree rather than
        // f_bavail. Compared against a single filesystem, since df is asked
        // about one while the metric sums every mount.
        let disk = disk_usage(&["/".to_owned()]);
        let df = tool("df", &["-B1", "--output=size,used", "/"]);
        let mut row = df.lines().nth(1).expect("df prints a data row").split_whitespace();
        let parse = |v: Option<&str>| v.expect("df column").parse::<u64>().expect("a byte count");
        assert_eq!(disk.total, parse(row.next()), "f_blocks is not df's size");
        close(disk.used, parse(row.next()), "disk");
    }

    /// A missing tool is a failure rather than grounds for passing quietly:
    /// this test is worthless if it can skip the comparison it exists for.
    fn tool(program: &str, args: &[&str]) -> String {
        let out = std::process::Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .unwrap_or_else(|e| panic!("{program}(1) is what these numbers are checked against: {e}"));
        assert!(out.status.success(), "{program} exited with {}", out.status);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
    #[test]
    fn explicit_network_scope_has_predictable_precedence() {
        let interface_selected = |name, include, exclude| {
            super::interface_selected(name, include, exclude, Path::new("/dev/null"))
        };
        assert!(!interface_selected("docker0", "", ""));
        assert!(interface_selected("docker0", "docker*", ""));
        assert!(!interface_selected("eth1", "eth*", "eth1"));
        assert!(!interface_selected("ens3", "eth0", ""));
        assert!(interface_selected("eth0", "eth0", ""));
        assert!(!interface_selected("eth01", "eth0", ""));
    }

    #[test]
    fn automatic_accounting_counts_carriers_once_and_respects_explicit_rules() {
        let sys = std::env::temp_dir().join(format!("cagent-nettopology-{}", std::process::id()));
        fs::create_dir(&sys).unwrap();
        for name in ["wan0", "mesh0", "lan0", "child", "guestport", "cellular", "geneve1", "uplink"] {
            fs::create_dir(sys.join(name)).unwrap();
        }
        fs::create_dir(sys.join("wan0/device")).unwrap();
        fs::write(sys.join("mesh0/type"), "65534\n").unwrap();
        fs::write(sys.join("lan0/uevent"), "DEVTYPE=bridge\n").unwrap();
        fs::create_dir(sys.join("child/lower_wan0")).unwrap();
        fs::create_dir(sys.join("guestport/brport")).unwrap();
        fs::create_dir(sys.join("cellular/device")).unwrap();
        fs::write(sys.join("cellular/type"), "65534\n").unwrap();
        fs::write(sys.join("geneve1/uevent"), "DEVTYPE=geneve\n").unwrap();
        // veth/macvlan in a container: no hardware and no visible carrier.
        fs::write(sys.join("uplink/type"), "1\n").unwrap();

        let rows = |ifaces: &[&str]| {
            let mut s = String::from("Inter-|\n face |bytes\n");
            for (i, name) in ifaces.iter().enumerate() {
                let n = 100 * (i + 1);
                s.push_str(&format!("{name}: {n} 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0\n", n * 2));
            }
            s
        };
        let all = rows(&["wan0", "mesh0", "lan0", "child", "guestport", "cellular", "geneve1"]);
        let auto = parse_net_dev_with(&all, "", "", &sys).unwrap();
        // Only wan0 and the hardware modem contribute, identical scope to
        // selecting the same pair by name before upgrading.
        assert_eq!(auto.1, (700, 1400));
        assert_eq!(auto, parse_net_dev_with(&all, "wan0,cellular", "", &sys).unwrap());
        assert_eq!(parse_net_dev_with(&all, "mesh*,wan0", "wan0", &sys).unwrap().1, (200, 400));
        assert_eq!(parse_net_dev_with(&rows(&["uplink"]), "", "", &sys).unwrap().1, (100, 200));
        fs::remove_dir_all(sys).unwrap();
    }
}
