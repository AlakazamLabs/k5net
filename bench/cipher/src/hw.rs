//! The hardware and build line printed with every run. Hardware is described
//! by CPU model and features only: no host names.

pub type Info = Vec<(&'static str, String)>;

pub fn collect() -> Info {
    let mut v: Info = Vec::new();
    v.push(("os", std::env::consts::OS.to_string()));
    v.push(("arch", std::env::consts::ARCH.to_string()));
    platform(&mut v);
    v.push(("runtime_cpu_features", runtime_features()));
    v.push((
        "available_parallelism",
        std::thread::available_parallelism()
            .map(|n| n.to_string())
            .unwrap_or_else(|e| format!("unknown ({e})")),
    ));
    v.push(("load_at_start", loadavg()));
    v.push((
        "quiet_host",
        std::env::var("K5NET_QUIET_HOST").unwrap_or_else(|_| "not set".into()),
    ));
    v
}

pub fn build() -> Info {
    let relevant = [
        "aes",
        "pclmulqdq",
        "sse4.1",
        "ssse3",
        "avx",
        "avx2",
        "avx512f",
        "avx512vl",
        "vaes",
        "vpclmulqdq",
        "neon",
        "sha3",
        "sha2",
    ];
    let enabled: Vec<&str> = env!("BENCH_TARGET_FEATURES").split(',').collect();
    let shown: Vec<&str> = relevant
        .iter()
        .copied()
        .filter(|f| enabled.contains(f))
        .collect();
    vec![
        ("rustc", env!("BENCH_RUSTC_VERSION").to_string()),
        ("target", env!("BENCH_TARGET").to_string()),
        ("profile", env!("BENCH_PROFILE").to_string()),
        ("rustflags", {
            let f = env!("BENCH_RUSTFLAGS");
            if f.is_empty() {
                "(none)".to_string()
            } else {
                f.to_string()
            }
        }),
        (
            "compile_time_target_features",
            if shown.is_empty() {
                "(none of the relevant ones)".into()
            } else {
                shown.join(" ")
            },
        ),
        (
            "aegis_backend",
            if cfg!(feature = "aegis-pure-rust") {
                "pure-rust".into()
            } else {
                "libaegis-c".into()
            },
        ),
        ("crate_versions", env!("BENCH_DEP_VERSIONS").to_string()),
    ]
}

#[cfg(target_os = "linux")]
fn platform(v: &mut Info) {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| -> String {
        cpuinfo
            .lines()
            .find(|l| l.split(':').next().map(str::trim) == Some(name))
            .and_then(|l| l.split_once(':'))
            .map(|(_, x)| x.trim().to_string())
            .unwrap_or_else(|| "unknown".into())
    };
    v.push(("cpu_model", field("model name")));
    v.push((
        "cpu_family_model_stepping",
        format!(
            "{}/{}/{}",
            field("cpu family"),
            field("model"),
            field("stepping")
        ),
    ));
    v.push((
        "logical_cpus_visible",
        cpuinfo
            .lines()
            .filter(|l| l.starts_with("processor"))
            .count()
            .to_string(),
    ));
    let flags = field("flags");
    let flags: Vec<&str> = flags.split_whitespace().collect();
    let wanted = [
        "aes",
        "pclmulqdq",
        "avx",
        "avx2",
        "avx512f",
        "avx512vl",
        "vaes",
        "vpclmulqdq",
        "sha_ni",
        "hypervisor",
    ];
    let have: Vec<&str> = wanted
        .iter()
        .copied()
        .filter(|f| flags.contains(f))
        .collect();
    let missing: Vec<&str> = wanted
        .iter()
        .copied()
        .filter(|f| !flags.contains(f))
        .collect();
    v.push(("cpuinfo_flags", have.join(" ")));
    v.push(("cpuinfo_flags_absent", missing.join(" ")));
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "n/a".into())
    };
    v.push(("kernel", read("/proc/sys/kernel/osrelease")));
    v.push((
        "cpufreq_governor",
        read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    ));
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let allowed = status
        .lines()
        .find(|l| l.starts_with("Cpus_allowed_list"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, x)| x.trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    v.push(("cpus_allowed", allowed));
}

#[cfg(target_os = "macos")]
fn sysctl(name: &str) -> String {
    match std::process::Command::new("sysctl")
        .args(["-n", name])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(_) => "unavailable".into(),
        Err(e) => format!("unavailable ({e})"),
    }
}

#[cfg(target_os = "macos")]
fn platform(v: &mut Info) {
    v.push(("cpu_model", sysctl("machdep.cpu.brand_string")));
    v.push(("hw.ncpu", sysctl("hw.ncpu")));
    v.push((
        "hw.perflevel0.physicalcpu (performance cores)",
        sysctl("hw.perflevel0.physicalcpu"),
    ));
    v.push((
        "hw.perflevel1.physicalcpu (efficiency cores)",
        sysctl("hw.perflevel1.physicalcpu"),
    ));
    v.push((
        "hw.optional.arm.FEAT_AES",
        sysctl("hw.optional.arm.FEAT_AES"),
    ));
    v.push((
        "hw.optional.arm.FEAT_PMULL",
        sysctl("hw.optional.arm.FEAT_PMULL"),
    ));
    v.push((
        "hw.optional.arm.FEAT_SHA3",
        sysctl("hw.optional.arm.FEAT_SHA3"),
    ));
    v.push((
        "hw.optional.arm.FEAT_SHA512",
        sysctl("hw.optional.arm.FEAT_SHA512"),
    ));
    v.push(("macos", sysctl("kern.osproductversion")));
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform(v: &mut Info) {
    v.push(("cpu_model", "unknown (no probe for this OS)".into()));
}

#[cfg(target_arch = "x86_64")]
fn runtime_features() -> String {
    let mut f = Vec::new();
    macro_rules! probe {
        ($($name:tt),*) => {$(
            f.push(format!("{}={}", $name, if std::arch::is_x86_feature_detected!($name) { "yes" } else { "no" }));
        )*};
    }
    probe!(
        "aes",
        "pclmulqdq",
        "avx",
        "avx2",
        "avx512f",
        "avx512vl",
        "vaes",
        "vpclmulqdq",
        "sha"
    );
    f.join(" ")
}

#[cfg(target_arch = "aarch64")]
fn runtime_features() -> String {
    let mut f = Vec::new();
    macro_rules! probe {
        ($($name:tt),*) => {$(
            f.push(format!("{}={}", $name, if std::arch::is_aarch64_feature_detected!($name) { "yes" } else { "no" }));
        )*};
    }
    probe!("neon", "aes", "pmull", "sha2", "sha3");
    f.join(" ")
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn runtime_features() -> String {
    "unknown".into()
}

#[cfg(target_os = "linux")]
pub fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|_| "n/a".into())
}

#[cfg(target_os = "macos")]
pub fn loadavg() -> String {
    sysctl("vm.loadavg")
        .trim_matches(|c| c == '{' || c == '}' || c == ' ')
        .to_string()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn loadavg() -> String {
    "n/a".into()
}
