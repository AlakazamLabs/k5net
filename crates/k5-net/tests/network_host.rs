//! A test network made by its tools and run by the real `k5net` binary (`k5net run`, a
//! real TUN each), on a lent Linux machine, as root, in network namespaces. Built with
//! the plain release profile and run as `crates/k5-net/NETWORK-HOST.md` says. A program
//! of its own (no test harness), built only when named (`test = false`).
//!
//! ```text
//!   [our namespace]  bridge k5br, 198.19.0.0/24 on its five links
//!   [hub-a]   198.19.0.1:5000    TUN 198.18.0.201       role hub
//!   [hub-b]   198.19.0.2:5000    TUN 198.18.0.202       role hub
//!   [signer]  198.19.0.23:4000   TUN 198.18.0.23        role signer (member "sig")
//!   [admin]   198.19.0.21:4000   TUN 198.18.0.21        role member (member "alpha", admin)
//!   [joiner]  198.19.0.30:4000   TUN 198.18.0.177       role member, not in entry 0
//! ```
//!
//! Every step is the `k5net` binary beside this program, as an operator would run it:
//! `k5net key` on each machine; `k5net network record`, `token`, `standby`, `create`,
//! `cosign` (on the signer host) and `start`; the five daemons (`k5net run`, each in its
//! namespace); `k5net add` on the admin's machine, `k5net cosign-invite` at the signer's
//! console, `k5net invite issue`; `k5net join <line-file>` on the joiner; the two CHECK
//! CODEs compared; `k5net invite decide … yes`; `k5net approve` (shown, then with
//! `--confirm`); `k5net publish 23`; the join's end; an ICMP echo from the admin's machine
//! to the joiner's tunnel address through both TUNs; a lease change and a removal through
//! the approver; and `SIGTERM` to each daemon, which must exit 0.
//!
//! Every check prints `PASS` or `FAIL` with what it saw; the last line is
//! `network-host: PASSED` or `network-host: FAILED`, and the exit code follows it.

#[cfg(target_os = "linux")]
fn main() {
    let ok = linux::orchestrate();
    println!("network-host: {}", if ok { "PASSED" } else { "FAILED" });
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("network-host: Linux only (network namespaces)");
    println!("network-host: FAILED");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct Run {
        ok: bool,
        bin: PathBuf,
    }

    impl Run {
        fn check(&mut self, name: &str, ok: bool, detail: &str) -> bool {
            println!(
                "{} {name}: {}",
                if ok { "PASS" } else { "FAIL" },
                detail.trim_end()
            );
            self.ok &= ok;
            ok
        }

        /// `k5net <args>` in our namespace: (exit code, stdout + stderr).
        fn k5(&self, args: &[&str]) -> (i32, String) {
            match Command::new(self.bin.join("k5net")).args(args).output() {
                Ok(o) => (
                    o.status.code().unwrap_or(-1),
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    ),
                ),
                Err(e) => (-1, format!("k5net: {e}")),
            }
        }

        /// `k5net --socket <m's> <args>`.
        fn ctl(&self, m: &Node, args: &[&str]) -> (i32, String) {
            let sock = m.sock.display().to_string();
            let mut a = vec!["--socket", sock.as_str()];
            a.extend_from_slice(args);
            self.k5(&a)
        }

        /// A step that must work: checked, and the output given back.
        fn must(&mut self, name: &str, r: (i32, String)) -> Option<String> {
            let ok = r.0 == 0;
            self.check(name, ok, if ok { "" } else { &r.1 });
            ok.then_some(r.1)
        }
    }

    fn sh(cmd: &str, args: &[&str]) -> (bool, String) {
        match Command::new(cmd).args(args).output() {
            Ok(o) => (
                o.status.success(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (false, format!("{cmd}: {e}")),
        }
    }

    fn must(cmd: &str, args: &[&str]) -> String {
        let (ok, out) = sh(cmd, args);
        assert!(ok, "{cmd} {args:?}: {out}");
        out
    }

    fn on_path(tool: &str) -> bool {
        std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .any(|d| Path::new(d).join(tool).exists())
    }

    fn scratch() -> PathBuf {
        let mut n = [0u8; 6];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut n)
            .unwrap();
        let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
        // Under /var/lib (root's, 0755), never /tmp: the signer's key file and folders must
        // pass the key file's rules (`k5net_daemon::sealed`), and every folder above the
        // signer's state is root's and not group- or world-writable; /tmp is
        // world-writable. Made 0755 by root, as /var/lib's own folders are.
        let d = PathBuf::from(format!("/var/lib/k5-network-host-{hex}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(
            &d,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
        )
        .unwrap();
        d
    }

    /// One machine: its namespace (held by a sleeping child), its files, its daemon.
    struct Node {
        name: &'static str,
        role: &'static str,
        under: &'static str,
        port: u16,
        tunnel: &'static str,
        pid: String,
        holder: Child,
        dir: PathBuf,
        conf: PathBuf,
        sock: PathBuf,
        daemon: Option<Child>,
    }

    impl Node {
        fn conf_str(&self) -> String {
            self.conf.display().to_string()
        }

        fn write_config(&self, network: &str) {
            let text = format!(
                "# the network host test, machine {}\nnetwork-id {network}\naddress {}\n\
                 mesh 198.18.0.0/24\ninterface k5t0\nlisten {}:{}\nmtu 1400\nrole {}\n\
                 state-dir {}\nsocket {}\nuser-socket off\nlog debug\n",
                self.name,
                self.tunnel,
                self.under,
                self.port,
                self.role,
                self.dir.join("state").display(),
                self.sock.display(),
            );
            std::fs::write(&self.conf, text).unwrap();
        }

        fn ns(&self, args: &[&str]) -> (bool, String) {
            let mut v = vec!["-t", self.pid.as_str(), "-n", "--"];
            v.extend_from_slice(args);
            sh("nsenter", &v)
        }

        fn start(&mut self, bin: &Path) {
            let log = std::fs::File::create(self.dir.join("daemon.log")).unwrap();
            let child = Command::new("nsenter")
                .args(["-t", &self.pid, "-n", "--"])
                .arg(bin.join("k5net"))
                .args(["run", "--config"])
                .arg(&self.conf)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("start the daemon");
            self.daemon = Some(child);
        }

        /// Sends SIGTERM and waits (at most 20 s): the exit code.
        fn stop(&mut self) -> Option<i32> {
            let c = self.daemon.as_mut()?;
            let _ = Command::new("kill")
                .args(["-TERM", &c.id().to_string()])
                .status();
            let t0 = Instant::now();
            loop {
                if let Ok(Some(st)) = c.try_wait() {
                    self.daemon = None;
                    return st.code();
                }
                if t0.elapsed() > Duration::from_secs(20) {
                    let _ = c.kill();
                    let _ = c.wait();
                    self.daemon = None;
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default()
        }

        /// The head epoch of the roster this machine has saved.
        fn saved_epoch(&self) -> Option<u64> {
            let p = k5p_crypto::Selected::at_start_up().provider;
            let bytes = std::fs::read(self.dir.join("state").join("state")).ok()?;
            let saved = k5node::files::read_state(&p, &bytes).ok()?;
            Some(
                k5roster::reroot::Machine::restore(&p, &saved, None)
                    .ok()?
                    .log()
                    .head_epoch(),
            )
        }
    }

    /// A child that is stopped and reaped however the step ends.
    struct Reap(Child);

    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The word after `what` in a text.
    fn after(text: &str, what: &str) -> Option<String> {
        let at = text.find(what)? + what.len();
        text[at..].split_whitespace().next().map(str::to_string)
    }

    fn code_in(text: &str) -> Option<String> {
        let at = text.find("CHECK CODE ")? + 11;
        let code = text.get(at..at + 6)?;
        code.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| code.to_string())
    }

    fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(secs) {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        f()
    }

    pub fn orchestrate() -> bool {
        let bin = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let host = std::env::var("K5_HOST_NETNS")
            .expect("K5_HOST_NETNS is not set: run as NETWORK-HOST.md says");
        let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
        assert_ne!(
            me.to_string_lossy(),
            host,
            "this is the host's network namespace"
        );
        assert_eq!(must("id", &["-u"]).trim(), "0", "run as root");
        assert!(
            Path::new("/dev/net/tun").exists(),
            "/dev/net/tun is missing"
        );
        for tool in ["ip", "nsenter", "unshare", "ping", "kill", "sysctl"] {
            assert!(on_path(tool), "`{tool}` is not on PATH");
        }
        assert!(
            bin.join("k5net").exists(),
            "k5net is not beside this program"
        );
        let mut r = Run { ok: true, bin };
        let (_, version) = r.k5(&["version"]);
        println!("== {}", version.trim());
        let root = scratch();
        let desk = root.join("desk");
        std::fs::create_dir_all(&desk).unwrap();
        must("ip", &["link", "set", "lo", "up"]);
        must("ip", &["link", "add", "k5br", "type", "bridge"]);
        must("ip", &["link", "set", "k5br", "up"]);
        let plan: [(&str, &str, &str, u16, &str); 5] = [
            ("hub-a", "hub", "198.19.0.1", 5000, "198.18.0.201"),
            ("hub-b", "hub", "198.19.0.2", 5000, "198.18.0.202"),
            ("signer", "signer", "198.19.0.23", 4000, "198.18.0.23"),
            ("admin", "member", "198.19.0.21", 4000, "198.18.0.21"),
            ("joiner", "member", "198.19.0.30", 4000, "198.18.0.177"),
        ];
        let mut nodes = Vec::new();
        for (i, (name, role, under, port, tunnel)) in plan.into_iter().enumerate() {
            let holder = Command::new("unshare")
                .args(["--net", "--", "sleep", "3600"])
                .spawn()
                .expect("unshare");
            let pid = holder.id().to_string();
            let t0 = Instant::now();
            while std::fs::read_link(format!("/proc/{pid}/ns/net")).ok() == Some(me.clone()) {
                assert!(
                    t0.elapsed() < Duration::from_secs(5),
                    "the namespace never appeared"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let (outer, inner) = (format!("k5h{i}"), format!("k5n{i}"));
            must(
                "ip",
                &[
                    "link", "add", &outer, "type", "veth", "peer", "name", &inner,
                ],
            );
            must("ip", &["link", "set", &outer, "master", "k5br", "up"]);
            must("ip", &["link", "set", &inner, "netns", &pid]);
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let node = Node {
                name,
                role,
                under,
                port,
                tunnel,
                pid,
                holder,
                conf: dir.join("k5net.conf"),
                sock: dir.join("run").join("k5net.sock"),
                dir,
                daemon: None,
            };
            let cidr = format!("{under}/24");
            for args in [
                vec!["ip", "link", "set", "lo", "up"],
                vec!["ip", "addr", "add", cidr.as_str(), "dev", inner.as_str()],
                vec!["ip", "link", "set", inner.as_str(), "up"],
                vec!["sysctl", "-qw", "net.ipv4.ip_forward=0"],
                vec!["sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"],
            ] {
                let (ok, out) = node.ns(&args);
                assert!(ok, "{name}: {args:?}: {out}");
            }
            node.write_config(&"00".repeat(32));
            nodes.push(node);
        }
        let ok = steps(&mut r, &mut nodes, &desk);
        if !ok {
            for n in &nodes {
                println!("---- {} daemon log (last 60 lines)", n.name);
                let log = n.log();
                let lines: Vec<&str> = log.lines().collect();
                for l in &lines[lines.len().saturating_sub(60)..] {
                    println!("{l}");
                }
            }
        }
        for n in &mut nodes {
            if n.daemon.is_some() {
                let code = n.stop();
                r.check(
                    &format!("{}: SIGTERM", n.name),
                    code == Some(0),
                    &format!("exit {code:?}"),
                );
            }
            let _ = n.holder.kill();
            let _ = n.holder.wait();
        }
        let _ = sh("ip", &["link", "del", "k5br"]);
        let _ = std::fs::remove_dir_all(&root);
        r.ok && ok
    }

    /// Every step after the namespaces; false at the first that fails.
    fn steps(r: &mut Run, nodes: &mut [Node], desk: &Path) -> bool {
        let d = |f: &str| desk.join(f).display().to_string();
        let idx = |name: &str| nodes.iter().position(|n| n.name == name).unwrap();
        let (ha, hb, sg, ad, jn) = (
            idx("hub-a"),
            idx("hub-b"),
            idx("signer"),
            idx("admin"),
            idx("joiner"),
        );
        // Keys on each machine, and the records of entry 0's four.
        for n in nodes.iter() {
            let conf = n.conf_str();
            let mut a = vec!["key", "--config", conf.as_str()];
            if n.role == "signer" {
                a.push("--signer");
            }
            if r.must(&format!("{}: k5net key", n.name), r.k5(&a))
                .is_none()
            {
                return false;
            }
        }
        for &i in &[ha, hb, sg, ad] {
            let n = &nodes[i];
            let rec = d(&format!("{}.record", n.name));
            let conf = n.conf_str();
            let res = r.k5(&["network", "record", &rec, "--config", &conf]);
            if r.must(&format!("{}: network record", n.name), res)
                .is_none()
            {
                return false;
            }
        }
        let mut tokens = Vec::new();
        for t in ["t1", "t2"] {
            let res = r.k5(&["network", "token", &d(t)]);
            let Some(out) = r.must(&format!("network token {t}"), res) else {
                return false;
            };
            tokens.push(after(&out, "\ntoken ").unwrap_or_default());
        }
        let res = r.k5(&[
            "network",
            "standby",
            &d("standby.key"),
            &d("standby.public"),
        ]);
        if r.must("network standby", res).is_none() {
            return false;
        }
        std::fs::write(
            desk.join("network.conf"),
            format!(
                "name lab\ntest-network yes\nv4 198.18.0.0/24\nv6 2001:2::/48\n\
                 signer signer.record\nstandby standby.public\ntoken {}\ntoken {}\n\
                 hub hub-a.record 198.19.0.1:5000\nhub hub-b.record 198.19.0.2:5000\n\
                 hub-address hub-a.record 198.18.0.201\nhub-address hub-b.record 198.18.0.202\n\
                 member admin.record alpha admin 198.18.0.21 2001:2:0:21::1\n\
                 member signer.record sig signer 198.18.0.23 2001:2:0:23::1\n\
                 routine-need 2\nremove-need 1\nhold-one 86400\nrule any any any\n",
                tokens[0], tokens[1]
            ),
        )
        .unwrap();
        let (t1, t2) = (d("t1"), d("t2"));
        let res = r.k5(&[
            "network",
            "create",
            &d("network.conf"),
            "--token",
            &t1,
            "--token",
            &t2,
            "--out",
            &d("lab.entry0.approved"),
        ]);
        let Some(out) = r.must("network create", res) else {
            return false;
        };
        let Some(network) = after(&out, "network lab: id ") else {
            return r.check("the network id printed", false, &out);
        };
        for n in nodes.iter() {
            n.write_config(&network);
        }
        let sconf = nodes[sg].conf_str();
        let res = r.k5(&[
            "network",
            "cosign",
            &d("lab.entry0.approved"),
            "--out",
            &d("lab.entry0"),
            "--config",
            &sconf,
        ]);
        if r.must("signer: network cosign", res).is_none() {
            return false;
        }
        for &i in &[ha, hb, ad] {
            let conf = nodes[i].conf_str();
            let res = r.k5(&["network", "start", &d("lab.entry0"), "--config", &conf]);
            if r.must(&format!("{}: network start", nodes[i].name), res)
                .is_none()
            {
                return false;
            }
        }
        // The five daemons.
        let bin = r.bin.clone();
        for n in nodes.iter_mut() {
            n.start(&bin);
        }
        let ready = |r: &Run, n: &Node| {
            let (c, out) = r.ctl(n, &["status", "--json"]);
            c == 0 && out.contains(r#""ready":true"#)
        };
        let up = wait_for(90, || {
            [ha, hb, sg, ad].iter().all(|&i| ready(r, &nodes[i]))
                && r.ctl(&nodes[sg], &["node-status"])
                    .1
                    .contains("caught up: true")
        });
        if !r.check(
            "the hubs, the signer and the admin run; the signer caught up",
            up,
            "",
        ) {
            return false;
        }
        let (_, st) = r.ctl(&nodes[sg], &["status", "--json"]);
        r.check(
            "signer: no lost-record alarm",
            !st.contains("signer-record"),
            &st,
        );
        // The issuer's tool, the signer's console, the issue. The files the daemons read
        // and write for them, and the approver's, are in each machine's own state
        // directory (its `desk`): the service's sandbox hides /home and /tmp from a
        // daemon, and the tools refuse a path outside it. The test carries files between
        // the desks as an operator does.
        let aconf = nodes[ad].conf_str();
        let adesk = nodes[ad].dir.join("state").join("desk");
        let sdesk = nodes[sg].dir.join("state").join("desk");
        for dk in [&adesk, &sdesk] {
            std::fs::create_dir_all(dk).unwrap();
        }
        let a = |f: &str| adesk.join(f).display().to_string();
        let sd = |f: &str| sdesk.join(f).display().to_string();
        let desk_s = adesk.display().to_string();
        let res = r.k5(&[
            "add",
            "guest",
            "--token",
            &t1,
            "--v4",
            "198.18.0.177",
            "--v6",
            "2001:2:0:4077::1",
            "--network",
            &d("network.conf"),
            "--out",
            &desk_s,
            "--config",
            &aconf,
        ]);
        let Some(out) = r.must("admin: k5net add", res) else {
            return false;
        };
        let Some(id) = after(&out, "\ninvite ") else {
            return r.check("the invite id printed", false, &out);
        };
        std::fs::copy(a("guest.invite-request"), sd("guest.invite-request")).unwrap();
        let res = r.ctl(
            &nodes[sg],
            &[
                "cosign-invite",
                &sd("guest.invite-request"),
                &sd("guest.invite"),
            ],
        );
        if r.must("signer: cosign-invite", res).is_none() {
            return false;
        }
        std::fs::copy(sd("guest.invite"), a("guest.invite")).unwrap();
        let res = r.ctl(
            &nodes[ad],
            &["invite", "issue", &a("guest.invite"), &a("guest.code")],
        );
        if r.must("admin: invite issue", res).is_none() {
            return false;
        }
        // The join, from the line's file, its output to a file.
        let join_out = desk.join("join.out");
        let mut joining = Reap(
            Command::new(r.bin.join("k5net"))
                .arg("--socket")
                .arg(&nodes[jn].sock)
                .args(["join", &a("guest.join-line")])
                .stdin(Stdio::null())
                .stdout(std::fs::File::create(&join_out).unwrap())
                .stderr(Stdio::piped())
                .spawn()
                .expect("k5net join"),
        );
        let shown = || std::fs::read_to_string(&join_out).unwrap_or_default();
        let both = wait_for(90, || {
            code_in(&shown()).is_some() && code_in(&r.ctl(&nodes[ad], &["node-status"]).1).is_some()
        });
        let (mine, theirs) = (
            code_in(&shown()),
            code_in(&r.ctl(&nodes[ad], &["node-status"]).1),
        );
        if !r.check(
            "the two check codes",
            both && mine == theirs,
            &format!("joiner {mine:?}, admin {theirs:?}\n{}", shown()),
        ) {
            return false;
        }
        let res = r.ctl(
            &nodes[ad],
            &["invite", "decide", &id, "yes", &a("guest.add")],
        );
        if r.must("admin: invite decide yes", res).is_none() {
            return false;
        }
        // The key-file approver: shown, then confirmed.
        let res = r.k5(&[
            "approve",
            &a("guest.add"),
            "--token",
            &t1,
            "--token",
            &t2,
            "--config",
            &aconf,
        ]);
        let Some(out) = r.must("admin: approve (shown)", res) else {
            return false;
        };
        r.check(
            "the approver's screen",
            out.contains("TEST NETWORK ONLY") && out.contains("ADDS member guest"),
            &out,
        );
        let entry = after(&out, "\nentry ").unwrap_or_default();
        let res = r.k5(&[
            "approve",
            &a("guest.add"),
            "--token",
            &t1,
            "--token",
            &t2,
            "--confirm",
            &entry,
            "--out",
            &a("guest.approved"),
            "--config",
            &aconf,
        ]);
        if r.must("admin: approve --confirm", res).is_none() {
            return false;
        }
        let res = r.ctl(&nodes[ad], &["publish", "23", &a("guest.approved.submit")]);
        if r.must("admin: publish 23", res).is_none() {
            return false;
        }
        let t0 = Instant::now();
        let code = loop {
            if let Ok(Some(st)) = joining.0.try_wait() {
                break st.code();
            }
            if t0.elapsed() > Duration::from_secs(150) {
                let _ = joining.0.kill();
                break None;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let said = shown();
        if !r.check(
            "joiner: k5net join ends, joined",
            code == Some(0) && said.contains("joined: this machine is a member"),
            &format!("exit {code:?}\n{said}"),
        ) {
            return false;
        }
        // Real packets through both TUNs.
        let echoed = wait_for(30, || {
            nodes[ad]
                .ns(&["ping", "-c", "1", "-W", "2", "198.18.0.177"])
                .0
        });
        r.check("admin → joiner: ICMP echo over the tunnel", echoed, "");
        // A lease change and a removal through the approver.
        for (what, args, epoch) in [
            (
                "a lease change",
                vec!["leases", "laptop=600", "--token", &t1, "--token", &t2],
                2,
            ),
            ("a removal", vec!["remove", "guest", "--token", &t1], 3),
        ] {
            if !wait_for(30, || nodes[ad].saved_epoch() == Some(epoch - 1)) {
                return r.check(&format!("admin saved epoch {}", epoch - 1), false, "");
            }
            let mut shown_args = vec!["approve"];
            shown_args.extend_from_slice(&args);
            shown_args.extend_from_slice(&["--config", &aconf]);
            let Some(out) = r.must(&format!("admin: approve {what} (shown)"), r.k5(&shown_args))
            else {
                return false;
            };
            let entry = after(&out, "\nentry ").unwrap_or_default();
            let file = a(&format!("e{epoch}.approved"));
            let mut confirmed = shown_args.clone();
            confirmed.extend_from_slice(&["--confirm", &entry, "--out", &file]);
            if r.must(&format!("admin: approve {what}"), r.k5(&confirmed))
                .is_none()
            {
                return false;
            }
            let submit = format!("{file}.submit");
            if r.must(
                &format!("admin: publish {what}"),
                r.ctl(&nodes[ad], &["publish", "23", &submit]),
            )
            .is_none()
            {
                return false;
            }
            let applied = wait_for(30, || {
                [ad, ha, hb]
                    .iter()
                    .all(|&i| nodes[i].saved_epoch() == Some(epoch))
            });
            if !r.check(
                &format!("{what} applied at the admin and both hubs"),
                applied,
                "",
            ) {
                return false;
            }
        }
        true
    }
}
