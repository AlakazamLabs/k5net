//! the "Starting policy for our fleet", written down as the table says it, row by
//! row, and nothing else: the oracle the fleet's tests judge the daemon by. It is not
//! computed from the engine or from `fleet-policy.conf`; a reader can check it against
//! the design line by line.
//!
//! ```text
//! | From   | To                                         | Allowed                                     |
//! | admin  | everything (except the signer's machine)   | SSH, Screen Sharing, ping                   |
//! | laptop | server, mini                               | SSH, ping, and the ports a service lists    |
//! | server ↔ server, mini ↔ mini, mini ↔ server         | the ports each service lists                |
//! | signer | nothing                                    |                                             |
//! | anything | signer                                   | nothing                                     |
//! ```
//!
//! SSH is TCP 22, Screen Sharing TCP 5900, ping ICMP echo. "The ports a service lists"
//! are the test's own sample, [`SERVICE`] (the shipped file leaves them as `<PORT>`).

#![allow(dead_code)]

/// A machine's role (control §3.3's numbers in the comments).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// 1
    Admin,
    /// 2
    Server,
    /// 3
    Mini,
    /// 4
    Laptop,
    /// 5, the signer's machine.
    Signer,
}

impl Role {
    pub const ALL: [Role; 5] = [
        Role::Admin,
        Role::Server,
        Role::Mini,
        Role::Laptop,
        Role::Signer,
    ];

    /// Its number in a roster (control §3.3).
    pub fn number(self) -> u8 {
        match self {
            Role::Admin => 1,
            Role::Server => 2,
            Role::Mini => 3,
            Role::Laptop => 4,
            Role::Signer => 5,
        }
    }
}

/// What a packet opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// A TCP SYN to this port.
    Tcp(u16),
    /// A UDP datagram to this port.
    Udp(u16),
    /// An ICMP echo request (ping).
    Echo,
}

/// The sample port of "the ports a service lists" in the tests' copy of the file.
pub const SERVICE: u16 = 9443;

const SSH: Probe = Probe::Tcp(22);
const SCREEN_SHARING: Probe = Probe::Tcp(5900);
const PING: Probe = Probe::Echo;
const A_SERVICE: Probe = Probe::Tcp(SERVICE);

/// Whether a machine of role `from` may open `probe` to a machine of role `to`.
pub fn allowed(from: Role, to: Role, probe: Probe) -> bool {
    use Role::*;
    // | signer | nothing |  and  | anything | signer | nothing |
    if from == Signer || to == Signer {
        return false;
    }
    // | admin | everything (except the signer's machine) | SSH, Screen Sharing, ping |
    if from == Admin && [SSH, SCREEN_SHARING, PING].contains(&probe) {
        return true;
    }
    // | laptop | server, mini | SSH, ping, and the ports a service lists |
    if from == Laptop && matches!(to, Server | Mini) && [SSH, PING, A_SERVICE].contains(&probe) {
        return true;
    }
    // | server ↔ server, mini ↔ mini, mini ↔ server | the ports each service lists |
    if matches!(
        (from, to),
        (Server, Server) | (Mini, Mini) | (Mini, Server) | (Server, Mini)
    ) && probe == A_SERVICE
    {
        return true;
    }
    false
}

/// Every probe the tests send: each kind the table names, and two it names nowhere.
pub const PROBES: [Probe; 6] = [
    SSH,
    SCREEN_SHARING,
    PING,
    A_SERVICE,
    Probe::Tcp(80),
    Probe::Udp(53),
];

/// Whether some row lets either machine open anything to the other: the pair has a
/// session at all (policy §2) and is not refused as "the peer may not talk" (§3.2).
pub fn may_talk(a: Role, b: Role) -> bool {
    PROBES
        .iter()
        .any(|p| allowed(a, b, *p) || allowed(b, a, *p))
}
