//! One multiplexed SSH session per node, four commands, raw output back.
//! Nothing is parsed here; `core::checks::ssh` judges the text.

use openssh::{KnownHosts, Session, SessionBuilder, Stdio};
use remnawave_healthcheck_core::checks::dns::{
    DOH, DnsFacts, DnsPlan, DohProbe, MARK, PlainProbe, TCP, UDP,
};
use remnawave_healthcheck_core::checks::ssh::{PORT80_CLOSED, PORT80_OPEN};
use remnawave_healthcheck_core::model::{HostFacts, SshOutcome};
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tempfile::NamedTempFile;

#[derive(Debug, Clone)]
pub struct SshConfig {
    /// `None`: no `-o User` is passed and ssh's own config decides.
    pub user: Option<String>,
    pub port: u16,
    /// Private key text; `None` leaves key selection to ssh-agent / `~/.ssh`.
    pub private_key: Option<String>,
    /// `known_hosts` text; `None` means `StrictHostKeyChecking=accept-new`.
    pub known_hosts: Option<String>,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    /// Directory acme.sh keeps its per-domain configuration in.
    pub acme_dir: String,
}

/// Holds the key and `known_hosts` files for the length of a run; both are
/// removed when it is dropped.
pub struct SshRunner {
    config: SshConfig,
    key_file: Option<NamedTempFile>,
    known_hosts_file: Option<NamedTempFile>,
}

impl SshRunner {
    pub fn new(config: SshConfig) -> anyhow::Result<Self> {
        let key_file =
            config.private_key.as_deref().map(secret_file).transpose()?;
        let known_hosts_file =
            config.known_hosts.as_deref().map(secret_file).transpose()?;
        Ok(Self {
            config,
            key_file,
            known_hosts_file,
        })
    }

    pub async fn gather(
        &self,
        address: &str,
        domain: Option<&str>,
        plan: DnsPlan,
    ) -> SshOutcome {
        let session = match self.connect(address).await {
            Ok(s) => s,
            Err(e) => return SshOutcome::Unreachable(error_detail(&e)),
        };
        let cmds = Commands::new(&self.config.acme_dir, domain);
        let t = self.config.command_timeout;
        let dns = DnsCommands::new(&plan, t);
        let (docker_ps, unhealthy, listening, renewal, cascades, xray) = tokio::join!(
            run(&session, address, &cmds.docker_ps, t),
            run(&session, address, &cmds.unhealthy, t),
            run(&session, address, &cmds.listening, t),
            run(&session, address, &cmds.renewal, t),
            run_planned(&session, address, dns.cascades.as_deref(), t),
            run_planned(&session, address, dns.xray.as_deref(), t),
        );
        let cert = match &cmds.cert {
            Some(c) => Some(run(&session, address, c, t).await),
            None => None,
        };
        SshOutcome::Reached(Box::new(HostFacts {
            docker_ps,
            unhealthy,
            listening,
            cert,
            renewal,
            dns: DnsFacts {
                plan,
                cascades,
                xray,
            },
        }))
    }

    async fn connect(&self, address: &str) -> Result<Session, openssh::Error> {
        let mut b = SessionBuilder::default();
        if let Some(user) = &self.config.user {
            b.user(user.clone());
        }
        b.port(self.config.port)
            .connect_timeout(self.config.connect_timeout);
        match &self.known_hosts_file {
            Some(f) => {
                b.known_hosts_check(KnownHosts::Strict)
                    .user_known_hosts_file(f.path());
            }
            None => {
                b.known_hosts_check(KnownHosts::Add);
            }
        }
        if let Some(k) = &self.key_file {
            b.keyfile(k.path());
        }
        b.connect(address).await
    }
}

/// A `0600` temp file holding a secret, with the trailing newline OpenSSH
/// requires of a private key.
fn secret_file(content: &str) -> anyhow::Result<NamedTempFile> {
    let mut f = tempfile::Builder::new()
        .prefix("rwhc-")
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile()?;
    f.write_all(content.as_bytes())?;
    if !content.ends_with('\n') {
        f.write_all(b"\n")?;
    }
    f.flush()?;
    Ok(f)
}

/// The same command through `sudo` and without, for a login that may already
/// talk to the docker socket.
fn sudo_or_not(command: &str) -> String {
    format!("sudo {command} 2>/dev/null || {command}")
}

fn quote(value: &str) -> String {
    shlex::try_quote(value)
        .map_or_else(|_| "''".to_string(), std::borrow::Cow::into_owned)
}

/// The remote commands, every configured value quoted at its insertion point.
/// No nested `sh -c`: one shell level, one quoting level.
pub(crate) struct Commands {
    pub docker_ps: String,
    pub unhealthy: String,
    pub listening: String,
    pub renewal: String,
    pub cert: Option<String>,
}

impl Commands {
    pub(crate) fn new(acme_dir: &str, domain: Option<&str>) -> Self {
        let acme = quote(acme_dir);
        let find_cmd = format!(
            "find {acme} -mindepth 2 -maxdepth 2 -name '*.conf' \
             -exec grep -HE 'Le_NextRenewTimeStr|Le_Webroot' {{}} +"
        );
        Self {
            docker_ps: sudo_or_not(
                "docker ps --format '{{.Names}}\\t{{.State}}'",
            ),
            unhealthy: sudo_or_not(
                "docker ps --filter health=unhealthy --format '{{.Names}}'",
            ),
            listening: sudo_or_not("ss -ltn"),
            renewal: format!(
                "{}; (sudo ufw status 2>/dev/null || ufw status 2>/dev/null) \
                 | grep -qE '^80/tcp' && echo {PORT80_OPEN} || echo {PORT80_CLOSED}",
                sudo_or_not(&find_cmd)
            ),
            cert: domain.map(|d| {
                let d = quote(d);
                format!(
                    "echo | openssl s_client -connect {d}:443 -servername {d} 2>/dev/null | openssl x509 -noout -enddate"
                )
            }),
        }
    }
}

/// The two DNS commands of a node's plan; `None` where the plan asks
/// nothing. The query command is the one place a shell is nested: `/dev/udp`
/// and `/dev/tcp` are bash's, `timeout` has to cover the connect too, and
/// `printf` with `\xHH` is bash's. A plain step's script holds only an
/// address and escapes made here. A DoH step's script holds the server's
/// URL from the panel: it is quoted inside the script, and the script is
/// quoted again as a whole.
pub(crate) struct DnsCommands {
    pub cascades: Option<String>,
    pub xray: Option<String>,
}

impl DnsCommands {
    /// The longest one reply is waited for, before the command's budget is
    /// shared out among its queries.
    const REPLY_WAIT: Duration = Duration::from_secs(3);
    /// The most a DoH step passes on: the largest DNS message, then the
    /// newline and the three digits of the HTTP status.
    const DOH_OUTPUT_MAX: usize = u16::MAX as usize + 4;

    pub(crate) fn new(plan: &DnsPlan, budget: Duration) -> Self {
        let cascades = (!plan.cascades.is_empty()).then(|| {
            plan.cascades
                .iter()
                .enumerate()
                .map(|(index, cascade)| {
                    let host = quote(&cascade.host);
                    format!("echo '{MARK}{index}'; getent ahosts {host}")
                })
                .collect::<Vec<_>>()
                .join("; ")
        });
        let asks_xray = !plan.plain.is_empty() || !plan.doh.is_empty();
        let xray = asks_xray.then(|| Self::queries(plan, budget));
        Self { cascades, xray }
    }

    /// Every plain probe over UDP and then over TCP, then every DoH probe,
    /// one query at a time. Each waits its share of the budget at most, with
    /// one share kept back, so a node where every server is silent still
    /// finishes inside it.
    fn queries(plan: &DnsPlan, budget: Duration) -> String {
        let steps = plan.plain.len() * 2 + plan.doh.len() + 1;
        let shares = u32::try_from(steps).unwrap_or(u32::MAX);
        let wait = Self::REPLY_WAIT.min(budget / shares).as_secs_f64();
        let plain_steps =
            plan.plain.iter().enumerate().flat_map(|(index, probe)| {
                [
                    Self::query(
                        &format!("{index} {UDP}"),
                        wait,
                        &Self::udp(probe),
                    ),
                    Self::query(
                        &format!("{index} {TCP}"),
                        wait,
                        &Self::tcp(probe),
                    ),
                ]
            });
        let doh_steps = plan.doh.iter().enumerate().map(|(index, probe)| {
            Self::doh(&format!("{index} {DOH}"), wait, probe)
        });
        plain_steps.chain(doh_steps).collect::<Vec<_>>().join("; ")
    }

    fn query(key: &str, wait: f64, script: &str) -> String {
        let script = quote(script);
        format!(
            "echo '{MARK}{key}'; timeout {wait:.3} bash -c {script} 2>/dev/null \
             | od -An -v -tx1"
        )
    }

    /// One datagram out, the first datagram back.
    fn udp(probe: &PlainProbe) -> String {
        let (ip, port) = (probe.server.ip(), probe.server.port());
        let payload = Self::escaped(&probe.udp_payload());
        format!(
            "exec 3<>/dev/udp/{ip}/{port} && printf '{payload}' >&3 \
             && dd bs=65535 count=1 <&3"
        )
    }

    /// The framed query out; back, the two length bytes are read and
    /// dropped, then exactly that many bytes, so the command ends with the
    /// reply instead of waiting for the server to close.
    fn tcp(probe: &PlainProbe) -> String {
        let (ip, port) = (probe.server.ip(), probe.server.port());
        let payload = Self::escaped(&probe.tcp_payload());
        format!(
            "exec 3<>/dev/tcp/{ip}/{port} && printf '{payload}' >&3 \
             && set -- $(dd bs=1 count=2 <&3 | od -An -tu1) \
             && dd bs=1 count=$(($1 * 256 + $2)) <&3"
        )
    }

    /// The query posted as Xray posts it (RFC 8484). curl writes the HTTP
    /// status after the body, so an answer without a body still says
    /// something; its own error line, if it gives up, joins the section
    /// through `2>&1`. `--max-time` bounds the whole request, the name of
    /// the server included. `--globoff` keeps curl from expanding `[1-9]`
    /// and `{a,b}` of a URL into many requests, which Xray does not do.
    /// `head -c` passes on no more than a DNS message: a longer body loses
    /// its status and reads as garbled.
    fn doh(key: &str, wait: f64, probe: &DohProbe) -> String {
        let payload = Self::escaped(&probe.payload());
        let url = quote(probe.server.url().as_str());
        let limit = Self::DOH_OUTPUT_MAX;
        let script = format!(
            "printf '{payload}' | curl -sS --globoff --max-time {wait:.3} \
             -H 'content-type: application/dns-message' \
             -H 'accept: application/dns-message' \
             --data-binary @- -w '\\n%{{http_code}}' {url} \
             | head -c {limit} | od -An -v -tx1"
        );
        let script = quote(&script);
        format!("echo '{MARK}{key}'; bash -c {script} 2>&1")
    }

    fn escaped(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "\\x{byte:02x}");
            text
        })
    }
}

/// A command the DNS plan may leave out: no command, no channel, no output.
async fn run_planned(
    session: &Session,
    address: &str,
    command: Option<&str>,
    timeout: Duration,
) -> String {
    match command {
        Some(command) => run(session, address, command, timeout).await,
        None => String::new(),
    }
}

/// Run one command as a channel of the session; the output, or the reason
/// there is none, as text for the checks.
async fn run(
    session: &Session,
    address: &str,
    command: &str,
    timeout: Duration,
) -> String {
    let mut cmd = session.raw_command(command);
    cmd.stdin(Stdio::null());
    let text = match tokio::time::timeout(timeout, cmd.output()).await {
        Err(_) => "ssh timeout".to_string(),
        Ok(Err(e)) => format!("ssh error: {}", error_detail(&e)),
        Ok(Ok(out)) => {
            let mut t = String::from_utf8_lossy(&out.stdout).into_owned();
            t.push_str(&String::from_utf8_lossy(&out.stderr));
            t
        }
    };
    tracing::debug!(address, command, output = %text, "ssh");
    text
}

/// What went wrong in ssh's own words: the deepest source's last non-empty
/// line, capped so it fits an alert.
fn error_detail(err: &openssh::Error) -> String {
    let deepest =
        std::iter::successors(Some(err as &dyn std::error::Error), |e| {
            e.source()
        })
        .last()
        .unwrap_or(err);
    let text = deepest.to_string();
    let reason = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let reason = if reason.is_empty() {
        err.to_string()
    } else {
        reason.to_string()
    };
    reason.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACME_WITH_SPACE: &str = "/home/deploy/my acme";
    const KEY: &str = "-----BEGIN KEY-----\nabc\n-----END KEY-----";

    fn dns_plan(host: &str) -> DnsPlan {
        DnsPlan {
            cascades: vec![
                remnawave_healthcheck_core::checks::dns::CascadeName {
                    host: host.into(),
                    tags: vec!["TO_EXIT".into()],
                },
            ],
            plain: vec![PlainProbe {
                server: "77.88.8.8:53".parse().unwrap(),
                name: "youtube.com".parse().unwrap(),
            }],
            doh: Vec::new(),
        }
    }

    fn doh_plan(urls: &[&str]) -> DnsPlan {
        let doh = urls
            .iter()
            .map(|url| DohProbe {
                server: url.parse().unwrap(),
                name: "youtube.com".parse().unwrap(),
            })
            .collect();
        DnsPlan {
            cascades: Vec::new(),
            plain: Vec::new(),
            doh,
        }
    }

    /// The words of the script a DoH step runs under `bash -c`, after both
    /// shells have unquoted it.
    fn doh_script_words(command: &str) -> Vec<String> {
        let (_mark, step) = command.split_once("; ").unwrap();
        let step = shlex::split(step).unwrap();
        let [bash, flag, script, redirect] = step.as_slice() else {
            panic!("not `bash -c <script> 2>&1`: {step:?}");
        };
        assert_eq!([bash, flag, redirect], ["bash", "-c", "2>&1"]);
        shlex::split(script).unwrap()
    }

    #[test]
    fn an_empty_dns_plan_runs_no_dns_command() {
        let sut =
            DnsCommands::new(&DnsPlan::default(), Duration::from_secs(30));

        assert!(sut.cascades.is_none() && sut.xray.is_none());
    }

    #[test]
    fn a_cascade_host_reaches_getent_as_one_word_after_its_mark() {
        let sut = DnsCommands::new(&dns_plan("a b'c"), Duration::from_secs(30));

        let command = sut.cascades.unwrap();
        let (mark, lookup) = command.split_once("; ").unwrap();
        assert_eq!(mark, format!("echo '{MARK}0'"));
        assert_eq!(
            shlex::split(lookup).unwrap(),
            ["getent", "ahosts", "a b'c"]
        );
    }

    #[test]
    fn each_query_runs_under_timeout_with_the_payload_escaped() {
        let plan = dns_plan("app.example.net");

        let sut = DnsCommands::new(&plan, Duration::from_secs(30));

        let command = sut.xray.unwrap();
        let first_byte = format!("\\x{:02x}", plan.plain[0].udp_payload()[0]);
        assert!(
            command.contains(&format!("echo '{MARK}0 {UDP}'")),
            "{command}"
        );
        assert!(
            command.contains(&format!("echo '{MARK}0 {TCP}'")),
            "{command}"
        );
        assert!(command.contains("timeout 3.000 bash -c"), "{command}");
        assert!(command.contains("/dev/udp/77.88.8.8/53"), "{command}");
        assert!(command.contains("/dev/tcp/77.88.8.8/53"), "{command}");
        assert!(command.contains(&first_byte), "{command}");
    }

    #[test]
    fn a_doh_query_posts_the_payload_to_the_server_as_xray_does() {
        let plan = doh_plan(&["https+local://1.1.1.1/dns-query"]);

        let sut = DnsCommands::new(&plan, Duration::from_secs(30));

        let command = sut.xray.unwrap();
        assert!(
            command.starts_with(&format!("echo '{MARK}0 {DOH}'; ")),
            "{command}"
        );
        let words = doh_script_words(&command);
        assert!(words[1].starts_with("\\x68\\x63"), "{}", words[1]);
        assert_eq!(
            words[..1].iter().chain(&words[2..]).collect::<Vec<_>>(),
            [
                "printf",
                "|",
                "curl",
                "-sS",
                "--globoff",
                "--max-time",
                "3.000",
                "-H",
                "content-type: application/dns-message",
                "-H",
                "accept: application/dns-message",
                "--data-binary",
                "@-",
                "-w",
                "\\n%{http_code}",
                "https://1.1.1.1/dns-query",
                "|",
                "head",
                "-c",
                "65539",
                "|",
                "od",
                "-An",
                "-v",
                "-tx1",
            ]
        );
    }

    #[test]
    fn a_hostile_doh_url_reaches_curl_as_one_word() {
        let url = "https://1.1.1.1/q'$(touch x)\"y";
        let plan = doh_plan(&[url]);
        let expected = plan.doh[0].server.url().as_str().to_owned();

        let sut = DnsCommands::new(&plan, Duration::from_secs(30));

        let words = doh_script_words(&sut.xray.unwrap());
        assert!(words.contains(&expected), "{words:?}");
        assert!(expected.contains("'$(touch"), "{expected}");
    }

    #[test]
    fn doh_queries_take_a_share_of_the_budget_each() {
        let plan = DnsPlan {
            doh: doh_plan(&[
                "https+local://1.1.1.1/dns-query",
                "https+local://8.8.8.8/dns-query",
            ])
            .doh,
            ..dns_plan("app.example.net")
        };

        let sut = DnsCommands::new(&plan, Duration::from_secs(3));

        let command = sut.xray.unwrap();
        assert!(command.contains("timeout 0.600 bash -c"), "{command}");
        assert!(command.contains("--max-time 0.600"), "{command}");
    }

    #[test]
    fn a_short_command_budget_is_shared_among_the_queries() {
        let sut = DnsCommands::new(
            &dns_plan("app.example.net"),
            Duration::from_secs(3),
        );

        let command = sut.xray.unwrap();
        assert!(command.contains("timeout 1.000 bash -c"), "{command}");
    }

    #[test]
    fn a_configured_path_is_quoted_wherever_it_appears() {
        let commands = Commands::new(ACME_WITH_SPACE, None);

        assert!(
            commands
                .renewal
                .starts_with("sudo find '/home/deploy/my acme' -mindepth 2"),
            "{}",
            commands.renewal
        );
        assert!(
            commands.renewal.contains("|| find '/home/deploy/my acme'"),
            "{}",
            commands.renewal
        );
    }

    #[test]
    fn the_renewal_command_reports_whether_port_80_is_reachable() {
        let commands = Commands::new(ACME_WITH_SPACE, None);

        assert!(
            commands.renewal.contains("|| ufw status"),
            "{}",
            commands.renewal
        );
        assert!(
            commands.renewal.contains(PORT80_OPEN)
                && commands.renewal.contains(PORT80_CLOSED)
        );
    }

    /// A nested shell would undo the quoting above, so no command may spawn one.
    #[test]
    fn no_command_nests_a_shell() {
        let commands = Commands::new(ACME_WITH_SPACE, Some("beta.example.com"));

        for cmd in [
            &commands.docker_ps,
            &commands.unhealthy,
            &commands.listening,
            &commands.renewal,
            commands.cert.as_ref().unwrap(),
        ] {
            assert!(!cmd.contains("sh -c"), "{cmd}");
        }
    }

    #[test]
    fn a_node_with_a_domain_is_asked_for_its_certificate() {
        let commands =
            Commands::new("/root/.acme.sh", Some("beta.example.com"));

        assert!(
            commands
                .cert
                .as_deref()
                .unwrap()
                .contains("-servername beta.example.com")
        );
    }

    #[test]
    fn a_node_without_a_domain_has_no_certificate_command() {
        let commands = Commands::new("/root/.acme.sh", None);

        assert!(commands.cert.is_none());
    }

    #[test]
    fn a_hostile_domain_cannot_break_out_of_the_command() {
        let commands = Commands::new("/root/.acme.sh", Some("x; id #"));

        assert!(
            commands
                .cert
                .as_deref()
                .unwrap()
                .contains("-connect 'x; id #':443"),
            "{:?}",
            commands.cert
        );
    }

    #[test]
    fn a_secret_file_is_readable_only_by_its_owner() {
        let file = secret_file(KEY).unwrap();

        let mode = std::fs::metadata(file.path()).unwrap().permissions().mode()
            & 0o777;

        assert_eq!(mode, 0o600);
    }

    /// ssh rejects a key whose last line is not terminated.
    #[test]
    fn a_secret_file_ends_with_a_newline() {
        let file = secret_file(KEY).unwrap();

        let text = std::fs::read_to_string(file.path()).unwrap();

        assert!(text.ends_with("-----END KEY-----\n"));
    }

    #[test]
    fn a_secret_file_vanishes_with_the_runner() {
        let file = secret_file(KEY).unwrap();
        let path = file.path().to_path_buf();

        drop(file);

        assert!(!path.exists(), "the key file must vanish with the runner");
    }

    #[test]
    fn a_failed_connection_is_reported_in_sshs_own_words() {
        let error = openssh::Error::Connect(std::io::Error::other(
            "warming up\nPermission denied (publickey).\n",
        ));

        let detail = error_detail(&error);

        assert_eq!(detail, "Permission denied (publickey).");
    }

    #[test]
    fn a_long_connection_error_is_cut_to_a_readable_length() {
        let error =
            openssh::Error::Connect(std::io::Error::other("x".repeat(500)));

        let detail = error_detail(&error);

        assert_eq!(detail.chars().count(), 120);
    }

    #[tokio::test]
    #[ignore = "needs the ssh binary and a host that refuses port 22"]
    async fn an_unreachable_host_yields_a_reason_from_the_real_transport() {
        let sut = SshRunner::new(SshConfig {
            user: Some("root".into()),
            port: 22,
            private_key: None,
            known_hosts: None,
            connect_timeout: Duration::from_secs(3),
            command_timeout: Duration::from_secs(3),
            acme_dir: "/root/.acme.sh".into(),
        })
        .unwrap();

        let outcome = sut.gather("127.0.0.1", None, DnsPlan::default()).await;

        match outcome {
            SshOutcome::Unreachable(reason) => assert_ne!(reason, ""),
            SshOutcome::Reached(_) => {
                panic!("a host with no sshd is unreachable")
            }
        }
    }
}
