//! Configuration from flags and environment. Every value is both a flag and a
//! variable; `--help` prints the whole table with defaults.

use crate::judge::Judge;
use anyhow::{Context, Result, bail};
use clap::Parser;
use remnawave_healthcheck_core::checks::dns::ProbeNames;
use remnawave_healthcheck_core::checks::edge::ExpectedEdges;
use remnawave_healthcheck_core::checks::geo::GeoChecker;
use remnawave_healthcheck_core::checks::panel::{
    PanelChecker, UnmonitoredInbounds,
};
use remnawave_healthcheck_core::checks::ssh::SshChecker;
use remnawave_healthcheck_core::checks::usage::{DropRatio, UsageChecker};
use remnawave_healthcheck_core::checks::youtube::ExpectedYoutube;
use remnawave_healthcheck_io::probe::{DOWNLOAD_SILENCE, DownloadTarget};
use remnawave_healthcheck_io::{Hwid, SshConfig};
use std::num::{NonZeroU16, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

/// Health checker for a Remnawave installation. Keeps no inventory: nodes,
/// channels and expected exits all come from the panel.
#[derive(Debug, Parser)]
#[command(name = "remnawave-healthcheck", version)]
#[allow(clippy::struct_excessive_bools)]
pub struct Args {
    /// Base URL of the panel, e.g. <https://panel.example.com>
    #[arg(long, env = "REMNAWAVE_PANEL_URL")]
    pub panel_url: String,
    /// API token created in the panel (an admin login JWT will not work)
    #[arg(long, env = "REMNAWAVE_API_TOKEN", hide_env_values = true)]
    pub api_token: String,
    /// Numeric id of the monitoring user
    #[arg(long, env = "REMNAWAVE_USER_ID")]
    pub user_id: u64,

    #[arg(long, env = "TELEGRAM_BOT_TOKEN", hide_env_values = true)]
    pub telegram_bot_token: Option<String>,
    #[arg(long, env = "TELEGRAM_CHAT_ID", allow_hyphen_values = true)]
    pub telegram_chat_id: Option<String>,
    /// `message_thread_id` of a supergroup topic
    #[arg(long, env = "TELEGRAM_THREAD_ID")]
    pub telegram_thread_id: Option<i64>,

    /// Private key text; empty → ssh-agent / ~/.ssh decide
    #[arg(long, env = "SSH_PRIVATE_KEY", hide_env_values = true)]
    pub ssh_private_key: Option<String>,
    /// User on the nodes; unset -> root when a private key is given,
    /// otherwise ssh decides (config or the current user)
    #[arg(long, env = "SSH_USER")]
    pub ssh_user: Option<String>,
    #[arg(long, env = "SSH_PORT", default_value_t = 22)]
    pub ssh_port: u16,
    /// `known_hosts` text; set → StrictHostKeyChecking=yes, empty → accept-new
    #[arg(long, env = "SSH_KNOWN_HOSTS", hide_env_values = true)]
    pub ssh_known_hosts: Option<String>,
    #[arg(long, env = "SSH_CONNECT_TIMEOUT_SECS", default_value_t = 10)]
    pub ssh_connect_timeout_secs: u64,
    #[arg(long, env = "SSH_COMMAND_TIMEOUT_SECS", default_value_t = 30)]
    pub ssh_command_timeout_secs: u64,

    /// hwid of a device registered for the monitoring user
    #[arg(long, env = "REMNAWAVE_HWID")]
    pub hwid: Option<String>,
    #[arg(long, env = "REMNAWAVE_DEVICE_OS", default_value = "linux")]
    pub device_os: String,
    #[arg(long, env = "REMNAWAVE_DEVICE_OS_VERSION", default_value = "1")]
    pub device_os_version: String,
    #[arg(
        long,
        env = "REMNAWAVE_DEVICE_MODEL",
        default_value = "remnawave-healthcheck"
    )]
    pub device_model: String,

    /// Tunnels probed at once
    #[arg(long, env = "REMNAWAVE_CONCURRENCY", default_value_t = 8)]
    pub concurrency: usize,
    #[arg(long, env = "REMNAWAVE_PROBE_TIMEOUT_SECS", default_value_t = 22)]
    pub probe_timeout_secs: u64,
    /// Endpoint that echoes the caller's IP, asked through each tunnel
    #[arg(
        long,
        env = "REMNAWAVE_ECHO_URL",
        default_value = "https://api.ipify.org"
    )]
    pub echo_url: String,
    /// File downloaded through each tunnel that came out, to catch a path
    /// that freezes or throttles a transfer after its first packets
    #[arg(
        long,
        env = "REMNAWAVE_DOWNLOAD_URL",
        default_value = "https://speed.cloudflare.com/__down?bytes=1048576"
    )]
    pub download_url: String,
    /// Bound on each whole download; one with no byte for 10 s stops sooner
    #[arg(long, env = "REMNAWAVE_DOWNLOAD_TIMEOUT_SECS", default_value_t = 30)]
    pub download_timeout_secs: u64,
    /// Downloads through each tunnel, one after another, each on a
    /// connection of its own; one that goes wrong warns
    #[arg(long, env = "REMNAWAVE_DOWNLOAD_ATTEMPTS", default_value = "3")]
    pub download_attempts: NonZeroUsize,
    /// Container the node's Xray runs in
    #[arg(long, env = "REMNAWAVE_NODE_CONTAINER", default_value = "remnanode")]
    pub node_container: String,
    /// Directory acme.sh keeps its per-domain configuration in
    #[arg(long, env = "REMNAWAVE_ACME_DIR", default_value = "/root/.acme.sh")]
    pub acme_dir: String,
    /// Warn this many days before a certificate expires (nodes, panel, subscription host, TLS channels)
    #[arg(long, env = "REMNAWAVE_CERT_WARN_DAYS", default_value_t = 14)]
    pub cert_warn_days: u32,
    /// Warn when the 1-minute load exceeds factor × cpus
    #[arg(long, env = "REMNAWAVE_LOAD_WARN_FACTOR", default_value_t = 2.0)]
    pub load_warn_factor: f64,
    #[arg(long, env = "REMNAWAVE_MEM_FREE_WARN_PCT", default_value_t = 10)]
    pub mem_free_warn_pct: u8,
    /// Warn at or above this geocheck reputation risk. proxycheck.io scores a
    /// plain datacentre address 33 and adds to that when it detects a VPN, so
    /// 60 is above what a healthy exit node scores and below the next step up.
    #[arg(long, env = "REMNAWAVE_REPUTATION_WARN_RISK", default_value_t = 60)]
    pub reputation_warn_risk: u32,
    #[arg(long, env = "REMNAWAVE_GEOCHECK_TIMEOUT_SECS", default_value_t = 90)]
    pub geocheck_timeout_secs: u64,
    #[arg(long, env = "REMNAWAVE_XRAY_CACHE", default_value = ".xray-cache")]
    pub xray_cache: PathBuf,
    #[arg(long, env = "REMNAWAVE_PANEL_TIMEOUT_SECS", default_value_t = 30)]
    pub panel_timeout_secs: u64,
    /// Warn when yesterday fell below this share of the median of the seven
    /// days before it (users on a node clients enter, traffic on every node)
    #[arg(long, env = "REMNAWAVE_USAGE_DROP_RATIO", default_value_t = 0.5)]
    pub usage_drop_ratio: f64,
    /// Users a node must usually have for a drop in them to be judged
    #[arg(long, env = "REMNAWAVE_USAGE_MIN_USERS", default_value_t = 10)]
    pub usage_min_users: u64,
    /// Bytes a node must usually carry a day for a drop to be judged (1 GiB)
    #[arg(
        long,
        env = "REMNAWAVE_USAGE_MIN_BYTES",
        default_value_t = 1_073_741_824
    )]
    pub usage_min_bytes: u64,
    /// Bytes a user must use on a node in a day to count there (10 MiB):
    /// leaves out stray connections; the monitoring user may count as one
    /// user on nodes its channels enter
    #[arg(
        long,
        env = "REMNAWAVE_USAGE_USER_MIN_BYTES",
        default_value_t = 10_485_760
    )]
    pub usage_user_min_bytes: u64,
    /// Per request to an AI service or YouTube, asked through a tunnel
    #[arg(long, env = "REMNAWAVE_SERVICE_TIMEOUT_SECS", default_value_t = 15)]
    pub service_timeout_secs: u64,

    /// Skip node-side checks over SSH
    #[arg(long, env = "REMNAWAVE_NO_SSH")]
    pub no_ssh: bool,
    /// Skip channel probing (no Xray is downloaded or started)
    #[arg(long, env = "REMNAWAVE_NO_CHANNELS")]
    pub no_channels: bool,
    /// Skip geocheck jobs
    #[arg(long, env = "REMNAWAVE_NO_GEOCHECK")]
    pub no_geocheck: bool,
    /// Skip xhttp path probes
    #[arg(long, env = "REMNAWAVE_NO_XHTTP")]
    pub no_xhttp: bool,
    /// Country YouTube should place each exit in: `<node>=<code>` pairs
    /// separated by commas, node names as the panel shows them. With RU
    /// expected, a YouTube Premium refusal is not counted
    #[arg(long, env = "REMNAWAVE_EXPECTED_YOUTUBE", default_value = "")]
    pub expected_youtube: String,
    /// Addresses each CDN channel's edge name is known to resolve to:
    /// `<host>=<address>|<address>` pairs separated by commas. Each name is
    /// resolved the way a mobile subscriber in Russia gets it, and an
    /// address outside its list warns
    #[arg(long, env = "REMNAWAVE_EXPECTED_EDGE", default_value = "")]
    pub expected_edge: String,
    /// Inbounds that serve no channel of the monitoring user by design, such
    /// as a private one: tags separated by commas. Each is named in an OK row
    /// instead of a warning
    #[arg(long, env = "REMNAWAVE_UNMONITORED_INBOUNDS", default_value = "")]
    pub unmonitored_inbounds: String,
    /// Names the Xray DNS servers of each node are asked about over UDP and
    /// over TCP from the node itself, separated by commas. A UDP answer that
    /// differs from the TCP one warns. Empty asks nothing
    #[arg(
        long,
        env = "REMNAWAVE_DNS_PROBE_NAMES",
        default_value = "youtube.com,whatsapp.com,instagram.com"
    )]
    pub dns_probe_names: String,
    /// Skip the download through each tunnel
    #[arg(long, env = "REMNAWAVE_NO_DOWNLOAD")]
    pub no_download: bool,
    /// Skip asking AI services and YouTube Premium through a tunnel per exit
    #[arg(long, env = "REMNAWAVE_NO_SERVICES")]
    pub no_services: bool,
    /// Skip the usage trend from the panel's per-day history
    #[arg(long, env = "REMNAWAVE_NO_USAGE")]
    pub no_usage: bool,
    /// Skip looking up the panel's newest release on GitHub
    #[arg(long, env = "REMNAWAVE_NO_UPSTREAM")]
    pub no_upstream: bool,
    /// Token for the GitHub API: without one the release lookup shares an
    /// allowance of 60 requests an hour with everything else on the runner's
    /// address. Every Actions run already has `GITHUB_TOKEN`.
    #[arg(long, env = "GITHUB_TOKEN", hide_env_values = true)]
    pub github_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Telegram {
    pub bot_token: String,
    pub chat_id: String,
    pub thread_id: Option<i64>,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Config {
    pub panel_url: String,
    pub api_token: String,
    pub user_id: u64,
    pub telegram: Option<Telegram>,
    pub ssh: SshConfig,
    /// What each node's Xray DNS is asked about.
    pub dns_probe_names: ProbeNames,
    pub hwid: Option<Hwid>,
    pub concurrency: usize,
    pub probe_timeout: Duration,
    echo_url: reqwest::Url,
    echo_port: NonZeroU16,
    /// `None` with `--no-download`.
    pub download: Option<DownloadTarget>,
    pub xray_cache: PathBuf,
    pub panel_timeout: Duration,
    pub geocheck_timeout: Duration,
    pub tls_timeout: Duration,
    pub edge_timeout: Duration,
    pub xhttp_timeout: Duration,
    pub service_timeout: Duration,
    pub usage_user_min_bytes: u64,
    pub judge: Judge,
    pub no_ssh: bool,
    pub no_channels: bool,
    pub no_geocheck: bool,
    pub no_xhttp: bool,
    pub no_services: bool,
    pub no_usage: bool,
    pub no_upstream: bool,
    pub github_token: Option<String>,
    pub run_url: Option<String>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.trim().is_empty())
}

impl Config {
    pub fn from_args(args: Args) -> Result<Self> {
        let echo_url: reqwest::Url =
            expectation(&args.echo_url, "REMNAWAVE_ECHO_URL")?;
        let echo_port = echo_url
            .port_or_known_default()
            .filter(|_| matches!(echo_url.scheme(), "http" | "https"))
            .and_then(NonZeroU16::new)
            .context("REMNAWAVE_ECHO_URL must be an HTTP or HTTPS URL with a nonzero port")?;
        let download_url = parse_download_url(&args)?;
        let download = download(&args, &download_url);
        let judge = judge(&args, download_url)?;
        let dns_probe_names: ProbeNames =
            expectation(&args.dns_probe_names, "REMNAWAVE_DNS_PROBE_NAMES")?;
        let telegram = match (
            non_empty(args.telegram_bot_token),
            non_empty(args.telegram_chat_id),
        ) {
            (Some(bot_token), Some(chat_id)) => Some(Telegram {
                bot_token,
                chat_id,
                thread_id: args.telegram_thread_id,
            }),
            (None, None) => None,
            _ => bail!(
                "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set together, or neither"
            ),
        };
        if args.concurrency == 0 {
            bail!("REMNAWAVE_CONCURRENCY must be at least 1");
        }
        let hwid = non_empty(args.hwid).map(|hwid| Hwid {
            hwid,
            os: args.device_os.clone(),
            os_version: args.device_os_version.clone(),
            model: args.device_model.clone(),
        });
        let ssh_private_key = non_empty(args.ssh_private_key);
        // An explicit key without a user means a bare CI runner: root is the
        // only sensible login. Neither set -> ssh's own config decides.
        let ssh_user = non_empty(args.ssh_user)
            .or_else(|| ssh_private_key.is_some().then(|| "root".to_string()));
        Ok(Self {
            panel_url: args.panel_url,
            api_token: args.api_token,
            user_id: args.user_id,
            telegram,
            ssh: SshConfig {
                user: ssh_user,
                port: args.ssh_port,
                private_key: ssh_private_key,
                known_hosts: non_empty(args.ssh_known_hosts),
                connect_timeout: Duration::from_secs(
                    args.ssh_connect_timeout_secs,
                ),
                command_timeout: Duration::from_secs(
                    args.ssh_command_timeout_secs,
                ),
                acme_dir: args.acme_dir.clone(),
            },
            dns_probe_names,
            hwid,
            concurrency: args.concurrency,
            probe_timeout: Duration::from_secs(args.probe_timeout_secs),
            echo_url,
            echo_port,
            download,
            xray_cache: args.xray_cache,
            panel_timeout: Duration::from_secs(args.panel_timeout_secs),
            geocheck_timeout: Duration::from_secs(args.geocheck_timeout_secs),
            tls_timeout: Duration::from_secs(10),
            edge_timeout: Duration::from_secs(10),
            xhttp_timeout: Duration::from_secs(6),
            service_timeout: Duration::from_secs(args.service_timeout_secs),
            usage_user_min_bytes: args.usage_user_min_bytes,
            judge,
            no_ssh: args.no_ssh,
            no_channels: args.no_channels,
            no_geocheck: args.no_geocheck,
            no_xhttp: args.no_xhttp,
            no_services: args.no_services,
            no_usage: args.no_usage,
            no_upstream: args.no_upstream,
            github_token: non_empty(args.github_token),
            run_url: github_run_url(|k| std::env::var(k).ok()),
        })
    }

    pub fn echo_url(&self) -> &reqwest::Url {
        &self.echo_url
    }

    pub const fn echo_port(&self) -> NonZeroU16 {
        self.echo_port
    }
}

/// What to download through each tunnel, or `None` with `--no-download`.
fn download(args: &Args, url: &reqwest::Url) -> Option<DownloadTarget> {
    (!args.no_download).then(|| DownloadTarget {
        url: url.clone(),
        total: Duration::from_secs(args.download_timeout_secs),
        silence: DOWNLOAD_SILENCE,
        attempts: args.download_attempts,
    })
}

/// The settings that decide a verdict, each refused with its variable named.
fn judge(args: &Args, download_url: reqwest::Url) -> Result<Judge> {
    let expected_youtube: ExpectedYoutube =
        expectation(&args.expected_youtube, "REMNAWAVE_EXPECTED_YOUTUBE")?;
    let expected_edge: ExpectedEdges =
        expectation(&args.expected_edge, "REMNAWAVE_EXPECTED_EDGE")?;
    let unmonitored: UnmonitoredInbounds = expectation(
        &args.unmonitored_inbounds,
        "REMNAWAVE_UNMONITORED_INBOUNDS",
    )?;
    let drop_ratio = DropRatio::try_from(args.usage_drop_ratio)
        .context("REMNAWAVE_USAGE_DROP_RATIO")?;
    Ok(Judge {
        panel: PanelChecker {
            load_warn_factor: args.load_warn_factor,
            mem_free_warn_pct: args.mem_free_warn_pct,
            unmonitored,
        },
        geo: GeoChecker {
            reputation_warn_risk: args.reputation_warn_risk,
        },
        ssh: SshChecker {
            cert_warn_days: args.cert_warn_days,
            container: args.node_container.clone(),
            acme_dir: args.acme_dir.clone(),
        },
        usage: UsageChecker {
            drop_ratio,
            min_users: args.usage_min_users,
            min_bytes: args.usage_min_bytes,
        },
        cert_warn_days: args.cert_warn_days,
        expected_youtube,
        expected_edge,
        download_url,
    })
}

/// A setting refused with its variable named, so the message says what to fix.
fn expectation<T>(text: &str, variable: &'static str) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    text.parse::<T>().context(variable)
}

/// The URL is checked even with `--no-download`, so a typo surfaces the run
/// it is made in.
fn parse_download_url(args: &Args) -> Result<reqwest::Url> {
    reqwest::Url::parse(&args.download_url).with_context(|| {
        format!("REMNAWAVE_DOWNLOAD_URL is not a URL: {}", args.download_url)
    })
}

/// The URL GitHub Actions describes its own run with, when all three variables
/// are present.
pub fn github_run_url(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    let server = non_empty(get("GITHUB_SERVER_URL"))?;
    let repo = non_empty(get("GITHUB_REPOSITORY"))?;
    let id = non_empty(get("GITHUB_RUN_ID"))?;
    Some(format!("{server}/{repo}/actions/runs/{id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::args;
    use rstest::rstest;

    /// Half a Telegram configuration is a mistake, not a request to stay quiet.
    #[rstest]
    #[case::both(&["--telegram-bot-token", "tok", "--telegram-chat-id", "-100"], Ok(true))]
    #[case::neither(&[], Ok(false))]
    #[case::only_token(&["--telegram-bot-token", "tok"], Err(()))]
    #[case::only_chat(&["--telegram-chat-id", "-100"], Err(()))]
    fn telegram_is_both_or_neither(
        #[case] extra: &[&str],
        #[case] expected: Result<bool, ()>,
    ) {
        let args = args(extra);

        let config = Config::from_args(args);

        let got = config.map(|c| c.telegram.is_some()).map_err(|_| ());
        assert_eq!(got, expected);
    }

    #[test]
    fn the_documented_defaults_are_what_a_bare_run_gets() {
        let args = args(&[]);

        let config = Config::from_args(args).unwrap();

        assert_eq!(
            (
                config.concurrency,
                config.probe_timeout.as_secs(),
                config.judge.cert_warn_days
            ),
            (8, 22, 14)
        );
        assert_eq!((config.ssh.user.clone(), config.ssh.port), (None, 22));
        assert_eq!(config.judge.ssh.container, "remnanode");
        assert!(config.hwid.is_none());
    }

    /// A key with no user names a bare CI runner, where root is the only
    /// account that exists.
    #[test]
    fn an_ssh_key_without_a_user_means_root() {
        let args = args(&["--ssh-private-key", "KEY"]);

        let config = Config::from_args(args).unwrap();

        assert_eq!(config.ssh.user.as_deref(), Some("root"));
    }

    #[test]
    fn a_named_ssh_user_is_kept_as_given() {
        let args = args(&["--ssh-user", "deploy"]);

        let config = Config::from_args(args).unwrap();

        assert_eq!(config.ssh.user.as_deref(), Some("deploy"));
    }

    #[test]
    fn a_concurrency_of_zero_is_refused_by_name() {
        let args = args(&["--concurrency", "0"]);

        let err = Config::from_args(args).unwrap_err();

        assert_eq!(err.to_string(), "REMNAWAVE_CONCURRENCY must be at least 1");
    }

    #[test]
    fn an_hwid_becomes_device_headers() {
        let args = args(&["--hwid", "dev-1", "--device-model", "phone"]);

        let config = Config::from_args(args).unwrap();

        let hwid = config.hwid.unwrap();
        assert_eq!(
            (hwid.hwid.as_str(), hwid.os.as_str(), hwid.model.as_str()),
            ("dev-1", "linux", "phone")
        );
    }

    /// A malformed list stops the run before it starts (exit code 2), and
    /// the message names the variable to fix.
    #[test]
    fn a_malformed_youtube_expectation_is_refused_by_name() {
        let args = args(&["--expected-youtube", "node-a=RUS"]);

        let err = Config::from_args(args).unwrap_err();

        assert_eq!(
            format!("{err:#}"),
            "REMNAWAVE_EXPECTED_YOUTUBE: 'node-a=RUS': 'RUS' is not a two-letter country code"
        );
    }

    #[test]
    fn a_repeated_unmonitored_inbound_is_refused_by_name() {
        let args = args(&["--unmonitored-inbounds", "in-a,in-a"]);

        let err = Config::from_args(args).unwrap_err();

        assert_eq!(
            format!("{err:#}"),
            "REMNAWAVE_UNMONITORED_INBOUNDS: inbound 'in-a' is listed more than once"
        );
    }

    #[test]
    fn a_malformed_edge_expectation_is_refused_by_name() {
        let args = args(&["--expected-edge", "assets.example.com=192.0.2.300"]);

        let err = Config::from_args(args).unwrap_err();

        assert_eq!(
            format!("{err:#}"),
            "REMNAWAVE_EXPECTED_EDGE: 'assets.example.com=192.0.2.300': \
             '192.0.2.300' is not an IP address: invalid IP address syntax"
        );
    }

    #[test]
    fn an_edge_expectation_reaches_the_judge() {
        let args = args(&["--expected-edge", "Assets.Example.com=192.0.2.1"]);

        let config = Config::from_args(args).unwrap();

        let names: Vec<String> = config
            .judge
            .expected_edge
            .names()
            .map(ToString::to_string)
            .collect();
        assert_eq!(names, vec!["assets.example.com".to_string()]);
    }

    #[test]
    fn a_youtube_expectation_reaches_the_judge() {
        let args = args(&["--expected-youtube", "node-a=ru"]);

        let config = Config::from_args(args).unwrap();

        let expected = config.judge.expected_youtube.get("node-a");
        assert_eq!(expected.map(|c| c.to_string()), Some("RU".to_string()));
    }

    #[test]
    fn a_bare_run_downloads_a_megabyte_three_times_within_thirty_seconds_each()
    {
        let args = args(&[]);

        let config = Config::from_args(args).unwrap();

        let download = config.download.unwrap();
        assert_eq!(
            (
                download.url.as_str(),
                download.total.as_secs(),
                download.attempts.get()
            ),
            ("https://speed.cloudflare.com/__down?bytes=1048576", 30, 3)
        );
    }

    #[test]
    fn no_download_leaves_nothing_to_download() {
        let args = args(&["--no-download"]);

        let config = Config::from_args(args).unwrap();

        assert!(config.download.is_none());
    }

    #[test]
    fn a_download_url_that_is_not_a_url_is_refused_by_name() {
        let args = args(&["--download-url", "not a url"]);

        let err = Config::from_args(args).unwrap_err();

        assert!(
            err.to_string()
                .starts_with("REMNAWAVE_DOWNLOAD_URL is not a URL"),
            "{err:#}"
        );
    }

    #[rstest]
    #[case::zero("0")]
    #[case::above_one("1.5")]
    fn a_drop_ratio_outside_zero_to_one_is_refused_by_name(
        #[case] value: &str,
    ) {
        let args = args(&["--usage-drop-ratio", value]);

        let err = Config::from_args(args).unwrap_err();

        assert_eq!(
            format!("{err:#}"),
            format!(
                "REMNAWAVE_USAGE_DROP_RATIO: {value} is not above 0 and at most 1"
            )
        );
    }

    #[test]
    fn a_bare_run_counts_users_over_ten_mebibytes() {
        let args = args(&[]);

        let config = Config::from_args(args).unwrap();

        assert_eq!(
            (
                config.usage_user_min_bytes,
                config.judge.usage.min_users,
                config.judge.usage.min_bytes
            ),
            (10_485_760, 10, 1_073_741_824)
        );
    }

    fn github_env(k: &str) -> Option<String> {
        match k {
            "GITHUB_SERVER_URL" => Some("https://github.com".to_string()),
            "GITHUB_REPOSITORY" => Some("acme/infra".to_string()),
            "GITHUB_RUN_ID" => Some("123".to_string()),
            _ => None,
        }
    }

    #[test]
    fn a_run_on_actions_links_back_to_its_own_run() {
        let url = github_run_url(github_env);

        assert_eq!(
            url.as_deref(),
            Some("https://github.com/acme/infra/actions/runs/123")
        );
    }

    /// Off Actions the variables are simply absent, and a partial set is not
    /// enough to build a link that would 404.
    #[test]
    fn a_missing_run_id_yields_no_link_at_all() {
        let url = github_run_url(|k| {
            if k == "GITHUB_RUN_ID" {
                None
            } else {
                github_env(k)
            }
        });

        assert_eq!(url, None);
    }

    #[rstest]
    #[case::https("https://echo.example.com/ip", 443)]
    #[case::http("http://echo.example.com/ip", 80)]
    #[case::explicit("https://echo.example.com:8443/ip", 8443)]
    #[case::lowest_port("https://echo.example.com:1/ip", 1)]
    fn the_echo_url_sets_the_probe_destination_port(
        #[case] url: &str,
        #[case] expected: u16,
    ) {
        let args = args(&["--echo-url", url]);

        let sut = Config::from_args(args).unwrap();

        assert_eq!(sut.echo_port().get(), expected);
    }

    #[rstest]
    #[case::malformed("not a url")]
    #[case::unsupported_scheme("ftp://echo.example.com:443/ip")]
    #[case::zero_port("https://echo.example.com:0/ip")]
    fn an_invalid_echo_url_is_refused_by_name(#[case] url: &str) {
        let args = args(&["--echo-url", url]);

        let err = Config::from_args(args).unwrap_err();

        assert!(err.to_string().contains("REMNAWAVE_ECHO_URL"), "{err:#}");
    }
}
