use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{CommandFactory, Parser, ValueEnum};
use clap_complete::Shell;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, Api, ConnectionOptions,
    CreateTorrentOptions, DhtSessionConfig, EncryptionLevel, EncryptionOptions, EncryptionPolicy,
    ListOnlyResponse, ListenerMode, ListenerOptions, ManagedTorrent, OutgoingFirst,
    PeerConnectionOptions, Session, SessionOptions, SessionPersistenceConfig, TorrentStatsState,
    TorrentVersion,
    dht::DhtPersistenceConfig,
    http_api::{HttpApi, HttpApiOptions},
    librqbit_spawn,
    limits::LimitsConfig,
    storage::{
        BoxStorageFactory, StorageFactory, StorageFactoryExt, filesystem::FilesystemStorageFactory,
    },
    tracing_subscriber_config_utils::{InitLoggingOptions, InitLoggingResult, init_logging},
};
use librqbit_dualstack_sockets::TcpListener;
use size_format::SizeFormatterBinary as SF;
use tokio_util::sync::CancellationToken;
use tracing::{debug_span, error, info, trace_span, warn};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// `--encryption`: what connections do about message stream encryption (MSE/PE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EncryptionArg {
    /// No MSE: plain connections only, and a peer that starts MSE is refused.
    Disabled,
    /// Accept plain and MSE; dial MSE first and a plain connection when that fails.
    Enabled,
    /// MSE only: plain connections are refused and never made.
    Required,
}

/// `--encryption-level`: how the stream is protected after the MSE handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EncryptionLevelArg {
    /// Plain data after an obfuscated handshake.
    Plaintext,
    /// RC4 only.
    Rc4,
    /// Offer and accept both.
    Both,
}

/// `--encryption-first`: which connection is tried first when dialing with `--encryption enabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EncryptionFirstArg {
    /// MSE first, a plain connection if that fails.
    Mse,
    /// A plain connection first, MSE if that fails.
    Plain,
}

#[cfg(not(target_os = "windows"))]
fn parse_umask(value: &str) -> anyhow::Result<libc::mode_t> {
    fn parse_oct_digit(d: u8) -> Option<libc::mode_t> {
        Some(match d {
            b'0' => 0,
            b'1' => 1,
            b'2' => 2,
            b'3' => 3,
            b'4' => 4,
            b'5' => 5,
            b'6' => 6,
            b'7' => 7,
            _ => return None,
        })
    }
    if value.len() != 3 {
        bail!("expected 3 digits")
    }
    let mut output = 0;
    for digit in value.as_bytes() {
        let digit = parse_oct_digit(*digit).context("expected 3 digits")?;
        output = output * 8 + digit;
    }
    Ok(output)
}

#[derive(Parser)]
#[command(version, author, about)]
struct Opts {
    /// The console loglevel
    #[arg(value_enum, short = 'v', env = "RQBIT_LOG_LEVEL_CONSOLE")]
    log_level: Option<LogLevel>,

    /// The log filename to also write to in addition to the console.
    #[arg(long = "log-file", env = "RQBIT_LOG_FILE")]
    log_file: Option<String>,

    /// The value for RUST_LOG in the log file
    #[arg(
        long = "log-file-rust-log",
        default_value = "librqbit=debug,info",
        env = "RQBIT_LOG_FILE_RUST_LOG"
    )]
    log_file_rust_log: String,
    #[arg(long = "log-file-json", env = "RQBIT_LOG_FILE_JSON")]
    log_file_json: bool,

    /// The interval to poll trackers, e.g. 30s.
    /// Trackers send the refresh interval when we connect to them. Often this is
    /// pretty big, e.g. 30 minutes. This can force a certain value.
    #[arg(short = 'i', long = "tracker-refresh-interval", value_parser = parse_duration::parse, env="RQBIT_TRACKER_REFRESH_INTERVAL")]
    force_tracker_interval: Option<Duration>,

    /// The listen address for HTTP API.
    ///
    /// This option will be ignored if rqbit is passed a socket by systemd via socket activation.
    ///
    /// Otherwise, if not set, "rqbit server" will listen on 127.0.0.1:3030, and "rqbit download"
    /// will listen on an ephemeral port that it will print.
    #[arg(long = "http-api-listen-addr", env = "RQBIT_HTTP_API_LISTEN_ADDR")]
    http_api_listen_addr: Option<SocketAddr>,

    /// Allow creating torrents via HTTP API
    #[arg(long = "http-api-allow-create", env = "RQBIT_HTTP_API_ALLOW_CREATE")]
    http_api_allow_create: bool,

    /// Set this flag if you want to use tokio's single threaded runtime.
    /// It MAY perform better, but the main purpose is easier debugging, as time
    /// profilers work better with this one.
    #[arg(short, long, env = "RQBIT_SINGLE_THREAD_RUNTIME")]
    single_thread_runtime: bool,

    #[arg(long = "disable-dht", env = "RQBIT_DHT_DISABLE")]
    disable_dht: bool,

    /// Set this to disable DHT reading and storing it's state.
    /// For now this is a useful workaround if you want to launch multiple rqbit instances,
    /// otherwise DHT port will conflict.
    #[arg(
        long = "disable-dht-persistence",
        env = "RQBIT_DHT_PERSISTENCE_DISABLE"
    )]
    disable_dht_persistence: bool,

    /// Set DHT bootstrap addrs
    /// A comma separated list of host:port or ip:port
    #[arg(long = "dht-bootstrap-addrs", env = "RQBIT_DHT_BOOTSTRAP")]
    dht_bootstrap_addrs: Option<String>,

    /// The connect timeout, e.g. 1s, 1.5s, 100ms etc.
    #[arg(long = "peer-connect-timeout", value_parser = parse_duration::parse, default_value="2s", env="RQBIT_PEER_CONNECT_TIMEOUT")]
    peer_connect_timeout: Duration,

    /// The timeout for read() and write() operations, e.g. 1s, 1.5s, 100ms etc.
    #[arg(long = "peer-read-write-timeout" , value_parser = parse_duration::parse, default_value="10s", env="RQBIT_PEER_READ_WRITE_TIMEOUT")]
    peer_read_write_timeout: Duration,

    /// How often to send keep-alives to idle peers, e.g. 30s, 2m. Defaults to 2 minutes.
    #[arg(long = "peer-keep-alive-interval", value_parser = parse_duration::parse, env="RQBIT_PEER_KEEP_ALIVE_INTERVAL")]
    peer_keep_alive_interval: Option<Duration>,

    /// How long a peer may stay completely silent while we are not waiting for data from it
    /// (no outstanding requests) before it is disconnected, e.g. 5m. Should be well above
    /// twice the keep-alive interval. Defaults to 5 minutes.
    #[arg(long = "peer-idle-timeout", value_parser = parse_duration::parse, env="RQBIT_PEER_IDLE_TIMEOUT")]
    peer_idle_timeout: Option<Duration>,

    /// Message stream encryption (MSE/PE), the obfuscation of the BitTorrent protocol: `enabled`
    /// accepts plain and MSE connections and dials MSE first, plain if that fails; `required`
    /// only speaks MSE (peers that do not are not connected to); `disabled` never does. MSE hides
    /// the protocol from filters that look for it, it is not secure: see --encryption-level.
    #[arg(
        long = "encryption",
        value_enum,
        default_value = "enabled",
        env = "RQBIT_ENCRYPTION"
    )]
    encryption: EncryptionArg,

    /// How the stream is protected after the MSE handshake. `both` offers plain data and RC4 (the
    /// peer we dial chooses: libtorrent by default picks plain data; use `rc4` to insist on RC4)
    /// and accepts either (we choose RC4 unless --no-prefer-rc4).
    #[arg(
        long = "encryption-level",
        value_enum,
        default_value = "both",
        env = "RQBIT_ENCRYPTION_LEVEL"
    )]
    encryption_level: EncryptionLevelArg,

    /// When an MSE peer offers both plain data and RC4 and we choose, choose plain data.
    #[arg(long = "no-prefer-rc4", env = "RQBIT_NO_PREFER_RC4")]
    no_prefer_rc4: bool,

    /// Which connection to try first when dialing a peer with --encryption enabled.
    #[arg(
        long = "encryption-first",
        value_enum,
        default_value = "mse",
        env = "RQBIT_ENCRYPTION_FIRST"
    )]
    encryption_first: EncryptionFirstArg,

    /// The longest an MSE handshake may take, e.g. 5s, 500ms. A peer that ignores it and waits
    /// for a plain handshake costs this much before the plain connection is tried.
    #[arg(long = "mse-timeout", value_parser = parse_duration::parse, default_value = "5s", env = "RQBIT_MSE_TIMEOUT")]
    mse_timeout: Duration,

    /// The maximum number of connected peers per torrent.
    #[arg(long = "peer-limit", env = "RQBIT_PEER_LIMIT")]
    peer_limit: Option<usize>,

    /// How many threads to spawn for the executor.
    #[arg(short = 't', long, env = "RQBIT_RUNTIME_WORKER_THREADS")]
    worker_threads: Option<usize>,

    /// Disable listening for incoming connections over TCP. Note that outgoing connections
    /// can still be made (--disable-tcp-connect to disable).
    #[arg(long = "disable-tcp-listen", env = "RQBIT_TCP_LISTEN_DISABLE")]
    disable_tcp_listen: bool,

    /// Disable outgoing connections over TCP.
    /// Note that listening over TCP for incoming connections is enabled by default
    /// (--disable-tcp-listen to disable).
    #[arg(long = "disable-tcp-connect", env = "RQBIT_TCP_CONNECT_DISABLE")]
    disable_tcp_connect: bool,

    /// Enable to listen and connect over uTP
    #[arg(
        long = "experimental-enable-utp-listen",
        env = "RQBIT_EXPERIMENTAL_UTP_LISTEN_ENABLE"
    )]
    enable_utp_listen: bool,

    /// The port to listen for incoming connections (applies to both TCP and uTP).
    ///
    /// Defaults to 4240 for the server, and an ephemeral port for "rqbit download / rqbit share".
    #[arg(long = "listen-port", env = "RQBIT_LISTEN_PORT")]
    listen_port: Option<u16>,

    /// The port to advertise to trackers and DHT.
    ///
    /// If not set, will be the same as listen-port.
    #[arg(long = "announce-port", env = "RQBIT_ANNOUNCE_PORT")]
    announce_port: Option<u16>,

    /// What's the IP to listen on. Default is to listen on all interfaces on IPv4 and IPv6.
    #[arg(long = "listen-ip", default_value = "::", env = "RQBIT_LISTEN_IP")]
    listen_ip: IpAddr,

    /// By default, rqbit will try to publish LISTEN_PORT through UPnP on your router.
    /// This can disable it.
    #[arg(
        long = "disable-upnp-port-forward",
        env = "RQBIT_UPNP_PORT_FORWARD_DISABLE"
    )]
    disable_upnp_port_forward: bool,

    /// If set, will run a UPnP Media server on RQBIT_HTTP_API_LISTEN_ADDR.
    #[arg(long = "enable-upnp-server", env = "RQBIT_UPNP_SERVER_ENABLE")]
    enable_upnp_server: bool,

    /// UPnP server name that would be displayed on devices in your network.
    #[arg(
        long = "upnp-server-friendly-name",
        env = "RQBIT_UPNP_SERVER_FRIENDLY_NAME"
    )]
    upnp_server_friendly_name: Option<String>,
    /// What network device to bind to for DHT, BT-UDP, BT-TCP, trackers and LSD.
    /// On OSX will use IP(V6)_BOUND_IF, on Linux will use SO_BINDTODEVICE.
    ///
    /// Not supported on Windows (will error if you try to use it).
    #[arg(long = "bind-device", env = "RQBIT_BIND_DEVICE")]
    bind_device_name: Option<String>,

    /// Force IPv4 only.
    #[arg(long = "ipv4-only", env = "RQBIT_IPV4_ONLY")]
    ipv4_only: bool,

    /// Allow web seeds (BEP 19) on this machine and on local addresses: loopback, link-local,
    /// and the rules of the private networks (no query string, no redirect to them from a
    /// public address). By default web seeds on loopback, link-local, unspecified, multicast
    /// and reserved addresses are refused, so that a torrent can't make rqbit send requests to
    /// services that only it can reach.
    #[arg(long = "allow-local-web-seeds", env = "RQBIT_ALLOW_LOCAL_WEB_SEEDS")]
    allow_local_web_seeds: bool,

    #[command(subcommand)]
    subcommand: SubCommand,

    /// How many maximum blocking tokio threads to spawn to process disk reads/writes.
    /// This will indicate how many parallel reads/writes can happen at a moment in time.
    /// The higher the number, the more the memory usage.
    #[arg(
        long = "max-blocking-threads",
        default_value = "8",
        env = "RQBIT_RUNTIME_MAX_BLOCKING_THREADS"
    )]
    max_blocking_threads: u16,

    /// If set will use socks5 proxy for all outgoing connections.
    /// The format is socks5://[username:password]@host:port
    ///
    /// You may also want to disable incoming connections via --disable-tcp-listen.
    #[arg(long, env = "RQBIT_SOCKS_PROXY_URL")]
    socks_url: Option<String>,

    /// How many torrents can be initializing (rehashing) at the same time
    #[arg(long, default_value = "5", env = "RQBIT_CONCURRENT_INIT_LIMIT")]
    concurrent_init_limit: usize,

    /// Set the process umask to this value.
    ///
    /// Default is inherited from your environment (usually 022).
    /// This will affect the file mode of created files.
    ///
    /// Read more at https://man7.org/linux/man-pages/man2/umask.2.html
    #[cfg(not(target_os = "windows"))]
    #[arg(long, env = "RQBIT_UMASK", value_parser=parse_umask)]
    umask: Option<libc::mode_t>,

    /// Disable uploading entirely. If this is set, rqbit won't share piece availability
    /// and will disconnect on download request.
    ///
    /// Might be useful e.g. if rqbit upload consumes all your upload bandwidth and interferes
    /// with your other Internet usage.
    #[cfg(feature = "disable-upload")]
    #[arg(long, env = "RQBIT_DISABLE_UPLOAD")]
    disable_upload: bool,

    /// Limit download speed to bytes-per-second.
    #[arg(long = "ratelimit-download", env = "RQBIT_RATELIMIT_DOWNLOAD")]
    ratelimit_download_bps: Option<NonZeroU32>,

    /// Limit upload speed to bytes-per-second.
    #[arg(long = "ratelimit-upload", env = "RQBIT_RATELIMIT_UPLOAD")]
    ratelimit_upload_bps: Option<NonZeroU32>,

    /// Downloads a p2p blocklist from this url and blocks connections from/to those peers.
    /// Supports file:/// and http(s):// URLs. Format is newline-delimited "name:start_ip-end_ip"
    /// E.g. https://github.com/Naunter/BT_BlockLists/raw/refs/heads/master/bt_blocklists.gz
    #[arg(long, env = "RQBIT_BLOCKLIST_URL")]
    blocklist_url: Option<String>,

    /// Downloads a p2p allowlist from this url and blocks ALL connections BUT from/to those peers.
    /// Supports file:/// and http(s):// URLs. Format is newline-delimited "name:start_ip-end_ip"
    /// E.g. https://github.com/Naunter/BT_BlockLists/raw/refs/heads/master/bt_blocklists.gz
    #[arg(long, env = "RQBIT_ALLOWLIST_URL")]
    allowlist_url: Option<String>,

    /// The filename with tracker URLs to always use for each torrent. Newline-delimited.
    #[arg(long, env = "RQBIT_TRACKERS_FILENAME")]
    trackers_filename: Option<String>,

    /// Disable local peer discovery (LSD). By default rqbit will announce torrents to LAN.
    #[arg(long = "disable-lsd", env = "RQBIT_LSD_DISABLE")]
    disable_local_peer_discovery: bool,

    /// Disable trackers (for debugging DHT, LSD and --initial-peers)
    #[arg(long = "disable-trackers", env = "RQBIT_TRACKERS_DISABLE")]
    disable_trackers: bool,
}

#[derive(Parser)]
struct ServerStartOptions {
    /// The output folder to write to. If not exists, it will be created.
    output_folder: String,

    #[arg(
        long = "disable-persistence",
        help = "Disable server persistence. It will not read or write its state to disk.",
        env = "RQBIT_SESSION_PERSISTENCE_DISABLE"
    )]
    /// Disable session persistence.
    disable_persistence: bool,

    /// The folder to store session data in. By default uses OS specific folder.
    /// If starts with postgres://, will use postgres as the backend instead of JSON file.
    #[arg(
        long = "persistence-location",
        env = "RQBIT_SESSION_PERSISTENCE_LOCATION"
    )]
    persistence_location: Option<String>,

    /// [Experimental] if set, will try to resume quickly after restart and skip checksumming.
    #[arg(long = "fastresume", env = "RQBIT_FASTRESUME")]
    fastresume: bool,

    /// The folder to watch for added .torrent files. All files in this folder will be automatically added
    /// to the session.
    #[arg(long = "watch-folder", env = "RQBIT_WATCH_FOLDER")]
    watch_folder: Option<String>,
}

#[derive(Parser)]
struct ServerOpts {
    #[clap(subcommand)]
    subcommand: ServerSubcommand,
}

#[derive(Parser)]
enum ServerSubcommand {
    /// Start the server
    Start(ServerStartOptions),
}

#[derive(Parser)]
struct DownloadOpts {
    /// The filename or URL of the torrent. If URL, http/https/magnet are supported.
    torrent_path: Vec<String>,

    /// The output folder to write to. Defaults to current folder.
    #[arg(short = 'o', long)]
    output_folder: Option<String>,

    /// The sub folder within output folder to write to. Useful when you have
    /// a server running with output_folder configured, and don't want to specify
    /// the full path every time.
    #[arg(short = 's', long)]
    sub_folder: Option<String>,

    /// If set, only the file whose filename matching this regex will
    /// be downloaded
    #[arg(short = 'r', long = "filename-re")]
    only_files_matching_regex: Option<String>,

    /// Only list the torrent metadata contents, don't do anything else.
    #[arg(short, long)]
    list: bool,

    /// Set if you are ok to write on top of existing files
    #[arg(long)]
    overwrite: bool,

    /// Exit the program once the torrents complete download.
    #[arg(short = 'e', long)]
    exit_on_finish: bool,

    /// A comma-separated list of initial peers
    #[arg(long = "initial-peers", value_parser = parse_initial_peers)]
    initial_peers: Option<SocketAddrList>,

    /// Disable HTTP API entirely.
    #[arg(long = "disable-http-api")]
    disable_http_api: bool,
}

#[derive(Clone)]
struct SocketAddrList(Vec<SocketAddr>);

fn parse_initial_peers(s: &str) -> anyhow::Result<SocketAddrList> {
    let mut v = Vec::<SocketAddr>::new();
    for addr in s.split(',') {
        v.push(
            addr.parse()
                .ok()
                .with_context(|| format!("invalid address {addr}, expected host:port"))?,
        );
    }
    Ok(SocketAddrList(v))
}

#[derive(Parser)]
struct CompletionsOpts {
    /// The shell to generate completions for
    shell: Shell,
}

#[derive(Parser)]
struct ShareOpts {
    /// The path to create and share a torrent from
    path: String,

    /// Optional torrent name to use in the torrent file and magnet.
    #[arg(short = 'n', long)]
    name: Option<String>,

    /// BEP 47: insert padding files so that every file starts on a piece boundary (multi-file torrents only).
    #[arg(long)]
    pad_files: bool,

    /// BEP 47: record the executable (Unix) and hidden (leading dot) file attributes.
    #[arg(long)]
    file_attributes: bool,

    /// BEP 47: record the SHA-1 of each file's contents.
    #[arg(long)]
    file_sha1: bool,

    /// BEP 47: include symlinks that point to a file or directory inside the shared directory. Others are skipped.
    #[arg(long)]
    include_symlinks: bool,

    /// BEP 52: create a hybrid torrent that has both a v1 and a v2 info hash (implies --pad-files).
    #[arg(long, conflicts_with = "v2")]
    hybrid: bool,

    /// BEP 52: create a v2-only torrent (no v1 info hash, no padding files).
    #[arg(long, conflicts_with = "hybrid")]
    v2: bool,

    /// BEP 19: an HTTP or HTTPS server that has the files, written to the torrent's url-list
    /// (a web seed). Can be given more than once, up to 32 different ones. The URL ending in
    /// "/" is the folder that holds the torrent's folder (or, for a single file, the torrent's
    /// file name is added to it); a single-file torrent can also use the URL of the file itself.
    /// Not allowed: other schemes, a user name or password, a URL longer than 2048 bytes. The
    /// fragment is dropped. Does not change the info hash.
    #[arg(long = "web-seed", value_name = "URL", value_parser = parse_web_seed)]
    web_seeds: Vec<String>,

    /// Tracker URLs to share to (comma separated). Will append these to trackers from RQBIT_TRACKERS_FILENAME.
    #[arg(value_delimiter = ',', num_args = 0..32)]
    trackers: Vec<url::Url>,
}

/// A `--web-seed` value, refused with the library's reason when it is not a usable web seed.
fn parse_web_seed(value: &str) -> Result<String, String> {
    CreateTorrentOptions {
        web_seeds: vec![value.to_owned()],
        ..Default::default()
    }
    .web_seed_urls()
    .map(|_| value.to_owned())
    .map_err(|e| e.to_string())
}

/// What `rqbit share` creates the torrent with.
fn share_create_options<'a>(
    share_opts: &'a ShareOpts,
    trackers: Vec<String>,
) -> CreateTorrentOptions<'a> {
    CreateTorrentOptions {
        name: share_opts.name.as_deref(),
        trackers,
        pad_files: share_opts.pad_files,
        file_attributes: share_opts.file_attributes,
        file_sha1: share_opts.file_sha1,
        include_symlinks: share_opts.include_symlinks,
        version: share_version(share_opts),
        web_seeds: share_opts.web_seeds.clone(),
        ..Default::default()
    }
}

#[derive(Parser)]
enum SubCommand {
    /// Start rqbit server with HTTP API.
    Server(ServerOpts),
    /// Create a torrent from a given path and announce it. Stateless.
    Share(ShareOpts),
    /// Download a single torrent, stateless.
    Download(DownloadOpts),
    /// Shell completions. eval "$(rqbit completions bash)"
    Completions(CompletionsOpts),
}

/// Return the API listener socket passed to rqbit by systemd, if any.
///
/// An error indicates that the process was passed socket information by systemd, but we were unable
/// to parse and/or use it.
///
/// Returns `None` if this function has already been called or if no socket was provided by systemd.
#[cfg(target_os = "linux")]
fn api_socket_from_systemd() -> anyhow::Result<Option<TcpListener>> {
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Make sure we can only use the socket passed by systemd once.
    static ACTIVATED: AtomicBool = AtomicBool::new(false);
    if ACTIVATED.swap(true, Ordering::AcqRel) {
        return Ok(None);
    }

    /// Read and an environment variable as `T` using `FromStr`.
    fn parse_env<T: FromStr>(name: &str) -> anyhow::Result<Option<T>> {
        let Some(var) = std::env::var_os(name) else {
            return Ok(None);
        };
        let Some(var) = var.to_str() else {
            anyhow::bail!("environment variable {name} has an invalid utf8 value {var:?}")
        };
        let Ok(parsed) = var.parse() else {
            anyhow::bail!("failed to parse {var} as {}", std::any::type_name::<T>())
        };
        Ok(Some(parsed))
    }

    /// The first file descriptor passed by systemd, defined in <systemd/sd-daemon>.
    const SD_LISTEN_FDS_START: RawFd = 3;

    match parse_env::<u32>("LISTEN_PID")? {
        Some(pid) if pid == std::process::id() => {}
        _ => return Ok(None),
    };
    match parse_env("LISTEN_FDS")? {
        Some(1) => {}
        Some(0) | None => return Ok(None),
        Some(count) => anyhow::bail!("unexpected number of sockets {count} != 1"),
    }

    let listen_fd = unsafe { OwnedFd::from_raw_fd(SD_LISTEN_FDS_START) };
    Ok(Some(TcpListener::try_from(listen_fd)?))
}

fn main() -> anyhow::Result<()> {
    let opts = Opts::parse();

    if let SubCommand::Completions(completions_opts) = &opts.subcommand {
        clap_complete::generate(
            completions_opts.shell,
            &mut Opts::command(),
            "rqbit",
            &mut io::stdout(),
        );
        return Ok(());
    }

    #[cfg(not(target_os = "windows"))]
    if let Some(umask) = opts.umask {
        unsafe { libc::umask(umask) };
    }

    let mut rt_builder = match opts.single_thread_runtime {
        true => tokio::runtime::Builder::new_current_thread(),
        false => {
            let mut b = tokio::runtime::Builder::new_multi_thread();
            if let Some(e) = opts.worker_threads {
                b.worker_threads(e);
            }
            b
        }
    };

    let rt = rt_builder
        .enable_time()
        .enable_io()
        // the default is 512, it can get out of hand, as this program is CPU-bound on
        // hash checking.
        // note: we aren't using spawn_blocking() anymore, so this doesn't apply,
        // however I'm still messing around, so in case we do, let's block the number of
        // spawned threads.
        .max_blocking_threads(opts.max_blocking_threads as usize)
        .build()?;

    let token = tokio_util::sync::CancellationToken::new();
    #[cfg(not(target_os = "windows"))]
    {
        let token = token.clone();
        use signal_hook::{consts::SIGINT, consts::SIGTERM, iterator::Signals};
        let mut signals = Signals::new([SIGINT, SIGTERM])?;
        std::thread::spawn(move || {
            let mut cancel_triggered = false;
            while let Some(sig) = signals.forever().next() {
                if cancel_triggered {
                    warn!("received signal {:?}, forcing shutdown", sig);
                    std::process::exit(1)
                }
                warn!("received signal {:?}, trying to shut down gracefully", sig);
                token.cancel();
                cancel_triggered = true;

                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_secs(5));
                    warn!("could not shutdown in time, killing myself");
                    std::process::exit(1)
                });
            }
        });
    }

    let result = rt.block_on(async_main(opts, token.clone()));
    if let Err(e) = result.as_ref() {
        error!("error running rqbit: {e:?}");
    }
    rt.shutdown_timeout(Duration::from_secs(1));
    match result {
        Ok(_) => std::process::exit(0),
        Err(_) => std::process::exit(1),
    }
}

async fn parse_trackers_file(filename: &str) -> anyhow::Result<HashSet<url::Url>> {
    let content = tokio::fs::read_to_string(filename)
        .await
        .with_context(|| format!("error opening {filename}"))?;
    let trackers = content
        .lines()
        .filter_map(|s| {
            let s = s.trim();
            if s.is_empty() {
                return None;
            }
            url::Url::parse(s).ok()
        })
        .collect::<HashSet<url::Url>>();
    info!(filename, count = trackers.len(), "parsed trackers");
    Ok(trackers)
}

fn rust_log_value(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "trace",
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

/// The MSE options the command line asks for.
fn encryption_options(opts: &Opts) -> EncryptionOptions {
    EncryptionOptions {
        policy: match opts.encryption {
            EncryptionArg::Disabled => EncryptionPolicy::Disabled,
            EncryptionArg::Enabled => EncryptionPolicy::Enabled,
            EncryptionArg::Required => EncryptionPolicy::Required,
        },
        level: match opts.encryption_level {
            EncryptionLevelArg::Plaintext => EncryptionLevel::Plaintext,
            EncryptionLevelArg::Rc4 => EncryptionLevel::Rc4,
            EncryptionLevelArg::Both => EncryptionLevel::Both,
        },
        prefer_rc4: !opts.no_prefer_rc4,
        outgoing_first: match opts.encryption_first {
            EncryptionFirstArg::Mse => OutgoingFirst::Mse,
            EncryptionFirstArg::Plain => OutgoingFirst::Plain,
        },
        handshake_timeout: opts.mse_timeout,
    }
}

fn listener_options(opts: &Opts) -> Option<ListenerOptions> {
    let listen_mode = match (!opts.disable_tcp_listen, opts.enable_utp_listen) {
        (true, false) => Some(ListenerMode::TcpOnly),
        (false, true) => Some(ListenerMode::UtpOnly),
        (true, true) => Some(ListenerMode::TcpAndUtp),
        (false, false) => None,
    };
    listen_mode.map(|mode| ListenerOptions {
        mode,
        listen_addr: (opts.listen_ip, opts.listen_port.unwrap_or(0)).into(),
        enable_upnp_port_forwarding: !opts.disable_upnp_port_forward,
        announce_port: opts.announce_port,
        ipv4_only: opts.ipv4_only,
        ..Default::default()
    })
}

fn dht_config(opts: &Opts) -> Option<DhtSessionConfig> {
    if opts.disable_dht {
        return None;
    }
    let persistence = if opts.disable_dht_persistence {
        None
    } else {
        Some(DhtPersistenceConfig::default())
    };
    Some(DhtSessionConfig {
        bootstrap_addrs: opts
            .dht_bootstrap_addrs
            .as_ref()
            .map(|s| s.split(",").map(|v| v.to_string()).collect()),
        port: None,
        persistence,
    })
}

fn default_storage_factory() -> BoxStorageFactory {
    fn wrap<S: StorageFactory + Clone>(s: S) -> impl StorageFactory {
        #[cfg(feature = "debug_slow_disk")]
        {
            use librqbit::storage::middleware::{
                slow::SlowStorageFactory, timing::TimingStorageFactory,
            };
            TimingStorageFactory::new("hdd".to_owned(), SlowStorageFactory::new(s))
        }
        #[cfg(not(feature = "debug_slow_disk"))]
        s
    }

    wrap(FilesystemStorageFactory::default()).boxed()
}

fn session_options(
    opts: &mut Opts,
    trackers: HashSet<url::Url>,
    cancel: &CancellationToken,
) -> SessionOptions {
    SessionOptions {
        dht: dht_config(opts),
        dht_nodes: None,
        tracker_bind_addresses: Vec::new(),
        tracker_dns_resolver: None,
        // This will be overridden by "server start" below if needed.
        persistence: None,
        peer_id: None,
        listen: listener_options(opts),
        connect: Some(ConnectionOptions {
            proxy_url: opts.socks_url.take(),
            enable_tcp: !opts.disable_tcp_connect,
            peer_opts: Some(PeerConnectionOptions {
                connect_timeout: Some(opts.peer_connect_timeout),
                read_write_timeout: Some(opts.peer_read_write_timeout),
                keep_alive_interval: opts.peer_keep_alive_interval,
                idle_timeout: opts.peer_idle_timeout,
                encryption: Some(encryption_options(opts)),
            }),
        }),
        bind_device_name: opts.bind_device_name.take(),
        default_storage_factory: Some(default_storage_factory()),
        concurrent_init_limit: Some(opts.concurrent_init_limit),
        root_span: None,
        fastresume: false,
        cancellation_token: Some(cancel.clone()),
        #[cfg(feature = "disable-upload")]
        disable_upload: opts.disable_upload,
        ratelimits: LimitsConfig {
            upload_bps: opts.ratelimit_upload_bps,
            download_bps: opts.ratelimit_download_bps,
        },
        blocklist_url: opts.blocklist_url.take(),
        allowlist_url: opts.allowlist_url.take(),
        disable_local_service_discovery: opts.disable_local_peer_discovery,
        disable_trackers: opts.disable_trackers,
        trackers,
        peer_limit: opts.peer_limit,
        runtime_worker_threads: Some(opts.max_blocking_threads as usize),
        ipv4_only: opts.ipv4_only,
        allow_local_web_seeds: opts.allow_local_web_seeds,
        client_name_and_version: None,
        choke: Default::default(),
        web_seed: Default::default(),
    }
}

fn http_api_options(opts: &Opts) -> anyhow::Result<HttpApiOptions> {
    #[allow(clippy::needless_update)]
    let http_api_opts = HttpApiOptions {
        read_only: true,
        basic_auth: if let Ok(up) = std::env::var("RQBIT_HTTP_BASIC_AUTH_USERPASS") {
            let (u, p) = up
                .split_once(":")
                .context("basic auth credentials should be in format username:password")?;
            Some((u.to_owned(), p.to_owned()))
        } else {
            None
        },
        allow_create: opts.http_api_allow_create,

        // We need to install prometheus recorder early before we registered any metrics.
        #[cfg(feature = "prometheus")]
        prometheus_handle: match metrics_exporter_prometheus::PrometheusBuilder::new()
            .install_recorder()
        {
            Ok(handle) => Some(handle),
            Err(e) => {
                warn!("error installing prometheus recorder: {e:#}");
                None
            }
        },

        ..Default::default()
    };
    Ok(http_api_opts)
}

async fn async_main(mut opts: Opts, cancel: CancellationToken) -> anyhow::Result<()> {
    let log_config = init_logging(InitLoggingOptions {
        default_rust_log_value: Some(rust_log_value(opts.log_level.unwrap_or(LogLevel::Info))),
        log_file: opts.log_file.as_deref(),
        log_file_rust_log: Some(&opts.log_file_rust_log),
        log_file_json: opts.log_file_json,
    })?;

    match librqbit::try_increase_nofile_limit() {
        Ok(limit) => info!(limit = limit, "increased open file limit"),
        Err(e) => warn!("failed increasing open file limit: {:#}", e),
    };

    let trackers = if let Some(f) = &opts.trackers_filename {
        parse_trackers_file(f)
            .await
            .inspect_err(|e| warn!("error reading trackers file: {e:#}"))
            .unwrap_or_default()
    } else {
        Default::default()
    };

    let sopts = session_options(&mut opts, trackers, &cancel);
    let http_api_opts = http_api_options(&opts)?;

    match &opts.subcommand {
        SubCommand::Server(server_opts) => {
            run_server(server_opts, &opts, sopts, http_api_opts, log_config, cancel).await
        }
        SubCommand::Download(download_opts) => {
            run_download(
                download_opts,
                &opts,
                sopts,
                http_api_opts,
                log_config,
                cancel,
            )
            .await
        }
        SubCommand::Share(share_opts) => {
            run_share(share_opts, &opts, sopts, http_api_opts, log_config, cancel).await
        }
        SubCommand::Completions(_) => unreachable!(),
    }
}

fn configure_persistence(
    sopts: &mut SessionOptions,
    start_opts: &ServerStartOptions,
) -> anyhow::Result<()> {
    if start_opts.disable_persistence {
        return Ok(());
    }
    let Some(p) = start_opts.persistence_location.as_ref() else {
        sopts.persistence = Some(SessionPersistenceConfig::Json { folder: None });
        return Ok(());
    };
    if !p.starts_with("postgres://") {
        sopts.persistence = Some(SessionPersistenceConfig::Json {
            folder: Some(p.into()),
        });
        return Ok(());
    }
    #[cfg(feature = "postgres")]
    {
        sopts.persistence = Some(SessionPersistenceConfig::Postgres {
            connection_string: p.clone(),
        });
        return Ok(());
    }
    #[cfg(not(feature = "postgres"))]
    {
        anyhow::bail!("rqbit was compiled without postgres support")
    }
}

async fn run_server(
    server_opts: &ServerOpts,
    opts: &Opts,
    mut sopts: SessionOptions,
    mut http_api_opts: HttpApiOptions,
    log_config: InitLoggingResult,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let ServerSubcommand::Start(start_opts) = &server_opts.subcommand;

    // If the listen port wasn't set, default to 4240
    if let Some(l) = sopts.listen.as_mut()
        && l.listen_addr.port() == 0
    {
        l.listen_addr.set_port(4240);
    }

    configure_persistence(&mut sopts, start_opts)?;

    http_api_opts.read_only = false;
    sopts.fastresume = start_opts.fastresume;

    let session = Session::new_with_opts(PathBuf::from(&start_opts.output_folder), sopts)
        .await
        .context("error initializing rqbit session")?;
    spawn_stats_printer(session.clone());

    if let Some(watch_folder) = start_opts.watch_folder.as_ref() {
        session.watch_folder(Path::new(watch_folder));
    }

    let http_api_fut = start_http_api(
        cancel,
        session.clone(),
        opts.http_api_listen_addr
            .unwrap_or((Ipv4Addr::LOCALHOST, 3030).into()),
        http_api_opts,
        opts,
        log_config,
    )
    .await?;

    let result = http_api_fut.await;
    // Let the session finish writing its state before the runtime goes away.
    session.stop().await;
    result
}

/// The "download" and "share" subcommands are ephemeral, so they disable all persistence.
fn disable_persistence(sopts: &mut SessionOptions) {
    if let Some(ref mut dht) = sopts.dht {
        dht.persistence = None;
    }
    sopts.persistence = None;
}

fn download_torrent_options(download_opts: &DownloadOpts, opts: &Opts) -> AddTorrentOptions {
    AddTorrentOptions {
        only_files_regex: download_opts.only_files_matching_regex.clone(),
        overwrite: download_opts.overwrite,
        list_only: download_opts.list,
        force_tracker_interval: opts.force_tracker_interval,
        sub_folder: download_opts.sub_folder.clone(),
        initial_peers: download_opts.initial_peers.as_ref().map(|p| &p.0).cloned(),
        disable_trackers: opts.disable_trackers,
        ..Default::default()
    }
}

fn log_list_only(response: &ListOnlyResponse) {
    for (idx, fd) in response.metadata.file_infos.iter().enumerate() {
        let included = match &response.only_files {
            Some(files) => files.contains(&idx),
            None => true,
        };
        info!(
            "File {:?}, size {}{}",
            fd.relative_filename,
            SF::new(fd.len),
            if included { "" } else { ", will skip" }
        )
    }
}

/// Add all the torrents asked for. Returns whether any was added, and the handles of those.
async fn add_download_torrents(
    session: &Arc<Session>,
    download_opts: &DownloadOpts,
    opts: &Opts,
) -> anyhow::Result<(bool, Vec<Arc<ManagedTorrent>>)> {
    let mut added = false;
    let mut handles = Vec::new();

    for path in &download_opts.torrent_path {
        let response = match session
            .add_torrent(
                AddTorrent::from_cli_argument(path)?,
                Some(download_torrent_options(download_opts, opts)),
            )
            .await
        {
            Ok(response) => response,
            Err(err) => {
                error!("error adding {:?}: {:?}", &path, err);
                continue;
            }
        };
        match response {
            AddTorrentResponse::AlreadyManaged(id, handle) => {
                info!(
                    "torrent {:?} is already managed, id={}",
                    handle.info_hash(),
                    id,
                );
            }
            AddTorrentResponse::ListOnly(response) => log_list_only(&response),
            AddTorrentResponse::Added(_, handle) => {
                added = true;
                handles.push(handle);
            }
        }
    }
    Ok((added, handles))
}

async fn wait_for_downloads(
    download_opts: &DownloadOpts,
    added: bool,
    handles: &[Arc<ManagedTorrent>],
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    if download_opts.list {
        return Ok(());
    }
    if !added {
        anyhow::bail!("no torrents were added")
    }
    if !download_opts.exit_on_finish {
        // Sleep forever.
        cancel.cancelled().await;
        bail!("cancelled");
    }
    let results = futures::future::join_all(handles.iter().map(|h| h.wait_until_completed()));
    let results = tokio::select! {
        _ = cancel.cancelled() => {
            bail!("cancelled");
        },
        r = results => r
    };
    if results.iter().any(|r| r.is_err()) {
        anyhow::bail!("some downloads failed")
    }
    info!("All downloads completed, exiting");
    Ok(())
}

async fn run_download(
    download_opts: &DownloadOpts,
    opts: &Opts,
    mut sopts: SessionOptions,
    http_api_opts: HttpApiOptions,
    log_config: InitLoggingResult,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    if download_opts.torrent_path.is_empty() {
        anyhow::bail!("you must provide at least one URL to download")
    }

    disable_persistence(&mut sopts);

    let mut disable_http_api = download_opts.disable_http_api;

    if download_opts.list {
        sopts.listen = None;
        disable_http_api = true;
    }

    if let Some(listen) = sopts.listen.as_mut() {
        // We are creating an ephemeral download, no point in port forwarding.
        listen.enable_upnp_port_forwarding = false;
    }

    let session = Session::new_with_opts(
        download_opts
            .output_folder
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_default(),
        sopts,
    )
    .await
    .context("error initializing rqbit session")?;

    spawn_stats_printer(session.clone());

    if !disable_http_api {
        let http_api_fut = start_http_api(
            cancel.clone(),
            session.clone(),
            opts.http_api_listen_addr
                .unwrap_or((Ipv4Addr::LOCALHOST, 0).into()),
            http_api_opts,
            opts,
            log_config,
        )
        .await?;
        librqbit_spawn(debug_span!("http_api"), "http_api", http_api_fut);
    }

    let (added, handles) = add_download_torrents(&session, download_opts, opts).await?;
    wait_for_downloads(download_opts, added, &handles, &cancel).await
}

fn share_version(share_opts: &ShareOpts) -> TorrentVersion {
    if share_opts.hybrid {
        TorrentVersion::Hybrid
    } else if share_opts.v2 {
        TorrentVersion::V2
    } else {
        TorrentVersion::V1
    }
}

async fn run_share(
    share_opts: &ShareOpts,
    opts: &Opts,
    mut sopts: SessionOptions,
    http_api_opts: HttpApiOptions,
    log_config: InitLoggingResult,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    if share_opts.path.is_empty() {
        anyhow::bail!("you must provide a path to share")
    }

    let path = PathBuf::from(&share_opts.path);
    if !path.exists() {
        anyhow::bail!("{path:?} does not exist")
    }

    disable_persistence(&mut sopts);

    if sopts.listen.is_none() {
        anyhow::bail!("you disabled all listeners, can't share");
    }

    let trackers = sopts
        .trackers
        .iter()
        .chain(share_opts.trackers.iter())
        .map(|t| t.to_string())
        .collect();

    // Before anything is started: a mistake in the web seeds (more than 32, say) is found now.
    let create_options = share_create_options(share_opts, trackers);
    create_options
        .web_seed_urls()
        .context("invalid --web-seed")?;

    let session = Session::new_with_opts(PathBuf::new(), sopts)
        .await
        .context("error initializing rqbit session")?;

    let http_api_fut = start_http_api(
        cancel,
        session.clone(),
        opts.http_api_listen_addr
            .unwrap_or((Ipv6Addr::UNSPECIFIED, 0).into()),
        http_api_opts,
        opts,
        log_config,
    )
    .await?;

    let (create_result, _) = session
        .create_and_serve_torrent(&path, create_options)
        .await
        .context("error creating and sharing torrent")?;

    spawn_stats_printer(session.clone());

    tracing::warn!(
        "WARNING: torrents are public, anyone can download it, even if they don't have the magnet link"
    );
    println!("share this magnet link: {}", create_result.as_magnet());

    http_api_fut.await
}

async fn start_http_api(
    cancel: CancellationToken,
    session: Arc<Session>,
    listen_addr: SocketAddr,
    http_api_opts: HttpApiOptions,
    opts: &Opts,
    log_config: InitLoggingResult,
) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<> + 'static> {
    let api = Api::new(
        session.clone(),
        Some(log_config.rust_log_reload_tx),
        Some(log_config.line_broadcast),
    );

    #[cfg(target_os = "linux")]
    let systemd_listener = api_socket_from_systemd().unwrap_or_else(|e| {
        error!("systemd socket-activation failed: {e}");
        None
    });
    #[cfg(not(target_os = "linux"))]
    let systemd_listener = None;
    let http_api = HttpApi::new(api, Some(http_api_opts));
    let listener = match systemd_listener {
        Some(listener) => listener,
        None => TcpListener::bind_tcp(listen_addr, Default::default())
            .with_context(|| format!("error binding HTTP server to {listen_addr}"))?,
    };

    let listen_addr = listener.bind_addr();
    info!("started HTTP API at http://{listen_addr}");

    let mut upnp_server = {
        match opts.enable_upnp_server {
            true => {
                if listen_addr.ip().is_loopback() {
                    bail!(
                        "cannot enable UPNP server as HTTP API listen addr is localhost. Change --http-api-listen-addr to start with 0.0.0.0"
                    );
                }
                let server = session
                    .make_upnp_adapter(
                        opts.upnp_server_friendly_name.clone().unwrap_or_else(|| {
                            format!("rqbit@{}", gethostname::gethostname().to_string_lossy())
                        }),
                        listen_addr.port(),
                    )
                    .await
                    .context("error starting UPNP server")?;
                Some(server)
            }
            false => None,
        }
    };

    let upnp_router = upnp_server.as_mut().and_then(|s| s.take_router().ok());
    let http_api_fut = http_api.make_http_api_and_run(listener, upnp_router);

    Ok(async move {
        let res = match upnp_server {
            Some(srv) => {
                let upnp_fut = srv.run_ssdp_forever();

                tokio::select! {
                    r = http_api_fut => r,
                    r = upnp_fut => r
                }
            }
            None => tokio::select! {
                _ = cancel.cancelled() => bail!("cancelled"),
                r = http_api_fut => r,
            },
        };
        res.context("error running server")
    })
}

async fn stats_printer(session: Arc<Session>) -> Result<(), &'static str> {
    loop {
        session.with_torrents(|torrents| {
                for (idx, torrent) in torrents {
                    let stats = torrent.stats();
                    if let TorrentStatsState::Initializing = stats.state {
                        let total = stats.total_bytes;
                        let progress = stats.progress_bytes;
                        let pct =  (progress as f64 / total as f64) * 100f64;
                        info!("[{}] initializing {:.2}%", idx, pct);
                        continue;
                    }
                    let (live, live_stats) = match (torrent.live(), stats.live.as_ref()) {
                        (Some(live), Some(live_stats)) => (live, live_stats),
                        _ => continue
                    };
                    let down_speed = live.down_speed_estimator();
                    let up_speed = live.up_speed_estimator();
                    let total = stats.total_bytes;
                    let progress = stats.progress_bytes;
                    let downloaded_pct = if stats.finished {
                        100f64
                    } else {
                        (progress as f64 / total as f64) * 100f64
                    };
                    let time_remaining = down_speed.time_remaining();
                    let eta = match &time_remaining {
                        Some(d) => format!(", ETA: {d:?}"),
                        None => String::new()
                    };
                    let peer_stats = &live_stats.snapshot.peer_stats;
                    info!(
                        "[{}]: {:.2}% ({:.2} / {:.2}), ↓{:.2} MiB/s, ↑{:.2} MiB/s ({:.2}){}, {{live: {}, queued: {}, dead: {}, known: {}}}",
                        idx,
                        downloaded_pct,
                        SF::new(progress),
                        SF::new(total),
                        down_speed.mbps(),
                        up_speed.mbps(),
                        SF::new(live_stats.snapshot.uploaded_bytes),
                        eta,
                        peer_stats.live,
                        peer_stats.queued + peer_stats.connecting,
                        peer_stats.dead,
                        peer_stats.seen,
                    );
                }
            });
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn spawn_stats_printer(session: Arc<Session>) {
    librqbit_spawn(
        trace_span!("stats_printer"),
        "stats_printer",
        stats_printer(session.clone()),
    );
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use librqbit::{CreateTorrentError, TorrentVersion};

    use crate::{Opts, ShareOpts, SubCommand, share_create_options};

    fn parse(arguments: &[&str]) -> Result<ShareOpts, clap::Error> {
        let mut argv = vec!["rqbit", "share"];
        argv.extend_from_slice(arguments);
        match Opts::try_parse_from(argv)?.subcommand {
            SubCommand::Share(share) => Ok(share),
            _ => unreachable!("not the share subcommand"),
        }
    }

    fn encryption(arguments: &[&str]) -> Result<librqbit::EncryptionOptions, clap::Error> {
        let mut argv = vec!["rqbit"];
        argv.extend_from_slice(arguments);
        argv.extend_from_slice(&["share", "/data"]);
        Ok(crate::encryption_options(&Opts::try_parse_from(argv)?))
    }

    /// With no flag, the command line asks for exactly the library's defaults.
    #[test]
    fn encryption_defaults_are_the_librarys() {
        assert_eq!(
            encryption(&[]).unwrap(),
            librqbit::EncryptionOptions::default()
        );
    }

    #[test]
    fn every_encryption_flag_reaches_the_options() {
        use librqbit::{EncryptionLevel, EncryptionPolicy, OutgoingFirst};
        let options = encryption(&[
            "--encryption",
            "required",
            "--encryption-level",
            "rc4",
            "--no-prefer-rc4",
            "--encryption-first=plain",
            "--mse-timeout",
            "750ms",
        ])
        .unwrap();
        assert_eq!(options.policy, EncryptionPolicy::Required);
        assert_eq!(options.level, EncryptionLevel::Rc4);
        assert!(!options.prefer_rc4);
        assert_eq!(options.outgoing_first, OutgoingFirst::Plain);
        assert_eq!(
            options.handshake_timeout,
            std::time::Duration::from_millis(750)
        );
        assert_eq!(
            encryption(&[
                "--encryption",
                "disabled",
                "--encryption-level",
                "plaintext"
            ])
            .unwrap()
            .policy,
            EncryptionPolicy::Disabled
        );
    }

    #[test]
    fn a_wrong_encryption_value_is_refused() {
        for flag in ["--encryption", "--encryption-level", "--encryption-first"] {
            let error = encryption(&[flag, "sometimes"]).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue, "{flag}");
        }
        assert!(encryption(&["--mse-timeout", "soon"]).is_err());
    }

    #[test]
    fn web_seed_is_repeatable_and_keeps_the_order_given() {
        let share = parse(&[
            "/data",
            "--web-seed",
            "http://one.example/pub/",
            "--web-seed=https://two.example:8443/x/",
        ])
        .unwrap();
        assert_eq!(
            share.web_seeds,
            ["http://one.example/pub/", "https://two.example:8443/x/"]
        );
        assert!(share.trackers.is_empty());
    }

    #[test]
    fn no_web_seed_is_the_default() {
        let share = parse(&["/data"]).unwrap();
        assert!(share.web_seeds.is_empty());
        assert!(share_create_options(&share, vec![]).web_seeds.is_empty());
    }

    /// The value of `--web-seed` is one URL: it is not split at a comma, and the positional
    /// trackers still come after it.
    #[test]
    fn web_seed_takes_exactly_one_value_and_trackers_are_still_positional() {
        let share = parse(&[
            "/data",
            "--web-seed",
            "http://one.example/a,b/",
            "http://tracker.example/announce,udp://t2.example:80",
        ])
        .unwrap();
        assert_eq!(share.web_seeds, ["http://one.example/a,b/"]);
        assert_eq!(share.trackers.len(), 2);

        let share = parse(&[
            "/data",
            "http://tracker.example/announce",
            "--web-seed",
            "http://one.example/",
        ])
        .unwrap();
        assert_eq!(share.trackers.len(), 1);
        assert_eq!(share.web_seeds, ["http://one.example/"]);
    }

    #[test]
    fn web_seed_needs_a_value_and_a_usable_url() {
        let missing = parse(&["/data", "--web-seed"]).err().expect("no value");
        assert_eq!(missing.kind(), clap::error::ErrorKind::InvalidValue);
        let too_long = format!("http://h/{}", "a".repeat(3000));
        for value in [
            "ftp://mirror.example/f",
            "http://user:pw@mirror.example/",
            "",
            "not a url",
            &too_long,
        ] {
            let error = parse(&["/data", "--web-seed", value])
                .err()
                .unwrap_or_else(|| panic!("{value:?} was accepted"));
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{value:?}"
            );
        }
        let error = parse(&["/data", "--web-seed", "ftp://mirror.example/f"])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("--web-seed"), "{error}");
        assert!(error.contains("only http and https"), "{error}");
    }

    #[test]
    fn the_options_carry_the_web_seeds_with_the_other_create_options() {
        let share = parse(&[
            "/data",
            "--hybrid",
            "--name",
            "named",
            "--web-seed",
            "http://one.example/",
            "--web-seed",
            "http://two.example/",
        ])
        .unwrap();
        let options = share_create_options(&share, vec!["http://t.example/a".to_owned()]);
        assert_eq!(options.version, TorrentVersion::Hybrid);
        assert_eq!(options.name, Some("named"));
        assert_eq!(options.trackers, ["http://t.example/a"]);
        assert_eq!(
            options.web_seed_urls().unwrap(),
            ["http://one.example/", "http://two.example/"]
        );
    }

    /// More than the cap is not caught by the per-value check, but by the options, which
    /// `rqbit share` checks before it starts anything.
    #[test]
    fn too_many_different_web_seeds_are_found_in_the_options() {
        let mut arguments = vec!["/data".to_owned()];
        for i in 0..33 {
            arguments.push("--web-seed".to_owned());
            arguments.push(format!("http://mirror{i}.example/"));
        }
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let share = parse(&arguments).unwrap();
        assert_eq!(share.web_seeds.len(), 33);
        assert_eq!(
            share_create_options(&share, vec![])
                .web_seed_urls()
                .unwrap_err(),
            CreateTorrentError::TooManyWebSeeds { count: 33, max: 32 }
        );
    }

    #[test]
    fn the_help_describes_web_seed() {
        use clap::CommandFactory;
        let mut command = Opts::command();
        let share = command.find_subcommand_mut("share").unwrap();
        let help = share.render_long_help().to_string();
        assert!(help.contains("--web-seed <URL>"), "{help}");
        assert!(help.contains("url-list"), "{help}");
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_parse_umask() {
        use crate::parse_umask;
        let range = b'0'..=b'7';
        for d0 in range.clone() {
            for d1 in range.clone() {
                for d2 in range.clone() {
                    let inp = [d0, d1, d2];
                    let inp_str = std::str::from_utf8(&inp).unwrap();
                    let parsed = parse_umask(inp_str).expect(inp_str);
                    let expected = format!("{parsed:03o}");
                    assert_eq!(inp_str, expected);
                }
            }
        }
    }
}
