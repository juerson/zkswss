use clap::Parser;
use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::TcpListener;
use tracing::{error, info, warn, Level};
use tracing_subscriber::{fmt::format::FmtSpan, EnvFilter, FmtSubscriber};
use zks_client_cli::{
    cli::{Args, Mode},
    dns::{self, DnsConfig},
    proxy::{
        http::HttpProxyServer, mixed::MixedProxyServer, router::ProxyRouter, socks5::Socks5Server,
    },
    tunnel::{
        client::TunnelClient,
        ech::{EchModeArg, EchProvider, EchSettings},
    },
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// 初始化日志系统
fn init_tracing(verbose: bool) -> Result<(), BoxError> {
    let level = if verbose { Level::DEBUG } else { Level::INFO };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(false)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level.as_str())),
        )
        .with_timer(tracing_subscriber::fmt::time::OffsetTime::new(
            time::UtcOffset::from_hms(8, 0, 0)?,
            time::macros::format_description!("[hour]:[minute]:[second]"),
        ))
        .with_span_events(FmtSpan::NONE)
        .finish();

    tracing::subscriber::set_global_default(subscriber)?;
    Ok(())
}

/// 路径解析：相对于可执行文件的路径
fn resolve_path(path: &str) -> PathBuf {
    let path_obj = Path::new(path);
    if path_obj.is_absolute() {
        return path_obj.to_path_buf();
    }

    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|parent| parent.join(path_obj)))
        .unwrap_or_else(|| path_obj.to_path_buf())
}

/// 解析备份地址(PRXYIP)
fn parse_backup_addrs(addrs: &Option<String>) -> Vec<zks_proto::BackupAddr> {
    addrs
        .as_ref()
        .map(|s| {
            s.split(',')
                .filter_map(|part| {
                    let mut iter = part.trim().splitn(2, ':');
                    let host = iter.next()?;
                    let port = iter.next()?.parse().ok()?;
                    Some(zks_proto::BackupAddr {
                        host: host.to_string(),
                        port,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 加载路由规则
async fn load_router(path: &Option<String>) -> Option<Arc<ProxyRouter>> {
    let file_path = path.as_ref()?;
    let resolved = resolve_path(file_path);

    info!("📋 Loading routing rules from: {:?}", resolved);

    match ProxyRouter::from_file(resolved.to_string_lossy().as_ref()).await {
        Ok(router) => {
            info!("✅ Rules loaded successfully");
            Some(Arc::new(router))
        }
        Err(e) => {
            error!("❌ Failed to load rules: {}", e);
            None
        }
    }
}

/// 核心代理运行逻辑
async fn run_proxy(
    args: Args,
    tunnel: TunnelClient,
    dns_config: DnsConfig,
) -> Result<(), BoxError> {
    let addr: SocketAddr = format!("{}:{}", args.bind, args.port).parse()?;
    let listener = TcpListener::bind(addr).await?;
    let router = load_router(&args.rules_file).await;

    // ── DNS 防泄漏装配 ──────────────────────────────────────────────────────
    // 解析器注入路由判定：DIRECT 目标用 direct-nameserver（国内 DoH），
    // PROXY 目标用 nameserver（默认 tunnel:// → Worker DoH）。配置里的
    // listen 会额外启动本地 UDP+TCP DNS 服务（系统 DNS 指向它即可全应用防泄漏）。
    let classifier: Option<Arc<dyn dns::RouteClassifier>> = router
        .as_ref()
        .map(|r| r.clone() as Arc<dyn dns::RouteClassifier>);
    let resolver = match dns::start(dns_config, tunnel.clone(), classifier).await {
        Ok(r) => r,
        Err(e) => {
            error!("❌ DNS 初始化失败: {}", e);
            return Err(Box::new(e));
        }
    };

    match args.mode {
        Mode::Socks5 => {
            info!("🚀 SOCKS5 proxy listening on {}", addr);
            let server = match router {
                Some(r) => Socks5Server::with_router_and_mode(tunnel, r, args.mode),
                None => Socks5Server::with_mode(tunnel, args.mode),
            };
            server.with_dns_resolver(resolver).run(listener).await?;
        }
        Mode::Http => {
            info!("🚀 HTTP proxy listening on {}", addr);
            let server = match router {
                Some(r) => HttpProxyServer::with_router_and_mode(tunnel, r, args.mode),
                None => HttpProxyServer::with_mode(tunnel, args.mode),
            };
            server.with_dns_resolver(resolver).run(listener).await?;
        }
        Mode::Mixed => {
            info!("🚀 Mixed proxy (SOCKS5 + HTTP) listening on {}", addr);
            let server = match router {
                Some(r) => MixedProxyServer::with_router_and_mode(tunnel, r, args.mode),
                None => MixedProxyServer::with_mode(tunnel, args.mode),
            };
            server.with_dns_resolver(resolver).run(listener).await?;
        }
    }
    Ok(())
}

fn print_banner(args: &Args) {
    println!(
        r#"
╔══════════════════════════════════════════════════════════════╗
║         ZKS-Worker Client - Proxy Mode                       ║
╠══════════════════════════════════════════════════════════════╣
║  Worker: {:<51} ║
║  Mode:   {:<51} ║
║  Listen: {:<51} ║
║  ECH:    {:<51} ║
╚══════════════════════════════════════════════════════════════╝"#,
        args.worker,
        format!("{:?}", args.mode),
        format!("{}:{}", args.bind, args.port),
        format!("{:?}", args.ech)
    );
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args = Args::parse();

    init_tracing(args.verbose)?;
    print_banner(&args);
    // 便于区分二进制新旧：老版本不认识 direct-nameserver 等字段，会在下面报
    // unknown field。看到这一行说明配置结构至少是 v2。
    info!(
        "zks-core {} — DNS schema v2 (direct/proxy/proxy-server-nameserver)",
        env!("CARGO_PKG_VERSION")
    );

    let backup_addrs = parse_backup_addrs(&args.backup_addrs);

    // DNS 配置在联网前校验：非法配置直接退出，给出人话报错（shoes validate 风格）。
    // dns.yaml 不存在 → 内置默认（内部解析全走隧道，不开监听器）。
    let dns_path = args.dns_file.as_deref().map(resolve_path);
    let dns_config = match DnsConfig::load(dns_path.as_deref()) {
        Ok(cfg) => {
            let describe = |ups: &[zks_client_cli::dns::config::UpstreamSpec]| {
                ups.iter()
                    .map(|u| match u {
                        zks_client_cli::dns::config::UpstreamSpec::Tunnel => {
                            "tunnel://".to_string()
                        }
                        zks_client_cli::dns::config::UpstreamSpec::Doh(d) => d.url.clone(),
                        zks_client_cli::dns::config::UpstreamSpec::System => {
                            "system://".to_string()
                        }
                    })
                    .collect::<Vec<_>>()
            };
            info!(
                "📡 DNS config: listen={:?}, ipv6={}, nameserver={:?}, direct={:?}, proxy={:?}, policy={}, fallback-system={}",
                cfg.listen,
                cfg.ipv6,
                describe(&cfg.nameserver),
                cfg.direct_nameserver.as_deref().map(|u| describe(u)),
                cfg.proxy_nameserver.as_deref().map(|u| describe(u)),
                cfg.nameserver_policy.len(),
                cfg.fallback_system
            );
            cfg
        }
        Err(e) => {
            error!("❌ DNS 配置错误: {}", e);
            return Err(e.into());
        }
    };

    // 建立隧道连接
    // 先用 `proxy-server-nameserver`（字面 IP DoH）解析 worker 域名，
    // 避免系统 DNS 看到 worker 域名；`--cf-ip` 已给出优选地址时无需解析。
    // 拿不到时回退系统解析（保持可用性）。
    let cf_ip_active = args
        .cf_ip
        .as_deref()
        .and_then(zks_client_cli::tunnel::resolve_cf_ip)
        .is_some();
    let endpoint_ip = if cf_ip_active {
        None
    } else {
        match zks_client_cli::tunnel::parse_ws_url(&args.worker) {
            Some((host, port, _)) => dns::resolve_tunnel_endpoint(&dns_config, &host, port)
                .await
                .map(|addr| addr.ip()),
            None => None,
        }
    };

    // ECH 配置必须在首次 TLS 握手前准备好；DoH 查询不经过隧道，避免循环依赖。
    let ech = match args.ech {
        EchModeArg::Off => None,
        mode => {
            let is_auto = mode == EchModeArg::Auto;
            let settings = EchSettings {
                mode,
                domain: args.ech_domain.clone(),
                doh: args.ech_doh.clone(),
                config_b64: args.ech_config.clone(),
            };
            match EchProvider::from_settings(settings, &dns_config) {
                Ok(provider) => {
                    let (host, _, _) = zks_client_cli::tunnel::parse_ws_url(&args.worker)
                        .ok_or("invalid --worker url")?;
                    match provider.warmup(&host).await {
                        Ok(info) => {
                            info!(
                                "ECH ready: source={}, config={} bytes",
                                info.source, info.config_len
                            );
                            Some(Arc::new(provider))
                        }
                        Err(e) if is_auto => {
                            warn!(
                                "ECH unavailable at startup, will retry/fallback to native TLS: {:#}",
                                e
                            );
                            Some(Arc::new(provider))
                        }
                        Err(e) => {
                            return Err(format!("ECH 强制模式启动失败: {:#}", e).into());
                        }
                    }
                }
                Err(e) if is_auto => {
                    warn!("ECH disabled for this run: {:#}", e);
                    None
                }
                Err(e) => return Err(format!("ECH 配置错误: {:#}", e).into()),
            }
        }
    };

    info!("Connecting to ZKS-Worker: {}...", args.worker);
    let tunnel = TunnelClient::connect_ws_with_options(
        &args.worker,
        args.auth_token.clone(),
        backup_addrs,
        args.cf_ip.clone(),
        endpoint_ip,
        ech,
    )
    .await
    .map_err(|e| {
        error!("❌ Failed to connect: {}", e);
        e
    })?;

    info!("✅ Connected to Worker!");

    // 后台看门狗：CF/Worker 掐断 WebSocket 时立刻重连，
    // 而不是等下一个请求撞上死隧道才触发（那会丢一次页面加载）。
    let _supervisor = tunnel.spawn_supervisor();

    // 启动代理服务
    run_proxy(args, tunnel, dns_config).await
}
