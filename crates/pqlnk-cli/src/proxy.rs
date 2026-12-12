//! Opens the TCP stream for the WebSocket, through an HTTP CONNECT proxy when the environment names one.
//!
//! reqwest already honors HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY for API calls; this applies the same rules
//! to `/v1/ws` so `listen` and `wait` work on machines whose only way out is a proxy.

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_RESPONSE_HEAD: usize = 16 * 1024;

#[derive(Debug, PartialEq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    /// Value for `Proxy-Authorization`, from credentials in the proxy URL.
    pub auth: Option<String>,
}

/// TCP stream to the host of `target` (a ws:// or wss:// URL), tunneled through a proxy if one applies.
pub async fn connect(target: &Url) -> Result<TcpStream> {
    let host = target.host_str().ok_or_else(|| anyhow!("relay URL has no host"))?;
    let port = target.port_or_known_default().ok_or_else(|| anyhow!("relay URL has no port"))?;
    match proxy_for(target, |k| std::env::var(k).ok())? {
        None => TcpStream::connect((host, port)).await.with_context(|| format!("connecting to {host}:{port}")),
        Some(p) => tunnel(&p, host, port).await,
    }
}

async fn tunnel(p: &Proxy, host: &str, port: u16) -> Result<TcpStream> {
    let mut s = TcpStream::connect((p.host.as_str(), p.port))
        .await
        .with_context(|| format!("connecting to proxy {}:{}", p.host, p.port))?;
    let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: pqlnk/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(a) = &p.auth {
        req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.context("writing CONNECT to proxy")?;

    // Read byte by byte up to the blank line so no tunneled bytes (the TLS handshake) are consumed.
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_RESPONSE_HEAD {
            bail!("proxy response header too long");
        }
        if s.read(&mut b).await.context("reading proxy response")? == 0 {
            bail!("proxy closed the connection during CONNECT");
        }
        head.push(b[0]);
    }
    let status_line = String::from_utf8_lossy(&head);
    let status_line = status_line.lines().next().unwrap_or_default();
    let code = status_line.split_whitespace().nth(1).unwrap_or_default();
    if code != "200" {
        bail!("proxy {}:{} refused CONNECT to {authority}: {status_line}", p.host, p.port);
    }
    Ok(s)
}

/// The proxy for `target` under the usual env conventions, or None for a direct connection.
pub fn proxy_for(target: &Url, env: impl Fn(&str) -> Option<String>) -> Result<Option<Proxy>> {
    let get = |names: &[&str]| names.iter().find_map(|n| env(n).filter(|v| !v.trim().is_empty()));
    let host = target.host_str().unwrap_or_default();
    if let Some(no) = get(&["NO_PROXY", "no_proxy"])
        && no_proxy_matches(&no, host)
    {
        return Ok(None);
    }
    let raw = match target.scheme() {
        "wss" | "https" => get(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]),
        _ => get(&["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]),
    };
    raw.map(|r| parse_proxy(&r)).transpose()
}

fn parse_proxy(raw: &str) -> Result<Proxy> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let u = Url::parse(&with_scheme).with_context(|| format!("invalid proxy URL {raw:?}"))?;
    if u.scheme() != "http" {
        bail!("proxy scheme {}:// is not supported for live delivery; use an http:// proxy", u.scheme());
    }
    let host = u.host_str().ok_or_else(|| anyhow!("proxy URL has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let auth = if u.username().is_empty() {
        None
    } else {
        let user = percent_decode(u.username());
        let pass = percent_decode(u.password().unwrap_or_default());
        Some(format!("Basic {}", base64_std(format!("{user}:{pass}").as_bytes())))
    };
    Ok(Proxy { host, port: u.port().unwrap_or(80), auth })
}

/// curl-style NO_PROXY: `*`, exact hosts, or domain suffixes (with or without a leading dot); ports are ignored.
fn no_proxy_matches(list: &str, host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    list.split(',').map(|e| e.trim()).filter(|e| !e.is_empty()).any(|e| {
        if e == "*" {
            return true;
        }
        let e = e.trim_start_matches('[');
        let e = match e.rsplit_once("]:") {
            Some((h, _)) => h,
            None if e.matches(':').count() == 1 => e.split(':').next().unwrap_or(e),
            None => e.trim_end_matches(']'),
        };
        let e = e.trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
        host == e || host.ends_with(&format!(".{e}"))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn base64_std(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n =
            (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() { T[(n >> shift) as usize & 63] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn no_proxy_env_means_direct() {
        assert_eq!(proxy_for(&url("wss://pqlnk.com/v1/ws"), env(&[])).unwrap(), None);
    }

    #[test]
    fn https_proxy_with_credentials() {
        let e = env(&[("HTTPS_PROXY", "http://us%40r:p%3Ass@proxy.internal:3128")]);
        let p = proxy_for(&url("wss://pqlnk.com/v1/ws"), e).unwrap().unwrap();
        assert_eq!(p.host, "proxy.internal");
        assert_eq!(p.port, 3128);
        // base64("us@r:p:ss")
        assert_eq!(p.auth.as_deref(), Some("Basic dXNAcjpwOnNz"));
    }

    #[test]
    fn scheme_selects_variable_and_all_proxy_falls_back() {
        let e = env(&[("HTTP_PROXY", "http://plain:8080"), ("ALL_PROXY", "http://all:9000")]);
        assert_eq!(proxy_for(&url("ws://relay:8787/v1/ws"), &e).unwrap().unwrap().host, "plain");
        assert_eq!(proxy_for(&url("wss://pqlnk.com/v1/ws"), &e).unwrap().unwrap().host, "all");
    }

    #[test]
    fn lowercase_and_bare_host_port() {
        let p = proxy_for(&url("wss://pqlnk.com/"), env(&[("https_proxy", "proxy:3128")])).unwrap().unwrap();
        assert_eq!((p.host.as_str(), p.port, p.auth), ("proxy", 3128, None));
    }

    #[test]
    fn no_proxy_rules() {
        let e = |np: &str| env(&[("HTTPS_PROXY", "http://proxy:3128"), ("NO_PROXY", np)]);
        let target = url("wss://relay.pqlnk.com/v1/ws");
        assert!(proxy_for(&target, e("pqlnk.com")).unwrap().is_none());
        assert!(proxy_for(&target, e(".pqlnk.com")).unwrap().is_none());
        assert!(proxy_for(&target, e("localhost, relay.pqlnk.com:443")).unwrap().is_none());
        assert!(proxy_for(&target, e("*")).unwrap().is_none());
        assert!(proxy_for(&target, e("other.com,lnk.com")).unwrap().is_some());
    }

    #[test]
    fn socks_is_rejected_clearly() {
        let err = proxy_for(&url("wss://pqlnk.com/"), env(&[("ALL_PROXY", "socks5://p:1080")])).unwrap_err();
        assert!(err.to_string().contains("socks5"));
    }

    #[test]
    fn base64_padding() {
        assert_eq!(base64_std(b"a"), "YQ==");
        assert_eq!(base64_std(b"ab"), "YWI=");
        assert_eq!(base64_std(b"abc"), "YWJj");
        assert_eq!(base64_std(b"Aladdin:open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }
}
