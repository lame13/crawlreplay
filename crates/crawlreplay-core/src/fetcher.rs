use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Client;
use tokio::sync::{Mutex, Semaphore};

use crate::error::FetchError;
use crate::extractor::{extract_from_html, ExtractedData};
use crate::release::{HreflangLink, RedirectStep, ReleaseObservation};

/// Configuration for the HTTP fetcher.
#[derive(Debug, Clone)]
pub struct FetcherConfig {
    /// Maximum concurrent requests.
    pub concurrency: usize,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Total request timeout, including the response body.
    pub request_timeout: Duration,
    /// Maximum response body bytes.
    pub max_response_bytes: u64,
    /// Maximum redirect hops.
    pub max_redirects: usize,
    /// Exact allowed origins, including scheme and explicit port (empty allows
    /// every origin that passes the network policy).
    pub allowed_origins: Vec<String>,
    /// Allow private/link-local/loopback targets for an explicitly allowed origin.
    pub allow_private: bool,
    /// Minimum interval between request starts (for rate limiting).
    pub min_interval: Duration,
}

impl Default for FetcherConfig {
    fn default() -> Self {
        Self {
            concurrency: 10,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            max_response_bytes: 5 * 1024 * 1024,
            max_redirects: 10,
            allowed_origins: vec![],
            allow_private: false,
            min_interval: Duration::from_millis(100),
        }
    }
}

/// HTTP fetcher for release replay.
pub struct Fetcher {
    client: Client,
    config: FetcherConfig,
    semaphore: Arc<Semaphore>,
    last_request: Mutex<Option<std::time::Instant>>,
}

impl Fetcher {
    pub fn new(config: FetcherConfig) -> Result<Self, FetchError> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&config.concurrency) {
            return Err(FetchError::RequestBuild(format!(
                "concurrency must be between 1 and {}",
                Semaphore::MAX_PERMITS
            )));
        }

        for origin in &config.allowed_origins {
            let parsed = url::Url::parse(origin).map_err(|_| {
                FetchError::RequestBuild("allowed origin is not a valid URL".to_string())
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(FetchError::RequestBuild(
                    "allowed origin must be an HTTP(S) origin".to_string(),
                ));
            }
        }

        let resolver = Arc::new(SafeResolver {
            allow_private: config.allow_private,
        });
        let client = Client::builder()
            .user_agent(concat!("crawlreplay/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(resolver)
            .build()
            .map_err(sanitize_reqwest_error)?;

        let semaphore = Arc::new(Semaphore::new(config.concurrency));

        Ok(Self {
            client,
            config,
            semaphore,
            last_request: Mutex::new(None),
        })
    }

    /// Fetch a URL and return an observation with all query values redacted.
    pub async fn fetch(&self, url: &str, method: &str) -> Result<ReleaseObservation, FetchError> {
        let requested_url = url::Url::parse(url)
            .map_err(|_| FetchError::RequestBuild("request URL is invalid".to_string()))?;
        self.validate_target(&requested_url)?;

        if !matches!(method, "GET" | "HEAD") {
            return Err(FetchError::RequestBuild(
                "only GET and HEAD requests can be replayed".to_string(),
            ));
        }

        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|_| FetchError::Network("request limiter closed".to_string()))?;

        let start = std::time::Instant::now();
        let mut redirects = Vec::new();
        let mut current_url = requested_url.clone();

        for hop in 0..=self.config.max_redirects {
            self.wait_for_rate_limit().await;
            self.validate_target(&current_url)?;

            let request = match method {
                "HEAD" => self.client.head(current_url.clone()),
                "GET" => self.client.get(current_url.clone()),
                _ => unreachable!("method was validated above"),
            }
            .header(reqwest::header::ACCEPT_ENCODING, "identity");

            let mut response = request.send().await.map_err(|error| {
                if error.is_timeout() {
                    FetchError::Timeout(self.config.request_timeout.as_millis() as u64)
                } else {
                    sanitize_reqwest_error(error)
                }
            })?;
            let status = response.status().as_u16();

            if response.status().is_redirection() {
                if hop >= self.config.max_redirects {
                    return Err(FetchError::TooManyRedirects(hop));
                }

                if let Some(location) = response.headers().get(reqwest::header::LOCATION) {
                    let location = location.to_str().map_err(|_| {
                        FetchError::Network("redirect location is not valid text".to_string())
                    })?;
                    let next_url = resolve_url(&current_url, location)?;
                    self.validate_target(&next_url)?;
                    redirects.push(RedirectStep {
                        from: redact_url_for_output(current_url.as_str()),
                        to: redact_url_for_output(next_url.as_str()),
                        status,
                    });
                    current_url = next_url;
                    continue;
                }
            }

            let content_length = response.content_length().unwrap_or(0);
            if content_length > self.config.max_response_bytes {
                return Err(FetchError::ResponseTooLarge(content_length));
            }

            let final_url = response.url().clone();
            let headers = response.headers().clone();
            let body = if method == "HEAD" {
                Vec::new()
            } else {
                read_limited_body(&mut response, self.config.max_response_bytes).await?
            };
            let elapsed = start.elapsed().as_millis() as u64;
            let body_text = String::from_utf8_lossy(&body);

            let x_robots_tags: Vec<String> = headers
                .get_all("x-robots-tag")
                .iter()
                .filter_map(|value| value.to_str().ok().map(str::to_string))
                .collect();

            let mut extracted = if method != "HEAD" && !body.is_empty() {
                extract_from_html(&body_text)
            } else {
                ExtractedData::default()
            };
            extracted.canonical = extracted
                .canonical
                .map(|value| resolve_link_for_output(&final_url, &value));
            extracted.hreflang = extracted
                .hreflang
                .into_iter()
                .map(|link| HreflangLink {
                    lang: link.lang,
                    href: resolve_link_for_output(&final_url, &link.href),
                })
                .collect();

            let indexable = determine_indexability(&extracted.robots_meta, &x_robots_tags);
            let redacted_requested = redact_url_for_output(requested_url.as_str());
            let redacted_final = redact_url_for_output(final_url.as_str());

            return Ok(ReleaseObservation {
                requested_url: redacted_requested.clone(),
                fetch_url: (redacted_final != redacted_requested).then_some(redacted_final),
                method: method.to_string(),
                status: Some(status),
                redirects,
                canonical: extracted.canonical,
                robots_meta: extracted.robots_meta,
                x_robots_tags,
                hreflang: extracted.hreflang,
                schema_types: extracted.schema_types,
                indexable,
                content_fingerprint: extracted.content_fingerprint,
                timing_ms: Some(elapsed),
                error: None,
            });
        }

        Err(FetchError::TooManyRedirects(self.config.max_redirects))
    }

    async fn wait_for_rate_limit(&self) {
        if self.config.min_interval.is_zero() {
            return;
        }

        let mut last = self.last_request.lock().await;
        if let Some(remaining) =
            last.and_then(|previous| self.config.min_interval.checked_sub(previous.elapsed()))
        {
            tokio::time::sleep(remaining).await;
        }
        *last = Some(std::time::Instant::now());
    }

    fn validate_target(&self, url: &url::Url) -> Result<(), FetchError> {
        match url.scheme() {
            "http" | "https" => {}
            scheme => return Err(FetchError::UnsupportedScheme(scheme.to_string())),
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::BlockedTarget(
                "embedded credentials are not allowed".to_string(),
            ));
        }

        let host = url
            .host_str()
            .ok_or_else(|| FetchError::BlockedTarget("target has no host".to_string()))?;
        if !self.config.allowed_origins.is_empty() {
            let origin = url.origin().ascii_serialization();
            if !self
                .config
                .allowed_origins
                .iter()
                .any(|allowed| allowed.trim_end_matches('/').eq_ignore_ascii_case(&origin))
            {
                return Err(FetchError::BlockedTarget(format!(
                    "origin is not allowed: {origin}"
                )));
            }
        }

        if !self.config.allow_private {
            if host.eq_ignore_ascii_case("localhost") {
                return Err(FetchError::BlockedTarget(
                    "private network target: localhost".to_string(),
                ));
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                if is_disallowed_ip(ip) {
                    return Err(FetchError::BlockedTarget(format!(
                        "private or special-use network target: {host}"
                    )));
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug)]
struct SafeResolver {
    allow_private: bool,
}

impl Resolve for SafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(boxed_error)?;
            let addresses: Vec<SocketAddr> = resolved.collect();
            if addresses.is_empty() {
                return Err(boxed_message("DNS returned no addresses"));
            }
            if !allow_private
                && addresses
                    .iter()
                    .any(|address| is_disallowed_ip(address.ip()))
            {
                return Err(boxed_message(
                    "DNS resolved to a private or special-use address",
                ));
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

async fn read_limited_body(
    response: &mut reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, FetchError> {
    let capacity = response.content_length().unwrap_or(0).min(max_bytes) as usize;
    let mut body = Vec::with_capacity(capacity);
    while let Some(chunk) = response.chunk().await.map_err(sanitize_reqwest_error)? {
        let next_size = body.len().saturating_add(chunk.len()) as u64;
        if next_size > max_bytes {
            return Err(FetchError::ResponseTooLarge(next_size));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn determine_indexability(robots_meta: &[String], x_robots_tags: &[String]) -> Option<bool> {
    let has_noindex = robots_meta
        .iter()
        .chain(x_robots_tags.iter())
        .flat_map(|value| value.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("noindex"));
    Some(!has_noindex)
}

fn resolve_url(base: &url::Url, relative: &str) -> Result<url::Url, FetchError> {
    base.join(relative)
        .map_err(|_| FetchError::Network("redirect location is invalid".to_string()))
}

fn resolve_link_for_output(base: &url::Url, link: &str) -> String {
    base.join(link)
        .map(|url| redact_url_for_output(url.as_str()))
        .unwrap_or_else(|_| redact_url_for_output(link))
}

/// Redact every query value while keeping parameter names and duplicate order.
pub fn redact_url_for_output(raw: &str) -> String {
    let Ok(mut url) = url::Url::parse(raw) else {
        return redact_unparsed_url(raw);
    };
    url.set_fragment(None);
    let Some(query) = url.query().map(str::to_string) else {
        return url.to_string();
    };
    url.set_query(None);
    let shape = redact_query_values(&query);
    if shape.is_empty() {
        url.to_string()
    } else {
        format!("{url}?{shape}")
    }
}

fn redact_unparsed_url(raw: &str) -> String {
    let without_fragment = raw.split_once('#').map_or(raw, |(before, _)| before);
    match without_fragment.split_once('?') {
        Some((base, query)) => format!("{base}?{}", redact_query_values(query)),
        None => without_fragment.to_string(),
    }
}

fn redact_query_values(query: &str) -> String {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let key = part.split_once('=').map_or(part, |(key, _)| key);
            format!("{key}=<REDACTED>")
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn sanitize_reqwest_error(error: reqwest::Error) -> FetchError {
    FetchError::Network(error.without_url().to_string())
}

fn boxed_error(error: io::Error) -> Box<dyn Error + Send + Sync> {
    Box::new(error)
}

fn boxed_message(message: &str) -> Box<dyn Error + Send + Sync> {
    Box::new(io::Error::other(message.to_string()))
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_disallowed_ipv4(ip),
        IpAddr::V6(ip) => is_disallowed_ipv6(ip),
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_unspecified()
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && matches!(b, 18 | 19))
        || a >= 240
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // IPv4-compatible, well-known/local NAT64, and discard-only ranges.
        || segments[..6] == [0, 0, 0, 0, 0, 0]
        || (segments[0] == 0x0064
            && segments[1] == 0xff9b
            && (segments[2] == 1 || segments[2..6] == [0, 0, 0, 0]))
        || (segments[0] == 0x0100 && segments[1..4] == [0, 0, 0])
        // IETF protocol assignments (including Teredo and documentation) and
        // the deprecated 6to4 transition range are not direct public targets.
        || (segments[0] == 0x2001 && (segments[1] & 0xfe00) == 0)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[0] == 0x2002
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        || ip.to_ipv4_mapped().is_some_and(is_disallowed_ipv4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn private_and_special_use_addresses_are_blocked() {
        for address in [
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b::1",
            "100::1",
            "2001::1",
            "2002:0808:0808::1",
        ] {
            assert!(is_disallowed_ip(address.parse().unwrap()), "{address}");
        }
        assert!(!is_disallowed_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_disallowed_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn determines_indexability() {
        assert_eq!(determine_indexability(&[], &[]), Some(true));
        assert_eq!(
            determine_indexability(&["noindex, follow".into()], &[]),
            Some(false)
        );
        assert_eq!(
            determine_indexability(&[], &["googlebot: noindex".into()]),
            Some(true)
        );
    }

    #[test]
    fn redacts_query_values_and_fragments() {
        assert_eq!(
            redact_url_for_output("https://example.com/page?token=secret&a=1#part"),
            "https://example.com/page?token=<REDACTED>&a=<REDACTED>"
        );
    }

    #[test]
    fn exact_origin_allowlist_rejects_scheme_or_port_changes() {
        let fetcher = Fetcher::new(FetcherConfig {
            allowed_origins: vec!["https://example.com".into()],
            ..FetcherConfig::default()
        })
        .unwrap();
        assert!(fetcher
            .validate_target(&url::Url::parse("https://example.com/page").unwrap())
            .is_ok());
        assert!(fetcher
            .validate_target(&url::Url::parse("http://example.com/page").unwrap())
            .is_err());
        assert!(fetcher
            .validate_target(&url::Url::parse("https://example.com:8443/page").unwrap())
            .is_err());
    }

    #[tokio::test]
    async fn enforces_body_limit_without_a_content_length_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789")
                .await
                .unwrap();
        });
        let origin = format!("http://{address}");
        let fetcher = Fetcher::new(FetcherConfig {
            max_response_bytes: 4,
            allowed_origins: vec![origin.clone()],
            allow_private: true,
            min_interval: Duration::ZERO,
            ..FetcherConfig::default()
        })
        .unwrap();

        let error = fetcher
            .fetch(&format!("{origin}/page?token=secret"), "GET")
            .await
            .unwrap_err();
        assert!(matches!(error, FetchError::ResponseTooLarge(_)));
        server.await.unwrap();
    }
}
