use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    extract::ConnectInfo,
    http::{HeaderMap, Request, Response},
};
use ipnetwork::IpNetwork;
use pero_config::blocks::ClientIpHeader;
use tower::{Layer, Service};

#[derive(Debug, Clone, Copy)]
pub struct ResolvedClientIp(pub Option<IpNetwork>);

pub fn client_ip_layer(trusted_proxies: Vec<IpNetwork>, header: ClientIpHeader) -> ClientIpLayer {
    ClientIpLayer {
        trusted_proxies: trusted_proxies.into(),
        header,
    }
}

#[derive(Debug, Clone)]
pub struct ClientIpLayer {
    trusted_proxies: Arc<[IpNetwork]>,
    header: ClientIpHeader,
}

impl<S> Layer<S> for ClientIpLayer {
    type Service = ClientIpService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ClientIpService {
            inner,
            trusted_proxies: Arc::clone(&self.trusted_proxies),
            header: self.header,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientIpService<S> {
    inner: S,
    trusted_proxies: Arc<[IpNetwork]>,
    header: ClientIpHeader,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ClientIpService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<ReqBody>) -> Self::Future {
        let resolved = resolve_client_ip(&request, &self.trusted_proxies, self.header);
        request.extensions_mut().insert(ResolvedClientIp(resolved));

        self.inner.call(request)
    }
}

fn resolve_client_ip<B>(
    request: &Request<B>,
    trusted_proxies: &[IpNetwork],
    header: ClientIpHeader,
) -> Option<IpNetwork> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()?
        .0
        .ip();
    let ip = if is_trusted_proxy(peer, trusted_proxies) {
        extract_from_forwarded_headers(request.headers(), trusted_proxies, header).unwrap_or(peer)
    } else {
        peer
    };
    Some(ip.into())
}

fn extract_from_forwarded_headers(
    headers: &HeaderMap,
    trusted_proxies: &[IpNetwork],
    header: ClientIpHeader,
) -> Option<IpAddr> {
    let name = match header {
        ClientIpHeader::XRealIp => {
            // X-Real-IP identifies one client, never a chain.
            let mut values = headers.get_all("x-real-ip").iter();
            let value = values.next()?.to_str().ok()?;
            if values.next().is_some() {
                return None;
            }
            return parse_header_ip(value);
        }
        ClientIpHeader::Forwarded => "forwarded",
        ClientIpHeader::XForwardedFor => "x-forwarded-for",
    };

    let mut resolved = None;
    for value in headers.get_all(name).iter().rev() {
        let value = value.to_str().ok()?;
        // Walk from the trusted peer inwards. A malformed hop ends the trust chain.
        for element in rsplit_header(value, ',') {
            let ip = match header {
                ClientIpHeader::Forwarded => parse_forwarded_element(element),
                _ => parse_header_ip(element),
            }?;
            if !is_trusted_proxy(ip, trusted_proxies) {
                return Some(ip);
            }
            resolved = Some(ip);
        }
    }
    resolved
}

// RFC 7239 permits quoted extension values containing commas and semicolons.
// An escaped quote belongs to the value and must not end the quoted string.
fn rsplit_header(value: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut end = value.len();
    value.rsplit(move |ch: char| {
        end -= ch.len_utf8();
        if ch == '"'
            && value[..end]
                .bytes()
                .rev()
                .take_while(|b| *b == b'\\')
                .count()
                .is_multiple_of(2)
        {
            quoted = !quoted;
        }
        !quoted && ch == separator
    })
}

fn parse_forwarded_element(element: &str) -> Option<IpAddr> {
    let mut fields = rsplit_header(element, ';')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("for"));
    let (_, value) = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    parse_header_ip(value)
}

fn parse_header_ip(raw: &str) -> Option<IpAddr> {
    let value = raw.trim();
    let value = match value.strip_prefix('"') {
        Some(quoted) => quoted.strip_suffix('"')?.trim(),
        None => value,
    };
    // Parse the whole value, including any port. Never ignore a suffix after ']'.
    if let Some(ip) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6);
    }
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNetwork]) -> bool {
    trusted_proxies.iter().any(|network| network.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_extensions_do_not_introduce_forwarded_hops_or_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "forwarded",
            r#"for=192.0.2.2;ext="a\",for=192.0.2.3;for=192.0.2.4;b",for=127.0.0.1"#
                .parse()
                .unwrap(),
        );
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        assert_eq!(
            extract_from_forwarded_headers(&headers, &trusted, ClientIpHeader::Forwarded),
            Some("192.0.2.2".parse().unwrap())
        );
    }

    #[test]
    fn trusted_proxies_preserve_address_and_port_forms_across_header_lines() {
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        for (kind, name, first, last, expected) in [
            (
                ClientIpHeader::Forwarded,
                "forwarded",
                "for=unknown, For=\"[2001:db8::1]:443\";proto=https",
                "for=127.0.0.1",
                "2001:db8::1/128",
            ),
            (
                ClientIpHeader::XForwardedFor,
                "x-forwarded-for",
                "unknown, 192.0.2.1:1234",
                "127.0.0.1",
                "192.0.2.1/32",
            ),
        ] {
            let req = Request::builder()
                .header(name, first)
                .header(name, last)
                .extension(ConnectInfo("127.0.0.1:80".parse::<SocketAddr>().unwrap()))
                .body(())
                .unwrap();
            assert_eq!(
                resolve_client_ip(&req, &trusted, kind),
                Some(expected.parse().unwrap())
            );
        }
        assert_eq!(
            parse_header_ip("[2001:db8::2]"),
            parse_header_ip("2001:db8::2")
        );
    }

    #[test]
    fn malformed_and_ambiguous_hops_cannot_supply_the_client_ip() {
        for value in [
            "[::1]junk",
            "[::1]:70000",
            "\"192.0.2.1",
            "192.0.2.1\"",
            "unknown",
        ] {
            assert_eq!(parse_header_ip(value), None, "{value}");
        }
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        let req = Request::builder()
            .header("x-real-ip", "192.0.2.1")
            .header("x-real-ip", "192.0.2.2")
            .header("forwarded", "for=192.0.2.1;For=192.0.2.2")
            .header("x-forwarded-for", "192.0.2.1, [::1]bad")
            .extension(ConnectInfo("127.0.0.1:80".parse::<SocketAddr>().unwrap()))
            .body(())
            .unwrap();
        for kind in [
            ClientIpHeader::XRealIp,
            ClientIpHeader::Forwarded,
            ClientIpHeader::XForwardedFor,
        ] {
            assert_eq!(resolve_client_ip(&req, &trusted, kind), Some(trusted[0]));
        }
    }

    #[test]
    fn unknown_forwarded_hops_break_the_trust_chain() {
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        let request = Request::builder()
            .header("forwarded", "for=192.0.2.1, for=unknown, for=127.0.0.1")
            .header("x-forwarded-for", "192.0.2.1, unknown, 127.0.0.1")
            .extension(ConnectInfo("127.0.0.1:80".parse::<SocketAddr>().unwrap()))
            .body(())
            .unwrap();
        for header in [ClientIpHeader::Forwarded, ClientIpHeader::XForwardedFor] {
            assert_eq!(
                resolve_client_ip(&request, &trusted, header)
                    .unwrap()
                    .ip()
                    .to_string(),
                "127.0.0.1"
            );
        }
    }

    #[test]
    fn only_the_configured_header_from_a_trusted_peer_is_used() {
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        let request = Request::builder()
            .header("forwarded", "for=198.51.100.99")
            .header("x-forwarded-for", "192.0.2.1, 203.0.113.10")
            .extension(ConnectInfo("127.0.0.1:80".parse::<SocketAddr>().unwrap()))
            .body(())
            .unwrap();
        assert_eq!(
            resolve_client_ip(&request, &trusted, ClientIpHeader::XForwardedFor)
                .unwrap()
                .ip()
                .to_string(),
            "203.0.113.10"
        );
        assert_eq!(
            resolve_client_ip(&request, &trusted, ClientIpHeader::Forwarded)
                .unwrap()
                .ip()
                .to_string(),
            "198.51.100.99"
        );
        assert_eq!(
            resolve_client_ip(&request, &[], ClientIpHeader::Forwarded)
                .unwrap()
                .ip()
                .to_string(),
            "127.0.0.1"
        );
        // Missing selected header must not fall back to attacker-controlled input.
        assert_eq!(
            resolve_client_ip(&request, &trusted, ClientIpHeader::XRealIp)
                .unwrap()
                .ip()
                .to_string(),
            "127.0.0.1"
        );
    }
}
