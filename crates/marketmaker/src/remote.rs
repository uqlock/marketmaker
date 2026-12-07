//! Downloads for `marketmaker check --remote`: a marketplace's packages fetched from
//! the addresses the browser derives for them, the way the browser fetches them.
//!
//! A package download follows redirects, because GitHub answers every release download
//! with one to its asset host (the browser's ADR 0076), but no redirect is followed
//! unchecked: the client follows none, and each `Location` goes through
//! `package::index::redirect_target`, the rule the browser applies. A package is
//! trusted for nothing but matching its index entry, which the caller checks.

use package::index::{origin_of, redirect_target};
use std::time::Duration;

/// An HTTP answer: its status, its `Location` header, and its body unless it redirects.
pub(crate) struct Answer {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// Fetching, injected so that the checks can be tested without a network.
pub(crate) trait Fetch {
    /// GET `url` without following a redirect; a body over `max` bytes is an error.
    fn get(&self, url: &str, max: u64) -> Result<Answer, String>;
    /// Whether plain `http://` is allowed: only for tests against a local server.
    fn allows_http(&self) -> bool;
}

/// Longest a download may take; packages are at most a few megabytes.
const TIMEOUT: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The network: plain GET requests with no cookie, user agent, referrer or proxy.
pub(crate) struct Http {
    agent: ureq::Agent,
    allow_http: bool,
}

impl Http {
    /// HTTPS only, unless `allow_http` (tests against a local server).
    pub(crate) fn new(allow_http: bool) -> Http {
        use ureq::config::AutoHeaderValue;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .https_only(!allow_http)
            // Redirects come back as answers and are followed by `download`.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .proxy(None)
            .user_agent(AutoHeaderValue::None)
            .accept(AutoHeaderValue::None)
            .accept_encoding(AutoHeaderValue::None)
            .build()
            .into();
        Http { agent, allow_http }
    }
}

impl Fetch for Http {
    fn get(&self, url: &str, max: u64) -> Result<Answer, String> {
        let shown = origin_of(url);
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|e| format!("cannot download from {shown}: {e}"))?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get("location")
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_string)
                    .map_err(|_| format!("{shown} redirects to an address that is not ASCII"))
            })
            .transpose()?;
        let body = if response.status().is_redirection() {
            Vec::new()
        } else {
            response
                .body_mut()
                .with_config()
                .limit(max)
                .read_to_vec()
                .map_err(|e| format!("cannot read the download from {shown}: {e}"))?
        };
        Ok(Answer {
            status,
            location,
            body,
        })
    }

    fn allows_http(&self) -> bool {
        self.allow_http
    }
}

/// The body at `url`, at most `max` bytes, following redirects as the browser does.
/// Messages name only the scheme, host and port of an address reached by a redirect,
/// since the rest carries the asset host's signed query.
pub(crate) fn download(fetch: &dyn Fetch, url: &str, max: u64) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    let mut hops = 0;
    loop {
        let answer = fetch.get(&current, max)?;
        let shown = if hops == 0 {
            url.to_string()
        } else {
            origin_of(&current).to_string()
        };
        match answer.status {
            200 => return Ok(answer.body),
            300..=399 => {
                current = redirect_target(
                    &current,
                    answer.location.as_deref(),
                    hops,
                    fetch.allows_http(),
                )
                .map_err(|e| e.to_string())?;
                hops += 1;
            }
            status => return Err(format!("{shown} answers HTTP {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    /// Canned answers by URL.
    struct Canned {
        answers: HashMap<String, (u16, Option<String>, Vec<u8>)>,
        http: bool,
    }

    impl Fetch for Canned {
        fn get(&self, url: &str, max: u64) -> Result<Answer, String> {
            let (status, location, body) = self
                .answers
                .get(url)
                .cloned()
                .ok_or_else(|| format!("no answer for {url}"))?;
            if body.len() as u64 > max {
                return Err("too large".to_string());
            }
            Ok(Answer {
                status,
                location,
                body,
            })
        }
        fn allows_http(&self) -> bool {
            self.http
        }
    }

    fn canned(answers: &[(&str, u16, Option<&str>, &[u8])]) -> Canned {
        Canned {
            answers: answers
                .iter()
                .map(|(url, status, location, body)| {
                    (
                        url.to_string(),
                        (*status, location.map(str::to_string), body.to_vec()),
                    )
                })
                .collect(),
            http: false,
        }
    }

    const RELEASE: &str = "https://github.com/o/r/releases/download/a.b-1.0.0/a.b-1.0.0.nlplugin";
    const ASSET: &str = "https://release-assets.githubusercontent.com/x/1?sig=secret";

    #[test]
    fn follows_github_s_redirect_to_its_asset_host() {
        let fetch = canned(&[
            (RELEASE, 302, Some(ASSET), b""),
            (ASSET, 200, None, b"package"),
        ]);
        assert_eq!(download(&fetch, RELEASE, 100).unwrap(), b"package");
    }

    #[test]
    fn refuses_redirects_the_browser_refuses_and_hides_signed_queries() {
        for (location, expected) in [
            (None, "without a Location"),
            (Some("/elsewhere"), "relative or non-HTTPS"),
            (
                Some("http://release-assets.githubusercontent.com/x"),
                "not HTTPS",
            ),
            (Some("https://user@evil.example/x"), "user name"),
        ] {
            let fetch = canned(&[(RELEASE, 302, location, b"")]);
            let error = download(&fetch, RELEASE, 100).unwrap_err();
            assert!(error.contains(expected), "{location:?}: {error}");
        }
        let fetch = canned(&[(RELEASE, 302, Some(ASSET), b""), (ASSET, 404, None, b"")]);
        let error = download(&fetch, RELEASE, 100).unwrap_err();
        assert_eq!(
            error,
            "https://release-assets.githubusercontent.com answers HTTP 404"
        );
        let fetch = canned(&[(RELEASE, 404, None, b"")]);
        assert_eq!(
            download(&fetch, RELEASE, 100).unwrap_err(),
            format!("{RELEASE} answers HTTP 404")
        );
    }

    #[test]
    fn stops_after_five_redirects() {
        let hop = |n: usize| format!("https://h{n}.example/");
        let mut answers: Vec<(String, u16, Option<String>)> =
            (0..6).map(|n| (hop(n), 302, Some(hop(n + 1)))).collect();
        answers.push((hop(6), 200, None));
        let table: Vec<(&str, u16, Option<&str>, &[u8])> = answers
            .iter()
            .map(|(url, status, location)| (url.as_str(), *status, location.as_deref(), &b"x"[..]))
            .collect();
        let fetch = canned(&table);
        let error = download(&fetch, &hop(0), 100).unwrap_err();
        assert!(error.contains("more than 5 times"), "{error}");
        // Five are followed.
        assert_eq!(download(&fetch, &hop(1), 100).unwrap(), b"x");
    }

    /// Serves `routes` (path to raw response) on a local port for as many requests as
    /// the test makes; returns the port.
    fn serve(routes: Vec<(&'static str, String)>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes = Arc::new(routes);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                        break;
                    }
                }
                let path = line.split(' ').nth(1).unwrap_or("").to_string();
                let response = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    });
                let _ = stream.write_all(response.as_bytes());
            }
        });
        port
    }

    #[test]
    fn the_http_client_follows_a_redirect_from_a_local_server_itself() {
        let body = "the package";
        let port = serve(vec![
            (
                "/asset",
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                ),
            ),
            (
                "/too-big",
                "HTTP/1.1 200 OK\r\ncontent-length: 20\r\nconnection: close\r\n\r\n01234567890123456789"
                    .to_string(),
            ),
        ]);
        let redirect_port = serve(vec![(
            "/release",
            format!(
                "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{port}/asset\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            ),
        )]);
        let http = Http::new(true);
        let url = format!("http://127.0.0.1:{redirect_port}/release");
        assert_eq!(download(&http, &url, 100).unwrap(), body.as_bytes());
        let missing = format!("http://127.0.0.1:{port}/missing");
        assert!(
            download(&http, &missing, 100)
                .unwrap_err()
                .contains("HTTP 404")
        );
        let big = format!("http://127.0.0.1:{port}/too-big");
        assert!(download(&http, &big, 10).is_err());
        // Without plain HTTP allowed, nothing is fetched from the local server.
        assert!(download(&Http::new(false), &url, 100).is_err());
    }
}
