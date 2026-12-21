//! The URI a client `hello` names, and the comparison a server makes with the URIs it serves.
//!
//! Spec: §13.2 (a client `hello` carries `uri`; two URIs are the same when their hosts are equal without regard to
//! case, their ports are equal with an absent port being 443, and their paths are equal exactly with an absent path
//! being `/`), §20.5.

/// The parts a served URI is compared by: host in ASCII lower case, port, path.
pub type ServedUri = (String, u32, String);

/// Python's `\s` on text, which the reference harness's pattern uses: Unicode white space and the four ASCII
/// separators.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `uri` as the parts it is compared by, or `None` when it is not `wss://` host `[:port]` `[/path]` with no query and
/// no fragment. Such a URI equals nothing.
///
/// The host is a bracketed IPv6 literal (`[`, hex digits, `:` and `.`, `]`) or one or more characters other than
/// white space, `/`, `?`, `#`, `:`, `@`, `[` and `]` (so no userinfo); the port is one to five decimal digits, compared
/// as a number; only ASCII letters are lower-cased, and nothing is percent-decoded (`impl/vectors/README.md`, "Stage
/// 7b and the `hello` URI").
///
/// Spec: §13.2.
pub fn served_uri(uri: &str) -> Option<ServedUri> {
    let rest = uri.strip_prefix("wss://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if path.chars().any(|c| is_space(c) || c == '?' || c == '#') {
        return None;
    }
    // the host ends at the bracket that closes an IPv6 literal, or at the first colon
    let (host, after) = match authority.strip_prefix('[') {
        Some(inner) => {
            let end = inner.find(']')?;
            if end == 0 || !inner[..end].chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.') {
                return None;
            }
            authority.split_at(end + 2)
        }
        None => {
            let (host, after) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            if host.is_empty() || host.chars().any(|c| is_space(c) || matches!(c, '?' | '#' | '@' | '[' | ']')) {
                return None;
            }
            (host, after)
        }
    };
    let port = match after.strip_prefix(':') {
        None if after.is_empty() => 443,
        Some(digits) if (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) => digits.parse().ok()?,
        _ => return None,
    };
    Some((host.to_ascii_lowercase(), port, path.to_string()))
}

/// Are `a` and `b` the same URI by the rule of §13.2? A URI that is not of the `hello` form is the same as nothing.
///
/// Spec: §13.2.
pub fn same_uri(a: &str, b: &str) -> bool {
    served_uri(a).is_some_and(|a| served_uri(b) == Some(a))
}

/// Is `uri` one of `served`? An empty list serves nothing.
///
/// Spec: §13.2.
pub fn is_served(uri: &str, served: &[String]) -> bool {
    served.iter().any(|s| same_uri(uri, s))
}

/// The `uri` a client `hello` carries for the URL it dials.
///
/// Spec: §13.2 — the `wss` URI the client sent the `hello` to, with no query and no fragment.
/// Impl (DSIP spec-gap 219): a dialled URL that has a query or a fragment is named without them: they select nothing
/// a server advertises, and the schema admits neither.
pub fn dialled_uri(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or(url).to_string()
}

/// Whether a server takes a client `hello` that names no `uri`.
///
/// Spec: §13.2 — a client `hello` MUST carry `uri`.
/// Impl (DSIP spec-gap 219): `Optional` is a deployment transition, so that servers can be upgraded before clients:
/// deployed clients send no `uri` yet. A `hello` that carries one is checked in either mode. `Required`, the default,
/// is the rule of the spec; `Optional` goes once the clients in use send `uri`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HelloUriMode {
    /// A client `hello` without `uri` is refused (§13.2).
    #[default]
    Required,
    /// A client `hello` without `uri` is accepted; one with a `uri` is checked.
    Optional,
}

impl std::str::FromStr for HelloUriMode {
    type Err = String;

    fn from_str(s: &str) -> Result<HelloUriMode, String> {
        match s {
            "required" => Ok(HelloUriMode::Required),
            "optional" => Ok(HelloUriMode::Optional),
            other => Err(format!("`{other}` is neither `required` nor `optional`")),
        }
    }
}

impl std::fmt::Display for HelloUriMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HelloUriMode::Required => "required",
            HelloUriMode::Optional => "optional",
        })
    }
}

/// What a server compares a client `hello`'s `uri` with: the URIs its operator configured, which are the ones it
/// advertises, never what a proxy in front of it forwarded.
///
/// Spec: §13.2, §20.5.
/// Impl (DSIP spec-gap 219): a server with no served URI configured cannot make the comparison and accepts any `uri`
/// ([`Served::unconfigured`]); it says so when it starts. With [`HelloUriMode`] this lets servers be upgraded before
/// clients and before their operators name the URIs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Served {
    /// The `wss` URIs this server serves. Empty: not configured.
    pub uris: Vec<String>,
    /// Whether a `hello` must name a `uri` at all.
    pub mode: HelloUriMode,
}

impl Served {
    /// A server that serves `uris` and requires `uri` in every client `hello`.
    pub fn at<I, S>(uris: I) -> Served
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Served { uris: uris.into_iter().map(Into::into).collect(), mode: HelloUriMode::Required }
    }

    /// No URI is configured: any `uri` is accepted.
    pub fn unconfigured(&self) -> bool {
        self.uris.is_empty()
    }

    /// The configured URIs that are not of the form a `hello` can name (they equal nothing), for a warning at start.
    pub fn malformed(&self) -> Vec<&str> {
        self.uris.iter().map(String::as_str).filter(|u| served_uri(u).is_none()).collect()
    }

    /// The URIs a `hello` is compared with at stage 14 (`context.hello_uris`); `None` when none is configured.
    pub fn hello_uris(&self) -> Option<Vec<String>> {
        (!self.unconfigured()).then(|| self.uris.clone())
    }

    /// Is this client `hello` payload for a URI served here? One with no `uri` is only in [`HelloUriMode::Optional`].
    ///
    /// Spec: §13.2.
    pub fn admits(&self, hello: &serde_json::Value) -> bool {
        match hello.get("uri") {
            None => self.mode == HelloUriMode::Optional,
            Some(uri) => uri.as_str().is_some_and(|u| self.unconfigured() || is_served(u, &self.uris)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_a_uri_is_compared_by() {
        assert_eq!(served_uri("wss://Relay.Example.com"), Some(("relay.example.com".into(), 443, "/".into())));
        assert_eq!(served_uri("wss://relay.example.com:8443/dsip"), Some(("relay.example.com".into(), 8443, "/dsip".into())));
        assert_eq!(served_uri("wss://[::1]:9000/x"), Some(("[::1]".into(), 9000, "/x".into())));
        assert_eq!(served_uri("wss://[::1]"), Some(("[::1]".into(), 443, "/".into())));
        assert_eq!(served_uri("wss://[2001:DB8::1]/dsip"), Some(("[2001:db8::1]".into(), 443, "/dsip".into())));
        assert_eq!(served_uri("wss://h:0443"), Some(("h".into(), 443, "/".into())));
        for bad in ["ws://relay.example.com", "wss://", "wss://h:", "wss://h:x", "wss://h:123456", "wss://h/p?q", "wss://h/p#f", "wss://h?q", "wss://[::1]x", "wss://h /p", "wss://[]", "wss://user@h/p", "wss://[::1", "wss://[zz]", "wss://:443/p", "wss://h:1:2"] {
            assert_eq!(served_uri(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_case_default_port_and_exact_path() {
        assert!(same_uri("wss://RELAY.example.com:443/dsip", "wss://relay.example.com/dsip"));
        assert!(same_uri("wss://relay.example.com", "wss://relay.example.com/"));
        assert!(!same_uri("wss://relay.example.com/dsip", "wss://relay.example.com/DSIP"));
        assert!(!same_uri("wss://relay.example.com:8443/dsip", "wss://relay.example.com/dsip"));
        assert!(!same_uri("https://relay.example.com", "https://relay.example.com"));
    }

    #[test]
    fn a_dialled_url_is_named_without_query_or_fragment() {
        assert_eq!(dialled_uri("wss://h/p?token=1#x"), "wss://h/p");
        assert_eq!(dialled_uri("wss://h/p"), "wss://h/p");
    }

    #[test]
    fn a_server_admits_a_hello_for_a_uri_it_serves() {
        let hello = |uri: Option<&str>| match uri {
            Some(u) => serde_json::json!({"type": "hello", "uri": u}),
            None => serde_json::json!({"type": "hello"}),
        };
        let mut served = Served::at(["wss://relay.example.com/dsip"]);
        assert!(served.admits(&hello(Some("wss://RELAY.example.com:443/dsip"))));
        assert!(!served.admits(&hello(Some("wss://other.example.com/dsip"))));
        assert!(!served.admits(&hello(None)), "required: a hello names its uri");
        served.mode = HelloUriMode::Optional;
        assert!(served.admits(&hello(None)), "optional: a hello with no uri is taken");
        assert!(!served.admits(&hello(Some("wss://other.example.com/dsip"))), "optional: a uri that is carried is checked");
        let unconfigured = Served::default();
        assert!(unconfigured.admits(&hello(Some("wss://anything.example/x"))), "nothing to compare with");
        assert!(!unconfigured.admits(&hello(None)));
        assert_eq!("optional".parse::<HelloUriMode>(), Ok(HelloUriMode::Optional));
        assert!("sometimes".parse::<HelloUriMode>().is_err());
        assert_eq!(Served::at(["https://relay.example.com", "wss://relay.example.com"]).malformed(), vec!["https://relay.example.com"]);
    }
}
