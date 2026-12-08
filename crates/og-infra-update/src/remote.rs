//! Where new signatures come from (HU-15).
//!
//! The update address points to a short text index:
//!
//! ```text
//! oxideguard-update 1
//! version 2026120801
//! package https://example.com/signatures/2026120801.ogsig
//! sha256 <64 hexadecimal digits>
//! ```
//!
//! The index is not signed: trust comes from the package's own signature
//! and from refusing older versions. A forged index can at most point to a
//! package that is then refused, or to none, which is a denial of service
//! that no download channel can prevent (AM-11).

use std::error::Error;
use std::fmt;
use std::time::Duration;

use og_domain::Sha256;
use og_infra_windows::{HttpRequest, http_get};
use sha2::Digest;

/// Largest index accepted.
const MAX_INDEX_SIZE: usize = 64 * 1024;
/// Largest package downloaded, the same limit the package format sets.
const MAX_PACKAGE_SIZE: usize = 512 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(120);

/// An address the updater may download from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceUrl {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

impl SourceUrl {
    /// Accepts `https://` addresses, and `http://` only to this machine
    /// (`127.0.0.1` or `localhost`), for tests. User names, passwords and
    /// fragments are refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (secure, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err("the address must start with https://".to_owned());
        };

        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("the address must not carry a user name or password".to_owned());
        }
        if path.contains('#') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("the path is not valid".to_owned());
        }

        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or("invalid port")?,
            ),
            None => (authority, if secure { 443 } else { 80 }),
        };
        let host = host.to_ascii_lowercase();
        let valid_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
        if !valid_host {
            return Err("invalid host name".to_owned());
        }
        if !secure && host != "127.0.0.1" && host != "localhost" {
            return Err("only https:// is accepted".to_owned());
        }

        Ok(Self {
            secure,
            host,
            port,
            path: path.to_owned(),
        })
    }

    fn get(&self, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
        let response = http_get(&HttpRequest {
            secure: self.secure,
            host: &self.host,
            port: self.port,
            path: &self.path,
            max_bytes,
            timeout: TIMEOUT,
        })
        .map_err(|error| FetchError::Network(error.to_string()))?;
        if response.status != 200 {
            return Err(FetchError::Status(response.status));
        }
        Ok(response.body)
    }
}

impl fmt::Display for SourceUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.secure { "https" } else { "http" };
        let default_port = if self.secure { 443 } else { 80 };
        if self.port == default_port {
            write!(f, "{scheme}://{}{}", self.host, self.path)
        } else {
            write!(f, "{scheme}://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

/// What the update address announces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateIndex {
    pub version: u64,
    pub package: SourceUrl,
    pub sha256: Sha256,
}

impl UpdateIndex {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        if lines.next() != Some("oxideguard-update 1") {
            return Err("not an OxideGuard update index, or an unknown version of it".to_owned());
        }
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|line| line.strip_prefix(name))
                .and_then(|value| value.strip_prefix(' '))
                .map(str::trim)
                .ok_or_else(|| format!("missing {name} line"))
        };
        let version = field("version")?
            .parse()
            .map_err(|_| "invalid version".to_owned())?;
        let package = SourceUrl::parse(field("package")?)?;
        let sha256 = Sha256::from_hex(field("sha256")?).ok_or("invalid sha256")?;
        if lines.next().is_some() {
            return Err("unexpected lines in the index".to_owned());
        }
        Ok(Self {
            version,
            package,
            sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    Network(String),
    Status(u16),
    InvalidIndex(String),
    /// The package downloaded is not the one the index announced.
    Mismatch,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Network(reason) => write!(f, "download failed: {reason}"),
            FetchError::Status(status) => write!(f, "the server answered with status {status}"),
            FetchError::InvalidIndex(reason) => write!(f, "invalid update index: {reason}"),
            FetchError::Mismatch => f.write_str("the package downloaded does not match the index"),
        }
    }
}

impl Error for FetchError {}

pub fn fetch_index(source: &SourceUrl) -> Result<UpdateIndex, FetchError> {
    let body = source.get(MAX_INDEX_SIZE)?;
    let text =
        String::from_utf8(body).map_err(|_| FetchError::InvalidIndex("not text".to_owned()))?;
    UpdateIndex::parse(&text).map_err(FetchError::InvalidIndex)
}

/// Downloads the package of an index and checks it is the one announced.
/// Its signature is checked later, by the installer.
pub fn download_package(index: &UpdateIndex) -> Result<Vec<u8>, FetchError> {
    let package = index.package.get(MAX_PACKAGE_SIZE)?;
    let sha256 = Sha256::from_bytes(sha2::Sha256::digest(&package).into());
    if sha256 != index.sha256 {
        return Err(FetchError::Mismatch);
    }
    Ok(package)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_addresses_are_accepted_and_split() {
        let url = SourceUrl::parse("https://Updates.Example.com/oxideguard/latest.txt").unwrap();

        assert_eq!(
            url,
            SourceUrl {
                secure: true,
                host: "updates.example.com".to_owned(),
                port: 443,
                path: "/oxideguard/latest.txt".to_owned(),
            }
        );
        assert_eq!(
            url.to_string(),
            "https://updates.example.com/oxideguard/latest.txt"
        );
        assert_eq!(
            SourceUrl::parse("https://example.com:8443")
                .unwrap()
                .to_string(),
            "https://example.com:8443/"
        );
    }

    #[test]
    fn plain_http_is_only_accepted_to_this_machine() {
        assert!(SourceUrl::parse("http://127.0.0.1:8080/latest.txt").is_ok());
        assert!(SourceUrl::parse("http://localhost/latest.txt").is_ok());
        assert!(SourceUrl::parse("http://example.com/latest.txt").is_err());
    }

    #[test]
    fn unsafe_or_malformed_addresses_are_refused() {
        for text in [
            "",
            "ftp://example.com/x",
            "example.com/x",
            "https://user:pass@example.com/x",
            "https://example.com/x#fragment",
            "https://example.com/a b",
            "https://exa mple.com/x",
            "https://example.com:0/x",
            "https://example.com:99999/x",
            "https:///x",
            "file:///C:/x",
        ] {
            assert!(SourceUrl::parse(text).is_err(), "{text}");
        }
    }

    fn sample_index(package: &str) -> String {
        format!(
            "oxideguard-update 1\nversion 2026120801\npackage {package}\nsha256 {}\n",
            "ab".repeat(32)
        )
    }

    #[test]
    fn an_index_is_parsed() {
        let index =
            UpdateIndex::parse(&sample_index("https://example.com/2026120801.ogsig")).unwrap();

        assert_eq!(index.version, 2_026_120_801);
        assert_eq!(
            index.package.to_string(),
            "https://example.com/2026120801.ogsig"
        );
        assert_eq!(index.sha256, Sha256::from_bytes([0xab; 32]));
    }

    #[test]
    fn malformed_indexes_are_refused() {
        let valid = sample_index("https://example.com/p.ogsig");
        for text in [
            String::new(),
            valid.replace("oxideguard-update 1", "oxideguard-update 2"),
            valid.replace("version 2026120801", "version x"),
            valid.replace("https://example.com/p.ogsig", "http://example.com/p.ogsig"),
            valid.replace(&"ab".repeat(32), "abc"),
            format!("{valid}extra line\n"),
            valid.replace("sha256", "sha1"),
        ] {
            assert!(UpdateIndex::parse(&text).is_err(), "{text}");
        }
    }
}
