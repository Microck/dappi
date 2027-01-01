//! Strict SemVer 2.0.0 version parsing and comparison with zero dependencies.

use std::cmp::Ordering;
use std::fmt;

/// A SemVer 2.0.0 version (`major.minor.patch` with optional `-prerelease`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl Version {
    /// Parses tags such as `"0.1.2"`, `"v0.1.3"`, `"v1.0.0-rc.1"`, or `"0.2.0+build.5"`.
    /// Rejects leading zeros in numeric identifiers per SemVer 2.0.0.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = without_v.split('+').next()?;
        let (core, prerelease) = match without_build.split_once('-') {
            Some((core, pre)) => {
                if pre.split('.').any(|part| {
                    part.is_empty()
                        || !part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || has_leading_zero(part)
                }) {
                    return None;
                }
                (core, Some(pre.to_owned()))
            }
            None => (without_build, None),
        };

        let mut parts = core.split('.');
        let major = parse_numeric_part(parts.next()?)?;
        let minor = parse_numeric_part(parts.next()?)?;
        let patch = parse_numeric_part(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }
}

/// Returns `true` when `candidate` is strictly newer than `current` and satisfies the channel.
pub fn is_eligible_update(current: &Version, candidate: &Version, allow_prerelease: bool) -> bool {
    (allow_prerelease || !candidate.is_prerelease()) && candidate > current
}

fn has_leading_zero(part: &str) -> bool {
    part.len() > 1 && part.starts_with('0') && part.bytes().all(|b| b.is_ascii_digit())
}

fn parse_numeric_part(part: &str) -> Option<u64> {
    if part.is_empty() || has_leading_zero(part) || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (parse_numeric_part(x), parse_numeric_part(y)) {
                    (Some(nx), Some(ny)) => nx.cmp(&ny),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_orders_semver() {
        let versions: Vec<Version> = [
            "0.1.2",
            "v0.1.3",
            "V0.1.10+build.5",
            "v0.2.0-alpha.1",
            "v0.2.0-alpha.beta",
            "v0.2.0-rc.1",
            "v0.2.0-rc.2",
            "v0.2.0-rc.10",
            "0.2.0",
        ]
        .into_iter()
        .map(|s| Version::parse(s).unwrap())
        .collect();

        for pair in versions.windows(2) {
            assert!(pair[0] < pair[1], "{} should be < {}", pair[0], pair[1]);
        }
        assert_eq!(versions[2].to_string(), "0.1.10");
    }

    #[test]
    fn rejects_invalid_versions() {
        for bad in [
            "",
            "0.1",
            "0.1.2.3",
            "v0.1.2-",
            "v0.1.-2",
            "latest",
            "00.1.2",
            "1.02.3",
            "1.2.03",
            "0.0.0-00",
            "1.2.3-rc.01",
            "1.2.3-rc/evil",
        ] {
            assert!(Version::parse(bad).is_none(), "expected None for {bad}");
        }
        assert!(Version::parse("0.0.0-0.01beta+007").is_some());
    }

    #[test]
    fn channel_eligibility() {
        let cur = Version::parse("1.0.0").unwrap();
        let next = Version::parse("1.1.0").unwrap();
        let pre = Version::parse("1.1.0-rc.1").unwrap();

        assert!(is_eligible_update(&cur, &next, false));
        assert!(!is_eligible_update(&cur, &pre, false));
        assert!(is_eligible_update(&cur, &pre, true));
        assert!(!is_eligible_update(&cur, &cur, true));
        assert!(is_eligible_update(&pre, &next, false));
    }
}
