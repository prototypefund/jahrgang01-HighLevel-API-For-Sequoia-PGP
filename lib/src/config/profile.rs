//! OpenPGP profiles.

use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::str::FromStr;

use sequoia_openpgp as openpgp;
use openpgp::Profile as SqProfile;

/// A wrapper type for Sequoia's Profile type.
///
/// Profiles select versions of the OpenPGP standard.
///
/// This is a wrapper type for [`sequoia_openpgp::Profile`], which
/// implements [`std::str::FromStr`], [`std::fmt::Display`],
/// [`std::fmt::Debug`], [`std::string::ToString`], and
/// [`std::default::Default`].
///
/// `Display` and `Debug` display the string as lower-case, and
/// `FromStr` only matches on lower-case strings, which are the
/// acceptable values for the configuration file.
#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum Profile {
    /// RFC9580, published in 2024, defines "v6" OpenPGP.
    RFC9580,

    /// RFC4880, published in 2007, defines "v4" OpenPGP.
    #[default]
    RFC4880,
}

impl From<&Profile> for SqProfile {
    fn from(value: &Profile) -> Self {
        match value {
            Profile::RFC9580 => SqProfile::RFC9580,
            Profile::RFC4880 => SqProfile::RFC4880,
        }
    }
}

impl From<Profile> for SqProfile {
    fn from(value: Profile) -> Self {
        SqProfile::from(&value)
    }
}

const PROFILE_MAP: &[(&str, Profile)] = &[
    // This must be sorted so that it can be used with
    // [`slice::binary_search`].
    ("rfc4880", Profile::RFC4880),
    ("rfc9580", Profile::RFC9580),
];

impl Display for Profile {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for (as_str, variant) in PROFILE_MAP.iter() {
            if variant == self {
                return write!(f, "{}", as_str);
            }
        }
        unreachable!("PROFILE_MAP is inconsistent");
    }
}

impl Debug for Profile {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"{}\"", self)
    }
}

impl FromStr for Profile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Make sure it is sorted.
        debug_assert!(
            PROFILE_MAP.iter().map(|(s, _)| s).is_sorted());

        match PROFILE_MAP.binary_search_by(|&(probe, _)| {
            probe.cmp(s)
        }) {
            Ok(i) => Ok(PROFILE_MAP[i].1.clone()),
            Err(_) => {
                Err(anyhow::anyhow!("{:?} is not a valid cipher suite", s))
            }
        }
    }
}

impl Profile {
    /// Unwraps the wrapped value.
    ///
    /// Returns the underlying [`sequoia_openpgp::Profile`].
    pub fn as_profile(&self) -> sequoia_openpgp::Profile {
        SqProfile::from(self)
    }
}
