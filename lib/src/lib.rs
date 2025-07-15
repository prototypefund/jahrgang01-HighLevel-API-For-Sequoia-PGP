//! A high-level API for Sequoia.

use std::borrow::Cow;
use std::path::Path;
use std::path::PathBuf;

#[macro_use] mod log;

use anyhow::Result;

/// Re-export.
pub use sequoia_directories;

mod builder;
pub use builder::SequoiaBuilder;

pub struct Sequoia {
    /// The home directory.
    ///
    /// If `None`, then the `Sequoia` instance should operate in
    /// stateless mode.
    home: Option<Cow<'static, sequoia_directories::Home>>,

    // The location of the certificate store.
    //
    // Normally this is derived from the home directory, and thus does
    // not have to be set explicitly.  When set, this value overrides
    // the home directory even if the home directory is disabled and
    // we're operating in stateless mode.
    cert_store_path: Option<PathBuf>,
}

impl Sequoia {
    /// Returns a new builder.
    pub fn builder() -> SequoiaBuilder {
        SequoiaBuilder::new()
    }

    /// Returns a new `Sequoia` instance using all the defaults.
    pub fn new() -> Result<Sequoia> {
        Sequoia::builder().build()
    }

    /// Returns the home directory.
    ///
    /// This returns `None` if this `Sequoia` instance is configured to
    /// operate in stateless mode.
    pub fn home(&self) -> Option<&sequoia_directories::Home> {
        self.home.as_deref()
    }

    /// Returns whether this `Sequoia` instance is operating in
    /// stateless mode.
    ///
    /// Note: If a certificate store has been explicitly set, that
    /// certificate store will still be used.
    pub fn stateless(&self) -> bool {
        self.home.is_none()
    }

    /// Returns the path to the certificate store.
    ///
    /// Returns `None` if the certificate store is disabled.
    pub fn certificate_store_path(&self) -> Option<&Path> {
        self.cert_store_path.as_deref()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn certificate_store_path() {
        // The certificate store is determined by the following (in
        // order of priority):
        //
        // - Explicitly set
        // - The PGP_CERT_D environment variable
        // - The SEQUOIA_CERT_STORE environment variable
        // - Derived from the home.
        //
        // We can't test exhaustively, because environment variables
        // are global, and changing environment variables may
        // influence other tests.  As such, we only check that setting
        // the certificate store's path overrides the home setting.

        let home = sequoia_directories::Home::default()
            .expect("have default home directory");

        let default_cert_store_path = std::env::var("PGP_CERT_D")
            .or_else(|_| std::env::var("SEQUOIA_CERT_STORE"))
            .ok()
            .map(|path| PathBuf::from(path))
            .unwrap_or_else(|| {
                home.data_dir(sequoia_directories::Component::CertD)
            });

        let alt_cert_store_path = std::env::temp_dir();

        // Use the defaults.
        let sequoia = Sequoia::builder()
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_some());
        assert_eq!(sequoia.certificate_store_path().unwrap(),
                   default_cert_store_path);

        // Use the default home, but override the certificate store.
        let sequoia = Sequoia::builder()
            .certificate_store_path(&alt_cert_store_path).expect("can set path")
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_some());
        assert_eq!(sequoia.certificate_store_path().unwrap(),
                   alt_cert_store_path);

        // Use the default home, and disable the certificate store.
        let sequoia = Sequoia::builder()
            .disable_certificate_store()
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_some());
        assert!(sequoia.certificate_store_path().is_none());

        // When operating in stateless mode, we don't have a
        // certificate store.
        let sequoia = Sequoia::builder()
            .stateless()
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_none());
        assert!(sequoia.certificate_store_path().is_none());

        let sequoia = Sequoia::builder()
            .stateless()
            .disable_certificate_store()
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_none());
        assert!(sequoia.certificate_store_path().is_none());

        // When operating in stateless mode, we can still use a
        // certificate store if we explicitly set it.
        let sequoia = Sequoia::builder()
            .stateless()
            .certificate_store_path(&alt_cert_store_path).expect("can set path")
            .build()
            .expect("can instantiate a sequoia instance");
        assert!(sequoia.home().is_none());
        assert_eq!(sequoia.certificate_store_path().unwrap(),
                   alt_cert_store_path);
    }
}
