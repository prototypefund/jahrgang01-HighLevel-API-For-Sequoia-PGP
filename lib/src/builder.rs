use std::borrow::Cow;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;

use crate::Result;
use crate::Sequoia;

enum Home {
    /// Use the default home directory.
    Default,
    /// Use the specified home directory.
    Home(Cow<'static, sequoia_directories::Home>),
    /// Operate in stateless mode.
    Stateless,
}

/// Either the default path, an absolute path, or disabled.
#[derive(Clone, Debug)]
pub enum StateDirectory {
    /// The default path.
    Default,

    /// An absolute path.
    Absolute(PathBuf),

    /// Explicitly disable this state.
    None,
}

/// A builder to configure a `Sequoia` context.
///
///
/// # Examples
///
/// Create a [`Sequoia`] context using the default home directory:
///
/// ```rust
/// use sequoia::SequoiaBuilder;
///
/// # fn main() -> anyhow::Result<()> {
///
/// let sequoia = SequoiaBuilder::new()
///     .build()?;
/// # Ok(()) }
/// ```
pub struct SequoiaBuilder {
    /// The home directory.
    home: Home,

    /// The location of the certificate store.
    ///
    /// Normally this is derived from the home directory, and thus
    /// does not have to be set explicitly.  When set, this value
    /// overrides the home directory even if the home directory is
    /// disabled and we're operating in stateless mode.
    cert_store_path: StateDirectory,
}

impl SequoiaBuilder {
    /// Returns a new `SequoiaBuilder`.
    pub fn new() -> Self {
        SequoiaBuilder {
            home: Home::Default,
            cert_store_path: StateDirectory::Default,
        }
    }

    /// Sets the home directory.
    ///
    /// # Examples
    ///
    /// Create a [`Sequoia`] context that uses an ephemeral home
    /// directory:
    ///
    /// ```rust
    /// use sequoia::SequoiaBuilder;
    ///
    /// # fn main() -> anyhow::Result<()> {
    /// # let tempdir = tempfile::tempdir()?;
    /// # let alt_home = tempdir.path();
    ///
    /// let sequoia = SequoiaBuilder::new()
    ///     .home_directory(alt_home)?
    ///     .build()?;
    /// assert!(sequoia.home().is_some());
    /// # Ok(()) }
    /// ```
    pub fn home_directory<P>(&mut self, directory: P) -> Result<&mut Self>
    where P: AsRef<Path>
    {
        let directory = directory.as_ref();

        let home = sequoia_directories::Home::new(
            Some(directory.to_path_buf()))?;

        self.home = Home::Home(Cow::Owned(home));

        Ok(self)
    }

    /// Sets the home directory.
    pub fn home(&mut self, home: sequoia_directories::Home) -> &mut Self {
        self.home = Home::Home(Cow::Owned(home));

        self
    }

    /// Uses an ephemeral home directory.
    ///
    /// Configure the [`Sequoia`] context to use an ephemeral home
    /// directory.  When the context is destroyed, the ephemeral home
    /// directory is removed.
    pub fn ephemeral(&mut self) -> Result<&mut Self> {
        self.home = Home::Home(Cow::Owned(
            sequoia_directories::Home::ephemeral()?));

        Ok(self)
    }

    /// Enables stateless mode.
    ///
    /// This disables the use of a home directory, which causes the
    /// `Sequoia` instance to operate in stateless mode.
    ///
    /// Note: If a certificate store is explicitly set using
    /// [`SequoiaBuilder::certificate_store_path`], then that
    /// certificate store will still be used.
    ///
    /// # Examples
    ///
    /// Create a [`Sequoia`] context that operates in stateless mode
    /// (i.e., without a home directory):
    ///
    /// ```rust
    /// use sequoia::SequoiaBuilder;
    ///
    /// # fn main() -> anyhow::Result<()> {
    ///
    /// let sequoia = SequoiaBuilder::new()
    ///     .stateless()
    ///     .build()?;
    /// assert!(sequoia.home().is_none());
    /// # Ok(()) }
    /// ```
    pub fn stateless(&mut self) -> &mut Self {
        self.home = Home::Stateless;

        self
    }

    /// Sets the location of the certificate store.
    ///
    /// If the path is not an absolute path, it is eagerly resolved
    /// using [`std::path::absolute`].
    ///
    /// By default, the certificate store in the user's home directory
    /// is used.  This function overrides that setting even if
    /// stateless mode has been enabled using
    /// [`SequoiaBuilder::stateless`].
    pub fn certificate_store_path<P>(&mut self, path: P)
        -> Result<&mut Self>
    where P: AsRef<Path>
    {
        let path = std::path::absolute(path.as_ref())?;

        self.cert_store_path = StateDirectory::Absolute(path);

        Ok(self)
    }

    /// Disables the use of a certificate store.
    pub fn disable_certificate_store(&mut self) -> &mut Self {
        self.cert_store_path = StateDirectory::None;

        self
    }

    /// Instantiates a new context based on the builder's
    /// configuration.
    pub fn build(&self) -> Result<Sequoia> {
        let home = match &self.home {
            Home::Default => {
                let home = sequoia_directories::Home::default()
                    .ok_or_else(|| {
                        anyhow::anyhow!("Platform does not have any known \
                                         default directories.")
                    })?;
                Some(Cow::Borrowed(home))
            }
            Home::Home(home) => Some(home.clone()),
            Home::Stateless => None,
        };

        let cert_store_path = match &self.cert_store_path {
            StateDirectory::Default => {
                // sequoia_directories::Home::data_dir does not (yet)
                // respect PGP_CERT_D.  Workaround it until this issue
                // is fixed:
                //
                // https://gitlab.com/sequoia-pgp/sequoia-directories/-/issues/2
                if let Ok(path) = std::env::var("PGP_CERT_D") {
                    let path = PathBuf::from(path);
                    let path = std::path::absolute(path)
                        .context("PGP_CERT_D")?;
                    Some(path)
                } else {
                    home.as_ref()
                        .map(|h| {
                            h.data_dir(sequoia_directories::Component::CertD)
                        })
                }
            }
            StateDirectory::Absolute(path) => {
                // We should have already checked that the path is an
                // absolute path.
                assert!(path.is_absolute());

                Some(path.clone())
            }
            StateDirectory::None => None,
        };

        Ok(Sequoia {
            home,
            cert_store_path,
        })
    }
}
