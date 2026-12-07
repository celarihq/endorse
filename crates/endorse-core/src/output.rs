//! Writing a signed file safely: the input is copied to a temporary file
//! beside the output, changed there, and renamed over the output only when
//! everything has worked. A failure at any point leaves the output path as
//! it was.
//!
//! The rename can also wait: a [`Staged`] file is finished but not yet in
//! place, so a caller making several signatures can make them all before
//! putting any of them where it belongs.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::Error;

/// A temporary file beside the output that is removed unless committed.
pub(crate) struct TempFile {
    path: PathBuf,
    committed: bool,
}

impl TempFile {
    fn beside(output: &Path) -> Self {
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = output
            .file_name()
            .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        // Counted too: a signature added to a staged file makes a second
        // temporary file beside the same output while the first still
        // exists, and the clock alone doesn't promise them different names.
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            ".{name}.endorse-{}-{unique:x}-{count}.tmp",
            std::process::id()
        ));
        Self {
            path,
            committed: false,
        }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// What signing or timestamping a file did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The server that timestamped the signature, if one did.
    pub timestamp_server: Option<String>,
    /// Whether the signature was added beside ones the file already had,
    /// rather than signing it afresh.
    pub added: bool,
}

/// A finished file waiting in a temporary file beside its destination.
/// [`commit`](Self::commit) renames it over the destination; dropping it
/// instead removes the temporary file and leaves the destination as it
/// was. No handle to the file is held open, so it can be read through
/// [`path`](Self::path) meanwhile, and renamed on Windows.
pub struct Staged {
    temp: TempFile,
    destination: PathBuf,
}

impl std::fmt::Debug for Staged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Staged")
            .field("path", &self.temp.path)
            .field("destination", &self.destination)
            .finish()
    }
}

impl Staged {
    /// The temporary file, holding the finished bytes.
    pub fn path(&self) -> &Path {
        &self.temp.path
    }

    /// Where [`commit`](Self::commit) puts it.
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Renames the finished file over its destination.
    pub fn commit(mut self) -> Result<(), Error> {
        fs::rename(&self.temp.path, &self.destination)
            .map_err(|e| Error::io(format!("replacing {}", self.destination.display()), e))?;
        self.temp.committed = true;
        Ok(())
    }
}

/// Copies `input` to a temporary file beside `output` and opens it.
pub(crate) fn working_copy(input: &Path, output: &Path) -> Result<(TempFile, File), Error> {
    let temp = TempFile::beside(output);
    // A plain copy, which the OS may turn into a cheap clone. It also keeps
    // the input's permissions.
    fs::copy(input, &temp.path)
        .map_err(|e| Error::io(format!("copying {}", input.display()), e))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp.path)
        .map_err(|e| Error::io("opening the temporary file", e))?;
    Ok((temp, file))
}

/// Writes `contents` to a temporary file beside `output`, to be renamed
/// over it when committed.
#[cfg(feature = "minisign")]
pub(crate) fn stage_file(output: &Path, contents: &[u8]) -> Result<Staged, Error> {
    use std::io::Write;

    let temp = TempFile::beside(output);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp.path)
        .map_err(|e| Error::io("creating the temporary file", e))?;
    // On disk before the rename, as the signed files are.
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::io("writing the temporary file", e))?;
    Ok(temp.stage(file, output))
}

impl TempFile {
    /// The finished copy, ready to be renamed over `output`. `file` is
    /// closed first, since Windows can't rename an open file.
    pub(crate) fn stage(self, file: File, output: &Path) -> Staged {
        drop(file);
        Staged {
            temp: self,
            destination: output.to_path_buf(),
        }
    }
}
