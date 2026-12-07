//! Writing a signed file safely: the input is copied to a temporary file
//! beside the output, changed there, and renamed over the output only when
//! everything has worked. A failure at any point leaves the output path as
//! it was.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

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
        let path = dir.join(format!(
            ".{name}.endorse-{}-{unique:x}.tmp",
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

/// Writes `contents` to a temporary file beside `output`, then renames it
/// over `output`: a failure leaves no file and `output` as it was.
#[cfg(feature = "minisign")]
pub(crate) fn write_file(output: &Path, contents: &[u8]) -> Result<(), Error> {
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
    temp.commit(file, output)
}

impl TempFile {
    /// Renames the finished copy over `output`. `file` is closed first,
    /// since Windows can't rename an open file.
    pub(crate) fn commit(mut self, file: File, output: &Path) -> Result<(), Error> {
        drop(file);
        fs::rename(&self.path, output)
            .map_err(|e| Error::io(format!("replacing {}", output.display()), e))?;
        self.committed = true;
        Ok(())
    }
}
