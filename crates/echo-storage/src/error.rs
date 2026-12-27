//! Error types for `echo-storage`, mapped cleanly to [`echo_ffi_abi::EchoStatus`].

use echo_ffi_abi::EchoStatus;
use thiserror::Error;

/// Errors returned by `echo-storage` operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Invalid argument, malformed key, or unsafe file name.
    #[error("invalid storage argument: {0}")]
    InvalidArg(String),

    /// Invalid or expired vault handle.
    #[error("invalid or expired storage handle")]
    InvalidHandle,

    /// Requested record or chunk was not found.
    #[error("storage record not found: {0}")]
    NotFound(String),

    /// SQLite / SQLCipher engine error.
    #[error("sqlcipher error: {0}")]
    SqlCipher(#[from] rusqlite::Error),

    /// Group-commit transaction begin/commit failure propagated to all queued batch waiters.
    #[error("sqlcipher transaction commit failed: {0}")]
    CommitFailed(String),

    /// Filesystem I/O error.
    #[error("filesystem io error: {0}")]
    Io(#[from] std::io::Error),

    /// Chunk AEAD authentication or integrity error.
    #[error("chunk integrity verification failed: {0}")]
    IntegrityFailed(String),
}

impl From<&StorageError> for EchoStatus {
    fn from(err: &StorageError) -> Self {
        match err {
            StorageError::InvalidArg(_) => EchoStatus::ErrInvalidArg,
            StorageError::InvalidHandle => EchoStatus::ErrInvalidHandle,
            StorageError::NotFound(_) => EchoStatus::ErrNotFound,
            StorageError::IntegrityFailed(_) => EchoStatus::ErrCryptoVerifyFailed,
            StorageError::SqlCipher(_)
            | StorageError::CommitFailed(_)
            | StorageError::Io(_) => EchoStatus::ErrStorageIo,
        }
    }
}
