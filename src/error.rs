//! Library errors.
//!
//! In C++ invalid parameters threw `std::invalid_argument`, which the compiler
//! does not force anyone to catch. Here the functions that can fail return
//! `Result<T, Error>` and the caller has to decide what to do.

use std::fmt;

/// Parameter error: what was `std::invalid_argument` in C++.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidArgument(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
