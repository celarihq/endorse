//! Keeps the values endorse fills in out of what it prints, through
//! [`endorse_keys::redact`]: everything the CLI prints goes through
//! [`text`], by way of this module's `println!`, `eprintln!`, `print!` and
//! `eprint!`, which replace the standard ones in this crate.

pub use endorse_keys::redact::{note, text, var};

// The standard printing macros, through `text`. Declared before the other
// modules in main.rs, so these are the ones the whole crate uses. Nothing
// prints to stdout yet, and the prompt's `eprint!` is the standard one;
// these four are all here so that nothing added later prints without `text`.

#[allow(unused_macros)]
macro_rules! println {
    () => { ::std::println!() };
    ($($arg:tt)*) => {
        ::std::println!("{}", $crate::redact::text(&::std::format!($($arg)*)))
    };
}

macro_rules! eprintln {
    () => { ::std::eprintln!() };
    ($($arg:tt)*) => {
        ::std::eprintln!("{}", $crate::redact::text(&::std::format!($($arg)*)))
    };
}

#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => {
        ::std::print!("{}", $crate::redact::text(&::std::format!($($arg)*)))
    };
}

#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => {
        ::std::eprint!("{}", $crate::redact::text(&::std::format!($($arg)*)))
    };
}
