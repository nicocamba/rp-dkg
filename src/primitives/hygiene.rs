//! Secret hygiene (change 21): types that hold secrets never print them and
//! wipe them from memory when they are dropped.
//!
//! [`secret_type!`] gives a type three things:
//!
//! - a `Debug` that shows only the fields named public (`show`) and hides the
//!   rest: `PrivateMessage { .. }`. A secret cannot end up in a log, a panic
//!   message or a failed assertion by accident;
//! - `Zeroize`, which sets the secret fields (`wipe`) to zero;
//! - a `Drop` that calls it, and the `ZeroizeOnDrop` marker.
//!
//! Wiping is "best effort": what is *stored* (rows, polynomials, shares) is
//! wiped, but field elements are `Copy`, so the temporaries of the
//! arithmetic and the old buffer of a `Vec` that grew are not tracked. The
//! threat is someone reading the memory later (a crash dump, a node stolen
//! after the DKG); side channels are out of the threat model for now.

/// `secret_type!(Name { wipe: [secret fields], show: [public fields] })`.
macro_rules! secret_type {
    ($ty:ident { wipe: [$($w:ident),* $(,)?], show: [$($s:ident),* $(,)?] }) => {
        impl ::std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.debug_struct(stringify!($ty))$(.field(stringify!($s), &self.$s))*.finish_non_exhaustive()
            }
        }
        impl ::zeroize::Zeroize for $ty {
            fn zeroize(&mut self) {
                $(::zeroize::Zeroize::zeroize(&mut self.$w);)*
            }
        }
        impl Drop for $ty {
            fn drop(&mut self) {
                ::zeroize::Zeroize::zeroize(self);
            }
        }
        impl ::zeroize::ZeroizeOnDrop for $ty {}
    };
}

pub(crate) use secret_type;
