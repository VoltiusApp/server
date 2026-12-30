use rand::{rand_core::UnwrapErr, rngs::SysRng, RngExt};

/// The operating system's generator, for secrets. Panics when it fails, as there is nothing safe to fall back to.
pub(crate) fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

pub(crate) fn os_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    os_rng().fill(&mut bytes);
    bytes
}
