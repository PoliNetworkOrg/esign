xattr 0.2.3 from crates.io (MIT or Apache-2.0), used by gpui's HTTP client through zed-async-tar. The only change is in
src/sys/mod.rs: on Linux and Android ENOATTR is libc::ENODATA, since current libc releases no longer define
libc::ENOATTR there and the crate failed to build. Remove this copy (and the [patch] in Cargo.toml) once gpui depends
on a fixed xattr.
