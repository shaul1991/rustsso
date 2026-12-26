//! Exposes `cfg(live_pg)` to the integration tests when `DATABASE_URL` is set at build time,
//! so that tests needing a live PostgreSQL 16 are reported as ignored (not as passed) without it.

fn main() {
    println!("cargo::rerun-if-changed=../../migrations");
    println!("cargo::rustc-check-cfg=cfg(live_pg)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    if std::env::var_os("DATABASE_URL").is_some() {
        println!("cargo::rustc-cfg=live_pg");
    }
}
