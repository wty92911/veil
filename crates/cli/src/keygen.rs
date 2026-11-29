//! `veil keygen`: write a fresh PKI to disk, or (`--add`) issue more client
//! certificates from an existing CA. Keys are owner-only, see
//! `veil_transport::secret_file`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use veil_proto::is_valid_device_id;
use veil_transport::pki::{CertAuthority, PemPair};
use veil_transport::secret_file;

#[derive(Debug)]
pub struct Options {
    pub out: PathBuf,
    pub server_name: String,
    pub clients: Vec<String>,
    pub days: i64,
    pub force: bool,
    pub add: bool,
}

fn write_file(path: &Path, contents: &str, secret: bool, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    if secret {
        secret_file::write_secret(path, contents.as_bytes())?;
    } else {
        secret_file::write_public(path, contents.as_bytes())?;
    }
    Ok(())
}

fn write_pair(dir: &Path, stem: &str, pair: &PemPair, force: bool) -> Result<()> {
    write_file(
        &dir.join(format!("{stem}.crt")),
        &pair.cert_pem,
        false,
        force,
    )?;
    write_file(&dir.join(format!("{stem}.key")), &pair.key_pem, true, force)
}

pub fn run(opts: &Options) -> Result<()> {
    if opts.days <= 0 {
        bail!("--days must be positive");
    }
    for id in &opts.clients {
        if !is_valid_device_id(id) {
            bail!("invalid client id {id:?}: use 1..=64 of [A-Za-z0-9._-]");
        }
        if id == "ca" || id == "server" {
            bail!("client id {id:?} collides with another certificate file");
        }
    }
    if opts.add {
        let ca = load_ca(&opts.out)?;
        for id in &opts.clients {
            write_pair(&opts.out, id, &ca.issue_client(id, opts.days)?, opts.force)?;
        }
        report_added(opts);
        return Ok(());
    }
    std::fs::create_dir_all(&opts.out)
        .with_context(|| format!("creating {}", opts.out.display()))?;

    let ca = CertAuthority::generate("veil ca", opts.days)?;
    write_pair(&opts.out, "ca", ca.pem(), opts.force)?;
    let server = ca.issue_server(&opts.server_name, opts.days)?;
    write_pair(&opts.out, "server", &server, opts.force)?;
    for id in &opts.clients {
        write_pair(&opts.out, id, &ca.issue_client(id, opts.days)?, opts.force)?;
    }
    report(opts);
    Ok(())
}

/// Loads `ca.crt` / `ca.key` from `dir`; the key must be owner-only.
fn load_ca(dir: &Path) -> Result<CertAuthority> {
    let (cert, key) = (dir.join("ca.crt"), dir.join("ca.key"));
    secret_file::check_secret(&key)?;
    let read =
        |p: &Path| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()));
    CertAuthority::from_pem(&read(&cert)?, &read(&key)?)
        .with_context(|| format!("loading CA from {}", dir.display()))
}

// User-facing command output (AGENTS.md §2: cli may print results).
#[allow(clippy::print_stdout)]
fn report_added(opts: &Options) {
    println!("issued from the CA in {}:", opts.out.display());
    for id in &opts.clients {
        println!("  {id}.crt / {id}.key");
    }
    println!("copy ca.crt plus these files to the device");
}

// User-facing command output (AGENTS.md §2: cli may print results).
#[allow(clippy::print_stdout)]
fn report(opts: &Options) {
    println!("wrote PKI to {}", opts.out.display());
    println!("  ca.crt / ca.key           (keep ca.key offline)");
    println!(
        "  server.crt / server.key   (server_name = {:?})",
        opts.server_name
    );
    for id in &opts.clients {
        println!("  {id}.crt / {id}.key");
    }
}
