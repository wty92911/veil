//! `veil keygen`: write a fresh PKI to disk (keys with mode 0600).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use veil_proto::is_valid_device_id;
use veil_transport::pki::{CertAuthority, PemPair};

#[derive(Debug)]
pub struct Options {
    pub out: PathBuf,
    pub server_name: String,
    pub clients: Vec<String>,
    pub days: i64,
    pub force: bool,
}

fn write_file(path: &Path, contents: &str, secret: bool, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(contents.as_bytes())?;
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
