//! `zac-pack registry-add` — add circuits to a static registry (SPEC §10).
//!
//! A registry is a plain directory, so any web server or CDN can host it.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use zac_core::ZacFile;

const REGISTRY_VERSION: u32 = 1;

#[derive(Args)]
pub struct RegistryAddArgs {
    /// Registry directory (created if missing)
    #[arg(long, value_name = "DIR")]
    registry: PathBuf,

    /// The .zac files to add
    #[arg(required = true, value_name = "FILE.zac")]
    files: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Index {
    zac_registry: u32,
    circuits: Vec<Entry>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    name: String,
    version: String,
    /// `0x` + the `.zac` file_hash.
    hash: String,
    size: u64,
    protocol: String,
    curve: String,
}

pub fn run(args: RegistryAddArgs) -> Result<()> {
    let index_path = args.registry.join("index.json");
    let mut index = read_index(&index_path)?;

    // Check every file before writing anything.
    let mut blobs = Vec::new();
    for path in &args.files {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let zac = ZacFile::parse(&bytes).with_context(|| format!("parsing {}", path.display()))?;
        let hash = hex::encode(zac.file_hash);
        let entry = Entry {
            hash: format!("0x{hash}"),
            size: bytes.len() as u64,
            protocol: zac.meta.protocol()?.to_string(),
            curve: zac.meta.curve()?.to_string(),
            name: zac.meta.name,
            version: zac.meta.version,
        };
        index
            .add(&entry)
            .with_context(|| format!("adding {}", path.display()))?;
        blobs.push((format!("{hash}.zac"), bytes, entry));
    }

    let blob_dir = args.registry.join("sha256");
    fs::create_dir_all(&blob_dir).with_context(|| format!("creating {}", blob_dir.display()))?;
    for (file_name, bytes, _) in &blobs {
        write_atomic(&blob_dir.join(file_name), bytes)?;
    }
    // Last, so the index never lists a file that is not there yet.
    let mut json = serde_json::to_vec_pretty(&index)?;
    json.push(b'\n');
    write_atomic(&index_path, &json)?;

    for (file_name, _, e) in &blobs {
        println!("  added  : {} {} → sha256/{file_name}", e.name, e.version);
    }
    println!("  index  : {}", index_path.display());
    Ok(())
}

fn read_index(path: &Path) -> Result<Index> {
    if !path.exists() {
        return Ok(Index {
            zac_registry: REGISTRY_VERSION,
            circuits: vec![],
        });
    }
    let json = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let index: Index =
        serde_json::from_slice(&json).with_context(|| format!("parsing {}", path.display()))?;
    if index.zac_registry != REGISTRY_VERSION {
        bail!(
            "{} uses registry version {}, this tool supports {REGISTRY_VERSION}",
            path.display(),
            index.zac_registry
        );
    }
    Ok(index)
}

impl Index {
    /// A published name and version never changes its hash.
    fn add(&mut self, new: &Entry) -> Result<()> {
        let published = self
            .circuits
            .iter()
            .find(|e| e.name == new.name && e.version == new.version);
        match published {
            Some(e) if e.hash == new.hash => {}
            Some(e) => bail!(
                "{} {} is already published as {}; build with a new --circuit-version",
                e.name,
                e.version,
                e.hash
            ),
            None => self.circuits.push(new.clone()),
        }
        Ok(())
    }
}

/// Write next to the target and rename, so an interrupted run cannot leave a
/// partial file under its final name.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}
