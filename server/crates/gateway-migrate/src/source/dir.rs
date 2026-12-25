//! An export directory: one JSONL or JSON file per legacy table, and the account registries.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::value::RawValue;

use super::{usage_micros, MemorySource, Source, CHUNK_ROWS};
use crate::error::MigrateError;
use crate::registry::{read_registries, Registries};

const APPS: &str = "gateway_apps";
const USAGE: &str = "gateway_usage";
const REGISTRIES: &str = "identities";

/// Reads `gateway_apps` and `gateway_usage` (`.jsonl` or `.json`) and `identities/<provider>.json`.
///
/// JSONL rows stay on disk. Only their times and offsets are held in memory, so a large ledger can be
/// read in time order even when the export is not sorted.
pub struct DirSource {
    apps: Vec<String>,
    registries: Registries,
    usage: Usage,
}

enum Usage {
    Memory(MemorySource),
    File {
        reader: BufReader<File>,
        offsets: std::vec::IntoIter<u64>,
    },
}

enum TableFile {
    Lines(PathBuf),
    Array(PathBuf),
}

impl DirSource {
    pub fn open(dir: &Path) -> Result<Self, MigrateError> {
        let apps = match table_file(dir, APPS)? {
            TableFile::Lines(path) => read_lines(&path)?,
            TableFile::Array(path) => read_array(&path)?,
        };
        let registries_dir = dir.join(REGISTRIES);
        let registries = if registries_dir.is_dir() {
            read_registries(&registries_dir)?
        } else {
            Registries::new()
        };
        let usage = match table_file(dir, USAGE)? {
            TableFile::Lines(path) => index_lines(&path)?,
            TableFile::Array(path) => Usage::Memory(MemorySource::new(
                Vec::new(),
                Registries::new(),
                read_array(&path)?,
            )?),
        };
        Ok(Self {
            apps,
            registries,
            usage,
        })
    }
}

#[async_trait]
impl Source for DirSource {
    async fn apps(&mut self) -> Result<Vec<String>, MigrateError> {
        Ok(std::mem::take(&mut self.apps))
    }

    fn registries(&self) -> &Registries {
        &self.registries
    }

    async fn next_usage(&mut self) -> Result<Vec<String>, MigrateError> {
        let (reader, offsets) = match &mut self.usage {
            Usage::Memory(source) => return source.next_usage().await,
            Usage::File { reader, offsets } => (reader, offsets),
        };
        let mut rows = Vec::new();
        for offset in offsets.take(CHUNK_ROWS) {
            let mut line = String::new();
            reader
                .seek(SeekFrom::Start(offset))
                .and_then(|_| reader.read_line(&mut line))
                .map_err(|err| MigrateError::Source(format!("cannot read {USAGE}: {err}")))?;
            rows.push(line);
        }
        Ok(rows)
    }
}

fn read_error(path: &Path, err: impl std::fmt::Display) -> MigrateError {
    MigrateError::Source(format!("cannot read {}: {err}", path.display()))
}

fn table_file(dir: &Path, table: &str) -> Result<TableFile, MigrateError> {
    let lines = dir.join(format!("{table}.jsonl"));
    let array = dir.join(format!("{table}.json"));
    match (lines.is_file(), array.is_file()) {
        (true, false) => Ok(TableFile::Lines(lines)),
        (false, true) => Ok(TableFile::Array(array)),
        (true, true) => Err(MigrateError::Source(format!(
            "{} has both {table}.jsonl and {table}.json",
            dir.display()
        ))),
        (false, false) => Err(MigrateError::Source(format!(
            "{} has neither {table}.jsonl nor {table}.json",
            dir.display()
        ))),
    }
}

fn read_lines(path: &Path) -> Result<Vec<String>, MigrateError> {
    let text = std::fs::read_to_string(path).map_err(|err| read_error(path, err))?;
    Ok(text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect())
}

fn read_array(path: &Path) -> Result<Vec<String>, MigrateError> {
    let file = File::open(path).map_err(|err| read_error(path, err))?;
    let rows: Vec<Box<RawValue>> = serde_json::from_reader(BufReader::new(file))
        .map_err(|_| read_error(path, "the file is not a JSON array"))?;
    Ok(rows.into_iter().map(|row| row.get().to_string()).collect())
}

fn index_lines(path: &Path) -> Result<Usage, MigrateError> {
    let mut reader = BufReader::new(File::open(path).map_err(|err| read_error(path, err))?);
    let mut index = Vec::new();
    let mut line = String::new();
    let mut offset = 0_u64;
    for number in 1.. {
        line.clear();
        let length = reader
            .read_line(&mut line)
            .map_err(|err| read_error(path, err))?;
        if length == 0 {
            break;
        }
        if !line.trim().is_empty() {
            index.push((usage_micros(number, &line)?, offset));
        }
        offset += length as u64;
    }
    index.sort_unstable();
    let offsets: Vec<u64> = index.into_iter().map(|(_, offset)| offset).collect();
    Ok(Usage::File {
        reader,
        offsets: offsets.into_iter(),
    })
}
