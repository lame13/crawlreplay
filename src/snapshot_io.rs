use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crawlreplay_core::{redact_url_for_output, ReleaseObservation, SnapshotEntry, SnapshotPack};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;

use crate::error::AppError;

const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

pub fn read_snapshot(path: &Path) -> Result<SnapshotPack, AppError> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read baseline snapshot '{}': {error}",
            path.display()
        ))
    })?;
    let mut magic = [0u8; 2];
    let magic_len = file.read(&mut magic).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read baseline snapshot '{}': {error}",
            path.display()
        ))
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        AppError::InvalidArguments(format!(
            "cannot read baseline snapshot '{}': {error}",
            path.display()
        ))
    })?;

    let reader: Box<dyn Read> = if magic_len == 2 && magic == [0x1f, 0x8b] {
        Box::new(GzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            AppError::InvalidArguments(format!(
                "cannot read baseline snapshot '{}': {error}",
                path.display()
            ))
        })?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(AppError::InvalidArguments(format!(
            "baseline snapshot '{}' exceeds the {} MiB limit",
            path.display(),
            MAX_SNAPSHOT_BYTES / 1024 / 1024
        )));
    }

    let pack: SnapshotPack = serde_json::from_slice(&bytes).map_err(|error| {
        AppError::InvalidArguments(format!(
            "baseline snapshot '{}' is invalid: {error}",
            path.display()
        ))
    })?;
    if pack.schema_version != SnapshotPack::SCHEMA_VERSION {
        return Err(AppError::InvalidArguments(format!(
            "baseline snapshot schema {} is not supported; expected {}",
            pack.schema_version,
            SnapshotPack::SCHEMA_VERSION
        )));
    }
    Ok(pack)
}

pub fn snapshot_index(pack: &SnapshotPack) -> Result<BTreeMap<String, SnapshotEntry>, AppError> {
    let origin = crate::release_support::validate_origin(&pack.origin, "snapshot")?;
    let origin = url::Url::parse(&origin).map_err(|_| {
        AppError::InvalidArguments("baseline snapshot origin is not a valid URL".to_string())
    })?;
    let mut entries = BTreeMap::new();
    for entry in &pack.entries {
        let url = url::Url::parse(&entry.public_url).map_err(|_| {
            AppError::InvalidArguments("baseline snapshot contains an invalid URL".to_string())
        })?;
        if url.origin() != origin.origin() {
            return Err(AppError::InvalidArguments(
                "baseline snapshot contains a URL outside its origin".to_string(),
            ));
        }
        if url.fragment().is_some()
            || url
                .query_pairs()
                .any(|(_, value)| value.as_ref() != "<REDACTED>")
        {
            return Err(AppError::InvalidArguments(
                "baseline snapshot contains an unredacted public URL".to_string(),
            ));
        }
        let mut entry = entry.clone();
        entry.observation = entry.observation.map(redact_observation_urls);
        if entries.insert(entry.public_url.clone(), entry).is_some() {
            return Err(AppError::InvalidArguments(
                "baseline snapshot contains duplicate URL entries".to_string(),
            ));
        }
    }
    Ok(entries)
}

fn redact_observation_urls(mut observation: ReleaseObservation) -> ReleaseObservation {
    observation.requested_url = redact_url_for_output(&observation.requested_url);
    observation.fetch_url = observation.fetch_url.as_deref().map(redact_url_for_output);
    for redirect in &mut observation.redirects {
        redirect.from = redact_url_for_output(&redirect.from);
        redirect.to = redact_url_for_output(&redirect.to);
    }
    observation.canonical = observation.canonical.as_deref().map(redact_url_for_output);
    for hreflang in &mut observation.hreflang {
        hreflang.href = redact_url_for_output(&hreflang.href);
    }
    observation
}

pub fn write_snapshot(path: &Path, pack: &SnapshotPack, force: bool) -> Result<(), AppError> {
    if !force && path.exists() {
        return Err(AppError::InvalidArguments(format!(
            "baseline snapshot '{}' already exists; use --force to replace it",
            path.display()
        )));
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let file = options.open(path).map_err(|error| {
        AppError::Internal(format!(
            "cannot create baseline snapshot '{}': {error}",
            path.display()
        ))
    })?;
    let mut encoder = GzEncoder::new(file, Compression::default());
    serde_json::to_writer(&mut encoder, pack)
        .map_err(|error| AppError::Internal(format!("cannot encode snapshot: {error}")))?;
    encoder
        .finish()
        .map_err(|error| AppError::Internal(format!("cannot finish snapshot: {error}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_round_trips_and_requires_force_to_replace() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("baseline.json.gz");
        let pack = SnapshotPack::new("https://example.com", Vec::new());

        write_snapshot(&path, &pack, false).unwrap();
        assert!(write_snapshot(&path, &pack, false).is_err());
        let loaded = read_snapshot(&path).unwrap();
        assert_eq!(loaded.origin, "https://example.com");
        assert!(loaded.entries.is_empty());

        write_snapshot(&path, &pack, true).unwrap();
    }

    #[test]
    fn snapshot_index_rejects_unredacted_query_values() {
        let pack = SnapshotPack::new(
            "https://example.com",
            vec![SnapshotEntry {
                public_url: "https://example.com/page?token=secret".to_string(),
                request_count: 1,
                crawlers: Vec::new(),
                observation: None,
                error: None,
            }],
        );
        assert!(snapshot_index(&pack).is_err());
    }
}
