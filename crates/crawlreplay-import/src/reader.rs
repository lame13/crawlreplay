use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::GzDecoder;

use crate::error::ImportError;

/// A streaming log reader that handles plain text, gzip, and stdin.
pub struct LogReader {
    source_id: String,
}

const MAX_RECORD_BYTES: usize = 1024 * 1024;

impl LogReader {
    pub fn new(source_id: impl Into<String>) -> Self {
        Self {
            source_id: source_id.into(),
        }
    }

    /// Read lines from a file, automatically detecting gzip by magic bytes.
    pub fn read_file<F>(&self, path: &Path, process: F) -> Result<u64, ImportError>
    where
        F: FnMut(&str) -> Result<(), ImportError>,
    {
        let mut file = std::fs::File::open(path).map_err(ImportError::Io)?;
        let mut magic = [0u8; 2];
        let magic_len = file.read(&mut magic).map_err(ImportError::Io)?;
        file.seek(SeekFrom::Start(0)).map_err(ImportError::Io)?;

        if magic_len == 2 && magic == [0x1f, 0x8b] {
            let decoder = GzDecoder::new(file);
            self.read_lines(BufReader::new(decoder), process)
        } else {
            self.read_lines(BufReader::new(file), process)
        }
    }

    /// Read lines from stdin.
    pub fn read_stdin<F>(&self, mut process: F) -> Result<u64, ImportError>
    where
        F: FnMut(&str) -> Result<(), ImportError>,
    {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let is_gzip = reader
            .fill_buf()
            .map_err(ImportError::Io)?
            .starts_with(&[0x1f, 0x8b]);
        if is_gzip {
            let decoder = GzDecoder::new(reader);
            self.read_lines(BufReader::new(decoder), &mut process)
        } else {
            self.read_lines(reader, &mut process)
        }
    }

    fn read_lines<R, F>(&self, mut reader: R, mut process: F) -> Result<u64, ImportError>
    where
        R: BufRead,
        F: FnMut(&str) -> Result<(), ImportError>,
    {
        let mut count = 0u64;
        let mut line = Vec::new();

        while read_bounded_line(&mut reader, &mut line)? {
            count += 1;
            if line.len() > MAX_RECORD_BYTES {
                return Err(ImportError::RecordTooLarge {
                    source_id: self.source_id.clone(),
                    line: count,
                    limit_bytes: MAX_RECORD_BYTES,
                });
            }
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text = std::str::from_utf8(&line).map_err(|_| ImportError::MalformedRecord {
                source_id: self.source_id.clone(),
                line: count,
                reason: "record is not valid UTF-8".to_string(),
            })?;
            process(text)?;
        }

        Ok(count)
    }

    pub fn source_id(&self) -> &str {
        &self.source_id
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, output: &mut Vec<u8>) -> io::Result<bool> {
    output.clear();

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!output.is_empty());
        }

        let end = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        let found_newline = available.get(end.saturating_sub(1)) == Some(&b'\n');
        let remaining = MAX_RECORD_BYTES
            .saturating_add(1)
            .saturating_sub(output.len());
        let copied = end.min(remaining);
        output.extend_from_slice(&available[..copied]);
        reader.consume(end);

        if output.len() > MAX_RECORD_BYTES || found_newline {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reader_rejects_an_oversized_record() {
        let input = vec![b'a'; MAX_RECORD_BYTES + 1];
        let reader = LogReader::new("large.log");
        let error = reader
            .read_lines(BufReader::new(input.as_slice()), |_| Ok(()))
            .unwrap_err();
        assert!(matches!(error, ImportError::RecordTooLarge { line: 1, .. }));
    }

    #[test]
    fn reader_rejects_invalid_utf8_without_echoing_the_record() {
        let input = [0xff, b'\n'];
        let reader = LogReader::new("invalid.log");
        let error = reader
            .read_lines(BufReader::new(input.as_slice()), |_| Ok(()))
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("invalid.log:1"));
        assert!(message.contains("not valid UTF-8"));
        assert!(!message.contains('�'));
    }
}
