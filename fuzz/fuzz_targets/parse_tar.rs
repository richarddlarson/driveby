//! The tar reader and the Nuclei template reader over any bytes (an archive feed comes from a third
//! party, D-072): they never panic, files stay within their bounds, and what the index keeps reads
//! back.
#![no_main]

use driveby_parse::{nuclei, tar};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = tar::Reader::new(data);
    let mut files = 0;
    while let Ok(Some(file)) = reader.next_file(4096) {
        assert!(file.data.len() <= 4096);
        files += 1;
        assert!(files <= data.len() / 512 + 1);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Some(t) = nuclei::template(text)
    {
        assert!(t.paths.iter().all(|p| p.starts_with('/') && p.len() <= nuclei::MAX_PATH));
        assert!(t.cves.len() <= nuclei::MAX_CVES && t.paths.len() <= nuclei::MAX_PATHS);
        let index = nuclei::index(&[t.clone()]);
        let (entries, skipped) = nuclei::read_index(index.as_bytes()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(entries.len(), t.paths.len());
    }
    let _ = nuclei::read_index(data);
});
