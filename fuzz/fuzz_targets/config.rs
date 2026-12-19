//! The configuration parser and validation over any bytes: never a panic, and every message is
//! safe for a terminal once escaped.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match driveby_config::parse(data) {
        Ok(loaded) => {
            for problem in &loaded.warnings {
                assert!(!driveby_config::escape(&problem.to_string()).contains('\x1b'));
            }
        }
        Err(driveby_config::ParseError::Syntax(message)) => {
            assert!(!driveby_config::escape_lines(&message).contains('\x1b'));
        }
        Err(driveby_config::ParseError::Invalid(problems)) => {
            assert!(!problems.is_empty());
        }
    }
});
