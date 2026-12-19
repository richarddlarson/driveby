//! Step 5: Landlock. Afterwards the process can create folders and files, write them, list
//! folders, and rename files only under its data folder; it can't open anything else (not even
//! for reading), execute anything, make devices, pipes, sockets, or links, bind or connect TCP
//! (ABI 4+), or signal or reach abstract sockets outside its sandbox (ABI 6+). Landlock is applied
//! best effort: each part the kernel lacks is reported, not fatal (spec 17 §3 step 5).

use std::fmt;
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::Error;

/// The newest Landlock ABI this build knows how to ask for.
const ABI_TARGET: ABI = ABI::V6;

/// How far Landlock is enforced on this kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    /// Every restriction asked for.
    Full,
    /// Some (an older kernel).
    Partial,
    /// None (a kernel before 5.13, or Landlock disabled).
    None,
}

impl fmt::Display for Enforcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Enforcement::Full => "fully enforced",
            Enforcement::Partial => "partly enforced (an older kernel)",
            Enforcement::None => "not available (kernel before 5.13, or disabled)",
        })
    }
}

/// What the data folder allows.
fn data_access() -> BitFlags<AccessFs> {
    AccessFs::WriteFile
        | AccessFs::ReadDir
        | AccessFs::RemoveFile
        | AccessFs::MakeReg
        | AccessFs::MakeDir
}

/// Applies the ruleset to this thread and every thread it starts afterwards.
pub fn restrict(data: &Path) -> Result<Enforcement, Error> {
    let error = |e: &dyn fmt::Display| Error::Landlock(e.to_string());
    let folder = PathFd::new(data).map_err(|e| error(&e))?;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI_TARGET))
        .map_err(|e| error(&e))?
        .handle_access(AccessNet::from_all(ABI_TARGET))
        .map_err(|e| error(&e))?
        .scope(Scope::from_all(ABI_TARGET))
        .map_err(|e| error(&e))?
        .create()
        .map_err(|e| error(&e))?
        .add_rule(PathBeneath::new(folder, data_access()))
        .map_err(|e| error(&e))?
        .restrict_self()
        .map_err(|e| error(&e))?;
    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => Enforcement::Full,
        RulesetStatus::PartiallyEnforced => Enforcement::Partial,
        RulesetStatus::NotEnforced => Enforcement::None,
    })
}
