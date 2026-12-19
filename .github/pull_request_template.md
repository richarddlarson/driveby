## What changed
<!-- The main change first, then anything else. -->

## Decisions
<!-- D-numbers recorded in spec/02-decisions.md, with their status (Accepted / Proposed). "None" if none. -->

## Roadmap
<!-- R-numbers touched in spec/14-roadmap.md. "None" if none. -->

## Security notes
<!-- Required for changes to a sensor, crates/harden, crates/record's writer, parsers, egress, or report
rendering: how the change keeps to spec/17-security.md (limits, privileges, sandbox, text safety). "None" if none. -->

## Testing
<!-- The commit gate (cargo xtask gate), hostile-input and fuzz tests added, anything checked by hand,
and measurements for resource-sensitive work (spec 19). -->

- [ ] The spec records every decision in this change (spec/04-process.md §Spec discipline)
- [ ] New dependencies, datasets, or rule sources are licensed per spec 15 and recorded as decisions
- [ ] Traffic data is never interpreted: no new path from traffic into HTML, a terminal, a command, or a network destination
