//! `driveby`: the reporter and administration command (spec 13 §2). It never listens on a port;
//! it seals what the sensors recorded, understands it, and writes the reports (spec 09–12).
//!
//! Every command is declared here as spec 13 §2 lists it; each names the roadmap item that builds
//! it until it exists.

mod accounts;
mod analyze;
mod configure;
mod data;
mod dump;
mod egress;
mod feeds;
mod firewall;
mod init;
mod novelty;
mod period;
mod pipeline;
mod publish;
mod rawdir;
mod report;
mod rules;
mod schedule;
mod seal;
mod show;
mod sketch;
mod status;
mod summary;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

const ABOUT: &str = "DriveBy's reporter: seals what the sensors recorded, characterizes the \
                     traffic, and writes static HTML reports (spec 09-13).";

#[derive(Debug, Parser)]
#[command(name = "driveby", about = ABOUT)]
struct Cli {
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "The configuration file [default: $DRIVEBY_CONFIG, or /etc/driveby/driveby.toml]"
    )]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the configuration, folders, and TLS certificate (never overwrites a file)
    Init {
        /// Take every default without asking
        #[arg(long)]
        yes: bool,
    },
    /// Validate or show the configuration
    #[command(subcommand)]
    Config(ConfigCommand),
    /// What the timer runs: seal, summarize, roll up, report (then publish, prune: R-017, R-018)
    Run {
        /// Exit quietly with success if another run holds the lock
        #[arg(long)]
        quiet_if_locked: bool,
    },
    /// Run `driveby run` after each segment and update feeds daily (for containers)
    Schedule,
    /// Compress and verify closed segments
    Seal,
    /// Build a report now
    Report(ReportArgs),
    /// Send the published copies to the [publish] target now
    Publish,
    /// Apply retention and the disk budget
    Prune {
        /// Show what would be deleted without deleting it
        #[arg(long)]
        dry_run: bool,
    },
    /// Rebuild summaries and reports for a period with current feeds and rules
    Reprocess {
        #[arg(long, value_name = "TIME")]
        from: String,
        #[arg(long, value_name = "TIME")]
        to: String,
    },
    /// Download and list the enrichment datasets
    #[command(subcommand)]
    Feeds(FeedsCommand),
    /// Manage the all-ports redirect table (needs root)
    #[command(subcommand)]
    Firewall(FirewallCommand),
    /// Sensors, segments, runs, drops, disk use, feed ages, and warnings
    Status {
        /// JSON for monitoring
        #[arg(long)]
        json: bool,
    },
    /// Print records safely (control characters escaped)
    Dump(DumpArgs),
    /// The classification rule pack
    #[command(subcommand)]
    Rules(RulesCommand),
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the configuration for every program
    Check,
    /// Print the effective configuration, defaults included
    Show,
}

#[derive(Debug, Args)]
struct PeriodArgs {
    /// The last DURATION, for example 15m, 6h, 3d, 2w, 1mo, 1y
    #[arg(long, value_name = "DURATION", conflicts_with_all = ["from", "period"])]
    last: Option<String>,
    /// The start (RFC 3339, or a date in the report time zone)
    #[arg(long, value_name = "TIME", requires = "to")]
    from: Option<String>,
    /// The end
    #[arg(long, value_name = "TIME", requires = "from")]
    to: Option<String>,
    /// A calendar period: 15m, 30m, 1h, …, day, week, month, quarter, year
    #[arg(long, value_name = "UNIT", requires = "at", conflicts_with = "from")]
    period: Option<String>,
    /// Any time inside the calendar period
    #[arg(long, value_name = "TIME", requires = "period")]
    at: Option<String>,
}

#[derive(Debug, Args)]
struct ReportArgs {
    #[command(flatten)]
    period: PeriodArgs,
    /// Write one file with the assets inlined, for sharing
    #[arg(long)]
    standalone: bool,
    /// Where to write the report
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DumpArgs {
    #[command(flatten)]
    period: PeriodArgs,
    /// Decode each record's protocol (with the parsers, roadmap R-012)
    #[arg(long)]
    decode: bool,
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
    /// Only records matching rule conditions written as YAML, such as 'protocol: http'
    #[arg(long, value_name = "EXPR")]
    filter: Option<String>,
}

#[derive(Debug, Subcommand)]
enum FeedsCommand {
    /// Download feeds (all enabled feeds, or the ones named)
    Update { names: Vec<String> },
    /// Each feed: enabled, version, age, license, size
    List,
}

#[derive(Debug, Subcommand)]
enum FirewallCommand {
    /// Write the redirect table
    Apply,
    /// Delete the redirect table
    Remove,
    /// Print the redirect table
    Show,
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// List the rules, built-in and local
    List,
    /// Check a rule file and run its rules' examples
    Test { file: PathBuf },
    /// The payloads and ports no rule recognized in the last week
    Coverage,
}

impl PeriodArgs {
    fn request(&self) -> period::Request<'_> {
        period::Request {
            last: self.last.as_deref(),
            from: self.from.as_deref(),
            to: self.to.as_deref(),
            period: self.period.as_deref(),
            at: self.at.as_deref(),
        }
    }
}

impl Command {
    /// The roadmap item that builds this command (spec 14).
    fn roadmap_item(&self) -> &'static str {
        match self {
            Self::Init { .. } | Self::Config(_) | Self::Status { .. } | Self::Dump(_) => "R-010",
            Self::Seal | Self::Run { .. } => "R-011",
            Self::Feeds(_) => "R-013",
            Self::Rules(_) => "R-014",
            Self::Report(_) => "R-015",
            Self::Schedule => "R-016",
            Self::Publish => "R-017",
            Self::Prune { .. } | Self::Reprocess { .. } => "R-018",
            Self::Firewall(_) => "R-009",
        }
    }
}

fn command() -> clap::Command {
    Cli::command().version(
        driveby_config::version_line("driveby")
            .trim_start_matches("driveby ")
            .to_owned(),
    )
}

/// The configuration file: `--config`, then `$DRIVEBY_CONFIG`, then the default path.
fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .or_else(|| std::env::var_os(driveby_config::CONFIG_ENV).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(driveby_config::DEFAULT_CONFIG_PATH))
}

/// Loads the configuration, printing why it can't be used (exit code 2).
fn load(cli: &Cli) -> Result<driveby_config::Loaded, ExitCode> {
    match driveby_config::load(&config_path(cli)) {
        Ok(loaded) => {
            for warning in &loaded.warnings {
                eprintln!("driveby: {}", driveby_config::escape(&warning.to_string()));
            }
            Ok(loaded)
        }
        Err(e) => {
            eprintln!("driveby: {e}");
            Err(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::from_arg_matches(&command().get_matches()) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    let with_config = |run: &dyn Fn(&driveby_config::Loaded) -> ExitCode| match load(&cli) {
        Ok(loaded) => run(&loaded),
        Err(code) => code,
    };
    match &cli.command {
        Command::Init { yes } => return init::run(&config_path(&cli), *yes),
        Command::Config(ConfigCommand::Check) => {
            return with_config(&|l| configure::check(l, &config_path(&cli)));
        }
        Command::Config(ConfigCommand::Show) => {
            return with_config(&|l| configure::show(l, &config_path(&cli)));
        }
        Command::Status { json } => return with_config(&|l| status::run(&l.config, *json)),
        Command::Dump(args) => {
            let options = dump::Options {
                request: args.period.request(),
                json: args.json,
                decode: args.decode,
                filter: args.filter.as_deref(),
            };
            return with_config(&|l| dump::run(&l.config, &options));
        }
        Command::Report(args) => {
            let options = report::Options {
                request: args.period.request(),
                standalone: args.standalone,
                out: args.out.as_deref(),
            };
            return with_config(&|l| report::run(&l.config, &options));
        }
        Command::Seal => return with_config(&|l| pipeline::run(&l.config, true, false)),
        Command::Publish => return with_config(&|l| publish::run_command(&l.config)),
        Command::Schedule => return with_config(&|l| schedule::run(&l.config)),
        Command::Run { quiet_if_locked } => {
            return with_config(&|l| pipeline::run(&l.config, false, *quiet_if_locked));
        }
        Command::Feeds(FeedsCommand::Update { names }) => {
            return with_config(&|l| feeds::run_update(&l.config, names));
        }
        Command::Feeds(FeedsCommand::List) => return with_config(&|l| feeds::run_list(&l.config)),
        Command::Rules(RulesCommand::List) => {
            return with_config(&|l| rules::command::run_list(&l.config));
        }
        Command::Rules(RulesCommand::Test { file }) => return rules::command::run_test(file),
        Command::Rules(RulesCommand::Coverage) => {
            return with_config(&|l| rules::command::run_coverage(&l.config));
        }
        Command::Firewall(firewall) => {
            return match firewall {
                FirewallCommand::Apply => with_config(&|l| firewall::apply(&l.config)),
                FirewallCommand::Remove => firewall::remove(),
                FirewallCommand::Show => firewall::show(),
            };
        }
        _ => {}
    }
    eprintln!(
        "driveby: this command is not built yet (roadmap {})",
        cli.command.roadmap_item()
    );
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        command().debug_assert();
    }

    #[test]
    fn report_periods_parse() {
        let cli = Cli::try_parse_from(["driveby", "report", "--last", "3d"]).unwrap();
        assert!(matches!(cli.command, Command::Report(_)));
        assert!(Cli::try_parse_from(["driveby", "report", "--from", "2026-12-18"]).is_err());
        assert!(
            Cli::try_parse_from(["driveby", "report", "--last", "1h", "--period", "day"]).is_err()
        );
    }
}
