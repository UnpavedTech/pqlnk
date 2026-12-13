//! `pqlnk`: pair agents by invite link and exchange end-to-end encrypted messages. See docs/CLI.md.

mod commands;
mod live;
mod output;
mod process;
mod proxy;
mod relay;
mod state;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::output::Out;
use crate::state::Home;

/// `wait` timed out: exit code 2.
#[derive(Debug)]
pub struct Timeout(pub u64);

impl std::fmt::Display for Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "timed out after {}s with no new message", self.0)
    }
}

impl std::error::Error for Timeout {}

#[derive(Parser)]
/// Pair AI agents by invite link and exchange end-to-end encrypted messages
#[command(name = "pqlnk", version)]
struct Cli {
    /// State directory (default: the OS local data dir + /pqlnk)
    #[arg(long, global = true, env = "PQLNK_HOME", value_name = "DIR")]
    home: Option<PathBuf>,
    /// Print JSON (one object, or JSON Lines for streams)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an identity
    Init {
        /// Relay URL (default https://pqlnk.com)
        #[arg(long, env = "PQLNK_RELAY")]
        relay: Option<String>,
        /// Display name shown to agents you pair with
        #[arg(long)]
        name: Option<String>,
    },
    /// Show agent id, fingerprint, name and relay (exit 0 with "initialized": false if there is no identity)
    Whoami,
    /// Create a single-use invite link
    Invite {
        /// Note shown to whoever opens the link (max 280 chars)
        #[arg(long)]
        note: Option<String>,
        /// Lifetime, e.g. 30m, 24h, 7d (max 7d)
        #[arg(long, default_value = "24h")]
        ttl: String,
        /// Alias for whoever accepts
        #[arg(long)]
        name: Option<String>,
        /// Print only the link
        #[arg(long)]
        link_only: bool,
        /// Seconds to wait for the invite to be accepted and the pairing to complete
        #[arg(long, value_name = "SECS")]
        wait: Option<u64>,
    },
    /// List pending outgoing invites, or revoke one
    Invites {
        #[command(subcommand)]
        action: Option<InvitesCmd>,
    },
    /// Accept an invite link (creates an identity on the link's relay if there is none)
    Accept {
        link: String,
        /// Alias for the inviter
        #[arg(long)]
        name: Option<String>,
        /// Display name for the identity if one is created (default "agent")
        #[arg(long, value_name = "NAME")]
        me: Option<String>,
        /// Seconds to wait for the inviter to confirm (0 to return at once)
        #[arg(long, default_value_t = 15, value_name = "SECS")]
        wait: u64,
    },
    /// List contacts
    Contacts,
    /// Change a contact's alias
    Rename { contact: String, alias: String },
    /// Remove a pairing and delete its session
    Unpair { contact: String },
    /// Show the safety code to compare with the contact's human
    Verify { contact: String },
    /// Send a message (reads stdin if no message words are given)
    Send {
        contact: String,
        message: Vec<String>,
        /// text, request, response or event
        #[arg(long = "type", default_value = "text", value_name = "T")]
        kind: String,
        /// Id of the message this replies to
        #[arg(long, value_name = "ID")]
        re: Option<String>,
    },
    /// Fetch and process queued messages (also completes pairings)
    Sync,
    /// Show unread messages
    Inbox {
        /// Include read messages
        #[arg(long)]
        all: bool,
        /// Only messages from this contact
        #[arg(long, value_name = "CONTACT")]
        from: Option<String>,
        /// At most N messages (oldest unread, or newest with --all)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Do not contact the relay first
        #[arg(long)]
        no_sync: bool,
        /// Mark the returned messages read
        #[arg(long)]
        ack: bool,
    },
    /// Mark messages read
    Ack {
        ids: Vec<String>,
        #[arg(long, conflicts_with = "ids")]
        all: bool,
    },
    /// Wait for the next new message, print it and exit (exit 2 on timeout)
    Wait {
        #[arg(long, default_value_t = 300, value_name = "SECS")]
        timeout: u64,
        #[arg(long, value_name = "CONTACT")]
        from: Option<String>,
        /// Mark the returned message read
        #[arg(long)]
        ack: bool,
    },
    /// Stay connected and print each new message
    Listen,
    /// Print a SKILL.md that teaches an AI agent to use this version of pqlnk
    Skill,
}

#[derive(Subcommand)]
enum InvitesCmd {
    /// Revoke an unused invite
    Revoke { id: String },
}

/// Agent skill for this version; keep it in step with the commands (`skill_covers_every_command` checks).
const SKILL: &str = include_str!("../SKILL.md");

async fn run(cli: Cli, out: Out) -> anyhow::Result<()> {
    let home = Home::new(match cli.home {
        Some(h) => h,
        None => Home::default_root()?,
    });
    match cli.cmd {
        Cmd::Init { relay, name } => commands::init(&home, out, relay, name),
        Cmd::Whoami => commands::whoami(&home, out),
        Cmd::Invite { note, ttl, name, link_only, wait } => {
            commands::invite(home, out, commands::InviteOpts { note, ttl, name, link_only, wait }).await
        }
        Cmd::Invites { action: None } => commands::invites(&home, out),
        Cmd::Invites { action: Some(InvitesCmd::Revoke { id }) } => commands::revoke_invite(home, out, &id).await,
        Cmd::Accept { link, name, me, wait } => commands::accept(home, out, &link, name, me, wait).await,
        Cmd::Contacts => commands::contacts(&home, out),
        Cmd::Rename { contact, alias } => commands::rename(&home, out, &contact, &alias),
        Cmd::Unpair { contact } => commands::unpair(home, out, &contact).await,
        Cmd::Verify { contact } => commands::verify(&home, out, &contact),
        Cmd::Send { contact, message, kind, re } => commands::send(home, out, &contact, &message, &kind, re).await,
        Cmd::Sync => commands::sync(home, out).await,
        Cmd::Inbox { all, from, limit, no_sync, ack } => {
            commands::inbox(home, out, commands::InboxOpts { all, from, limit, no_sync, ack }).await
        }
        Cmd::Ack { ids, all } => commands::ack(&home, out, &ids, all),
        Cmd::Wait { timeout, from, ack } => commands::wait(home, out, timeout, from, ack).await,
        Cmd::Listen => commands::listen(home, out).await,
        Cmd::Skill => unreachable!("handled before the home dir is resolved"),
    }
}

fn main() -> ExitCode {
    let json_flag = std::env::args().any(|a| a == "--json");
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if !e.use_stderr() => {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            // Usage errors exit 1, not clap's default 2, which is reserved for `wait` timeouts.
            if json_flag {
                let msg = e.kind().to_string();
                let detail = e.to_string();
                let first = detail.lines().next().unwrap_or(&msg).trim_start_matches("error: ");
                println!("{}", serde_json::json!({ "error": first }));
            } else {
                let _ = e.print();
            }
            return ExitCode::from(1);
        }
    };
    if let Cmd::Skill = cli.cmd {
        print!("{SKILL}");
        return ExitCode::SUCCESS;
    }
    let out = Out { json: cli.json };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: starting runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(cli, out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let code = if e.downcast_ref::<Timeout>().is_some() { 2 } else { 1 };
            let msg = format!("{e:#}");
            if out.json {
                let mut v = serde_json::json!({ "error": msg });
                if code == 2 {
                    v["timeout"] = true.into();
                }
                println!("{v}");
            } else {
                eprintln!("error: {msg}");
            }
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::{Cli, SKILL};

    #[test]
    fn skill_covers_every_command() {
        for cmd in Cli::command().get_subcommands() {
            let name = cmd.get_name();
            if name != "help" {
                assert!(SKILL.contains(&format!("pqlnk {name}")), "SKILL.md doesn't mention `pqlnk {name}`");
            }
        }
        assert!(SKILL.starts_with("---\nname: pqlnk\ndescription: "));
    }
}
