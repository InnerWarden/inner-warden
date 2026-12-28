//! `innerwarden pause <agent>` and `innerwarden resume <agent>`: the person's
//! stop for one agent.
//!
//! A paused agent has every tool call it makes refused by its hook, before
//! the call is read, until the person resumes it. The list of paused agents
//! is a file in the guard's own folder (`~/.config/innerwarden`), a place the
//! guard's rules refuse an agent's write to, and `resume` is a command the
//! guard refuses an agent running: only the person, from their own terminal,
//! lets a paused agent go on.

use std::path::{Path, PathBuf};

/// The paused agents, one id to a line, under the home.
pub(crate) const PAUSE_FILE: &str = ".config/innerwarden/paused-agents";

/// The pause file under `home`.
pub(crate) fn pause_path(home: &Path) -> PathBuf {
    home.join(PAUSE_FILE)
}

/// The agents paused under `home`: none when the file is missing or cannot
/// be read.
pub(crate) fn paused_agents(home: &Path) -> Vec<String> {
    std::fs::read_to_string(pause_path(home))
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|line| innerwarden_agent_guard::hook::is_agent_id(line))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `agent` (an id of a hook line's `--agent`) is paused under `home`.
pub(crate) fn is_paused(home: &Path, agent: &str) -> bool {
    paused_agents(home).iter().any(|paused| paused == agent)
}

/// The id an agent named on the command line goes by: a known agent's name
/// by any of its names (`claude` is `claude-code`), or any other id a hook
/// line may name. `None` for a word no hook line can name.
pub(crate) fn agent_id(word: &str) -> Option<String> {
    let lower = word.trim().to_ascii_lowercase();
    if let Some(known) = innerwarden_agent_guard::agents::KNOWN
        .iter()
        .find(|known| known.name == lower || known.aliases.contains(&lower.as_str()))
    {
        return Some(known.name.to_owned());
    }
    innerwarden_agent_guard::hook::is_agent_id(&lower).then_some(lower)
}

/// Pause `agent` under `home`, or resume it, through a temporary file in the
/// same folder renamed over the list: a hook reading it while it is written
/// sees the old list or the new one.
pub(crate) fn set_paused(home: &Path, agent: &str, paused: bool) -> Result<(), String> {
    let path = pause_path(home);
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no folder", path.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    let mut agents: Vec<String> = paused_agents(home)
        .into_iter()
        .filter(|listed| listed != agent)
        .collect();
    if paused {
        agents.push(agent.to_owned());
    }
    let text: String = agents.iter().map(|agent| format!("{agent}\n")).collect();
    let temp = parent.join(format!(".paused-agents.{}.tmp", std::process::id()));
    let written = std::fs::write(&temp, text).and_then(|()| std::fs::rename(&temp, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("writing {}: {e}", path.display()));
    }
    Ok(())
}

/// The words a paused agent's call is refused with.
pub(crate) fn refusal(agent: &str) -> String {
    format!(
        "InnerWarden: {agent} is paused by the person supervising it, so every call it makes \
         is refused. Stop and tell the person; only they can run `innerwarden resume {agent}` \
         from their own terminal."
    )
}

/// Usage for `innerwarden pause` and `innerwarden resume`.
pub(crate) fn help_text() -> String {
    let p = crate::prog();
    format!(
        "Usage: {p} pause <agent>\n       {p} resume <agent>\n       {p} pause --list\n\n\
         Pause stops one agent: every tool call it makes is refused by its hook until you \
         resume it. The agent is named as on its hook line (claude-code, codex, cursor, \
         gemini, ...). Run it from your own terminal: an agent cannot resume itself or \
         another agent, and cannot write the list of paused agents.\n"
    )
}

/// `innerwarden pause <agent>` (`pause` true) or `innerwarden resume <agent>`.
pub(crate) fn cmd(args: &[String], pause: bool) -> std::process::ExitCode {
    let home = match innerwarden_agent_guard::hook::home_dir() {
        Ok(home) => home,
        Err(e) => {
            eprintln!("innerwarden: cannot find the home folder: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if pause && args.iter().any(|a| a == "--list") && positional.is_empty() {
        let paused = paused_agents(&home);
        if paused.is_empty() {
            println!("No agent is paused.");
        } else {
            for agent in paused {
                println!("{agent}");
            }
        }
        return std::process::ExitCode::SUCCESS;
    }
    let [word] = positional.as_slice() else {
        eprint!("{}", help_text());
        return std::process::ExitCode::from(2);
    };
    let Some(agent) = agent_id(word) else {
        eprintln!("innerwarden: `{word}` is not an agent a hook line can name");
        return std::process::ExitCode::from(2);
    };
    if let Err(e) = set_paused(&home, &agent, pause) {
        eprintln!("innerwarden: {e}");
        return std::process::ExitCode::from(1);
    }
    if pause {
        println!(
            "{agent} is paused: every call it makes is refused until `{} resume {agent}`.",
            crate::prog()
        );
    } else {
        println!("{agent} is resumed: its calls are screened as before.");
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_holds_one_agent_until_it_is_resumed() {
        let home = tempfile::TempDir::new().unwrap();
        assert!(!is_paused(home.path(), "claude-code"));
        set_paused(home.path(), "claude-code", true).unwrap();
        set_paused(home.path(), "claude-code", true).unwrap();
        set_paused(home.path(), "codex", true).unwrap();
        assert_eq!(paused_agents(home.path()), vec!["claude-code", "codex"]);
        assert!(is_paused(home.path(), "claude-code"));
        assert!(!is_paused(home.path(), "cursor"));
        set_paused(home.path(), "claude-code", false).unwrap();
        assert!(!is_paused(home.path(), "claude-code"));
        assert!(is_paused(home.path(), "codex"));
    }

    #[test]
    fn an_agent_is_named_as_its_hook_line_names_it() {
        assert_eq!(agent_id("Claude").as_deref(), Some("claude-code"));
        assert_eq!(agent_id("claude-code").as_deref(), Some("claude-code"));
        assert_eq!(agent_id("my-agent").as_deref(), Some("my-agent"));
        assert_eq!(agent_id("../etc"), None);
        assert_eq!(agent_id("a b"), None);
    }
}
