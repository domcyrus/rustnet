//! User configuration file loading.
//!
//! rustnet reads an optional TOML file for settings that do not fit the
//! command line, including the color theme, optional popup shadow, and
//! initial connection view:
//!
//! ```toml
//! # ~/.config/rustnet/config.toml
//! [theme]
//! name = "tokyo-night"
//!
//! [theme.overrides]
//! accent = "#ff9e64"
//! border = "darkgray"
//!
//! [view]
//! group_by_process = true
//! mirrored_traffic_graph = true
//! graph_window = "30s"
//! rate_unit = "bits"
//! ```
//!
//! Loading never fails: a missing file yields the defaults silently, and an
//! unreadable or invalid file yields the defaults after a single stderr
//! warning (emitted before the terminal enters raw mode). Overrides that
//! leave text unreadable on its background are reported the same way by the
//! contrast guard in `ui::theme`, which warns but never changes a color.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Raw on-disk schema. Unknown keys are ignored for
/// forward compatibility.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawConfig {
    theme: RawTheme,
    ui: RawUi,
    view: RawView,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RawView {
    group_by_process: bool,
    mirrored_traffic_graph: bool,
    graph_window: Option<String>,
    rate_unit: Option<String>,
}

impl Default for RawView {
    fn default() -> Self {
        Self {
            group_by_process: false,
            mirrored_traffic_graph: true,
            graph_window: None,
            rate_unit: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawTheme {
    name: Option<String>,
    /// BTreeMap so warnings about bad overrides come out in a stable order.
    overrides: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawUi {
    popup_shadow: bool,
    reduced_motion: bool,
}

/// Parsed user configuration. Override values are validated later by
/// `ThemeSpec::set_token`, not here.
#[derive(Debug, PartialEq)]
pub struct UserConfig {
    pub theme: Option<String>,
    pub popup_shadow: bool,
    pub reduced_motion: bool,
    pub overrides: Vec<(String, String)>,
    pub group_by_process: bool,
    pub mirrored_traffic_graph: bool,
    pub graph_window: Option<String>,
    pub rate_unit: Option<String>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            theme: None,
            popup_shadow: false,
            reduced_motion: false,
            overrides: Vec::new(),
            group_by_process: false,
            mirrored_traffic_graph: true,
            graph_window: None,
            rate_unit: None,
        }
    }
}

/// Read-only inspection result for the user config file (`--doctor`).
#[derive(Debug, PartialEq)]
pub enum ConfigInspection {
    /// Could not determine a config path from environment variables.
    NoPath,
    /// No config file exists at the expected location (defaults apply).
    NotFound { path: PathBuf },
    /// Config file exists and parses cleanly.
    Valid { path: PathBuf, config: UserConfig },
    /// Config file exists but could not be read.
    Unreadable { path: PathBuf, error: String },
    /// Config file exists but failed TOML parsing (without echoing contents).
    Invalid { path: PathBuf, error: String },
}

/// Inspect the user config file without printing warnings to stderr.
pub fn inspect() -> ConfigInspection {
    let Some(path) = config_path() else {
        return ConfigInspection::NoPath;
    };
    let contents = match read_config(&path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ConfigInspection::NotFound { path };
        }
        Err(e) => {
            return ConfigInspection::Unreadable {
                path,
                error: e.to_string(),
            };
        }
    };
    match parse(&contents) {
        Ok(config) => ConfigInspection::Valid { path, config },
        Err(error) => ConfigInspection::Invalid { path, error },
    }
}

/// Load the user configuration. Never panics, never fails: missing file is
/// a silent default; an unreadable file or parse error prints one stderr
/// warning naming the path and falls back to the default.
pub fn load() -> UserConfig {
    let Some(path) = config_path() else {
        return UserConfig::default();
    };
    let contents = match read_config(&path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return UserConfig::default(),
        Err(e) => {
            eprintln!("rustnet: cannot read {}: {e}", path.display());
            return UserConfig::default();
        }
    };
    match parse(&contents) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("rustnet: invalid config {}: {e}", path.display());
            UserConfig::default()
        }
    }
}

/// Read the config file. Under sudo the read happens with root privileges
/// (before the privilege drop) at a path inside the invoking user's home,
/// so a config not owned by that user is refused: following a planted
/// symlink there would otherwise turn rustnet into a root file oracle.
/// The owner comes from fstat on the opened file, leaving no window
/// between check and read.
fn read_config(path: &Path) -> std::io::Result<String> {
    #[cfg(not(windows))]
    {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;
        let mut file = std::fs::File::open(path)?;
        if let Some(uid) = sudo_uid() {
            let owner = file.metadata()?.uid();
            if owner != uid {
                return Err(std::io::Error::other(format!(
                    "owned by uid {owner}, not the invoking user (uid {uid})"
                )));
            }
        }
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        Ok(contents)
    }
    #[cfg(windows)]
    {
        std::fs::read_to_string(path)
    }
}

/// Pure parsing core, unit-testable without the filesystem.
fn parse(contents: &str) -> Result<UserConfig, String> {
    // Not `e.to_string()`: the toml Display echoes the offending source
    // line, and the file may have been read with root privileges, so its
    // contents must never be reflected back to the caller's terminal.
    let raw: RawConfig = toml::from_str(contents).map_err(|e| match e.span() {
        Some(span) => {
            let clamped = span.start.min(contents.len());
            let line = contents[..clamped].bytes().filter(|&b| b == b'\n').count() + 1;
            format!("{} (line {line})", e.message())
        }
        None => e.message().to_string(),
    })?;
    Ok(UserConfig {
        theme: raw.theme.name,
        popup_shadow: raw.ui.popup_shadow,
        reduced_motion: raw.ui.reduced_motion,
        overrides: raw.theme.overrides.into_iter().collect(),
        group_by_process: raw.view.group_by_process,
        mirrored_traffic_graph: raw.view.mirrored_traffic_graph,
        graph_window: raw.view.graph_window,
        rate_unit: raw.view.rate_unit,
    })
}

/// Platform config file location, from environment variables only:
/// `%APPDATA%\rustnet\config.toml` on Windows, otherwise
/// `$XDG_CONFIG_HOME/rustnet/config.toml` (when set and non-empty) or
/// `$HOME/.config/rustnet/config.toml`. `None` when the relevant
/// environment variables are unset.
/// Home directory of the user who invoked `sudo`, when running under it.
/// `None` when not under sudo, when the invoking user is root anyway (their
/// own HOME is then correct), or when the passwd lookup yields nothing.
#[cfg(not(windows))]
fn invoking_user_home() -> Option<PathBuf> {
    sudo_uid()?;
    let user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty())?;
    // Read the home field straight out of the passwd database rather than
    // assuming /home/<user>: it is wrong for root, for macOS (/Users), and
    // for anyone with a relocated home.
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd_home(&passwd, &user)
}

/// The uid that invoked `sudo`, when running under it. `None` when not
/// under sudo or when the invoker was root anyway.
#[cfg(not(windows))]
fn sudo_uid() -> Option<u32> {
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    (uid != 0).then_some(uid)
}

/// Home directory field for `user` in the contents of a passwd file.
#[cfg(not(windows))]
fn passwd_home(passwd: &str, user: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != user {
            return None;
        }
        // name:passwd:uid:gid:gecos:home:shell, so home is four past passwd.
        let home = fields.nth(4)?;
        (!home.is_empty()).then(|| PathBuf::from(home))
    })
}

fn config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|appdata| PathBuf::from(appdata).join("rustnet").join("config.toml"))
    }
    #[cfg(not(windows))]
    {
        // Under `sudo rustnet`, which the docs recommend, sudo's env_reset
        // clears XDG_CONFIG_HOME and many distros point HOME at /root, so
        // both would resolve to root's config rather than the config of the
        // person who ran the command. rustnet already drops back to
        // SUDO_UID/SUDO_GID after initialization, so it knows who that is:
        // resolve their home the same way and read their config.
        if let Some(home) = invoking_user_home() {
            return Some(home.join(".config").join("rustnet").join("config.toml"));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("rustnet").join("config.toml"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("rustnet")
                    .join("config.toml")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn passwd_home_reads_the_home_field_not_a_guessed_path() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      marco:x:1000:1000:Marco:/home/marco:/usr/bin/fish\n\
                      relocated:x:1001:1001::/srv/people/relocated:/bin/sh\n\
                      noshell:x:1002:1002:::\n";
        assert_eq!(
            passwd_home(passwd, "marco"),
            Some(PathBuf::from("/home/marco"))
        );
        // A home outside /home is exactly why the field is read, not guessed.
        assert_eq!(
            passwd_home(passwd, "relocated"),
            Some(PathBuf::from("/srv/people/relocated"))
        );
        assert_eq!(passwd_home(passwd, "root"), Some(PathBuf::from("/root")));
        // An empty home field is not a usable answer.
        assert_eq!(passwd_home(passwd, "noshell"), None);
        assert_eq!(passwd_home(passwd, "absent"), None);
    }

    #[test]
    fn reduced_motion_is_opt_in_and_validated() {
        assert!(!parse("").unwrap().reduced_motion);
        assert!(parse("[ui]\nreduced_motion = true").unwrap().reduced_motion);
        assert!(parse("[ui]\nreduced_motion = 'yes'").is_err());
    }

    #[test]
    fn popup_shadow_is_opt_in_and_validated() {
        assert!(!parse("").unwrap().popup_shadow);
        assert!(parse("[ui]\npopup_shadow = true").unwrap().popup_shadow);
        assert!(!parse("[ui]\npopup_shadow = false").unwrap().popup_shadow);
        assert!(parse("[ui]\npopup_shadow = 'yes'").is_err());
    }

    #[test]
    fn parses_theme_name_and_overrides() {
        let config = parse(
            r##"
[theme]
name = "tokyo-night"

[theme.overrides]
accent = "#ff9e64"
border = "darkgray"
selection_bg = "#3b4261"
"##,
        )
        .unwrap();
        assert_eq!(config.theme.as_deref(), Some("tokyo-night"));
        assert_eq!(
            config.overrides,
            vec![
                ("accent".to_string(), "#ff9e64".to_string()),
                ("border".to_string(), "darkgray".to_string()),
                ("selection_bg".to_string(), "#3b4261".to_string()),
            ]
        );
    }

    #[test]
    fn empty_input_yields_default() {
        assert_eq!(parse("").unwrap(), UserConfig::default());
    }

    #[test]
    fn view_grouping_defaults_to_flat_and_accepts_booleans() {
        for input in [
            "",
            "[view]",
            "[theme]\nname = \"nord\"",
            "[view]\ngroup_by_process = false",
        ] {
            assert!(!parse(input).unwrap().group_by_process);
        }
        let config = parse(
            "[theme]\nname = \"nord\"\n[ui]\npopup_shadow = true\n[view]\ngroup_by_process = true",
        )
        .unwrap();
        assert!(config.group_by_process);
        assert!(config.popup_shadow);
        assert_eq!(config.theme.as_deref(), Some("nord"));
        assert!(parse("[view]\ngroup_by_process = \"true\"").is_err());
    }

    #[test]
    fn mirrored_traffic_graph_defaults_to_true_and_accepts_booleans() {
        for input in ["", "[view]", "[view]\nmirrored_traffic_graph = true"] {
            assert!(parse(input).unwrap().mirrored_traffic_graph);
        }
        let off = parse("[view]\nmirrored_traffic_graph = false").unwrap();
        assert!(!off.mirrored_traffic_graph);
        assert!(parse("[view]\nmirrored_traffic_graph = \"no\"").is_err());
    }

    #[test]
    fn rate_unit_defaults_to_none_and_accepts_strings() {
        for input in ["", "[view]"] {
            assert_eq!(parse(input).unwrap().rate_unit, None);
        }
        for unit in ["bytes", "bits"] {
            let config = parse(&format!("[view]\nrate_unit = \"{unit}\"")).unwrap();
            assert_eq!(config.rate_unit.as_deref(), Some(unit));
        }
        assert!(parse("[view]\nrate_unit = 123").is_err());
    }

    #[test]
    fn graph_window_defaults_to_none_and_accepts_strings() {
        for input in ["", "[view]"] {
            assert_eq!(parse(input).unwrap().graph_window, None);
        }
        for window in ["30s", "60s"] {
            let config = parse(&format!("[view]\ngraph_window = \"{window}\"")).unwrap();
            assert_eq!(config.graph_window.as_deref(), Some(window));
        }
        assert!(parse("[view]\ngraph_window = 30").is_err());
    }

    #[test]
    fn theme_name_without_overrides() {
        let config = parse("[theme]\nname = \"nord\"\n").unwrap();
        assert_eq!(config.theme.as_deref(), Some("nord"));
        assert!(config.overrides.is_empty());
    }

    #[test]
    fn invalid_toml_is_an_error() {
        let err = parse("not [valid toml").unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn parse_error_never_echoes_file_contents() {
        // A parse error on a file rustnet was never meant to read (here a
        // shadow-style line) must not quote the offending source back.
        let err = parse("root:$6$hunter2$abcdef:19000:0:99999:7:::").unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
        // The line number alone is fine and expected.
        let err = parse("[theme]\nname = not-quoted\n").unwrap_err();
        assert!(err.contains("(line 2)"), "{err}");
        assert!(!err.contains("not-quoted"), "{err}");
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let config = parse(
            r#"
[capture]
foo = 1

[view]
unknown = "x"

[theme]
name = "gruvbox"
unknown = "x"
"#,
        )
        .unwrap();
        assert_eq!(config.theme.as_deref(), Some("gruvbox"));
        assert!(config.overrides.is_empty());
    }
}
