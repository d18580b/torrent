//! Where the configuration comes from, as the environment of the process
//! decides it.
//!
//! Its own test binary, with one test: the environment is process-wide, so no
//! other test may share the process.

use std::path::Path;

use torrentctl::config::default_path;
use torrentctl::config::resolve;
use torrentctl::config::Overrides;

#[test]
fn the_environment_decides_where_the_configuration_comes_from() {
    // Nothing else runs in this process, and no thread reads the environment
    // meanwhile.
    for unset in ["TORRENTCTL_URL", "TORRENTCTL_TOKEN"] {
        std::env::remove_var(unset);
    }
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("XDG_CONFIG_HOME", dir.path());
    let path = dir.path().join("torrentctl/config.toml");
    assert_eq!(default_path().as_deref(), Some(path.as_path()));

    std::fs::create_dir(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "url = 'http://file:1'").unwrap();
    let url = || resolve(Overrides::default()).unwrap().url;
    assert_eq!(url(), "http://file:1", "the default file is read");

    std::env::set_var("TORRENTCTL_URL", "http://env:1");
    assert_eq!(url(), "http://env:1", "the variable wins over the file");
    std::env::set_var("TORRENTCTL_URL", "");
    assert_eq!(url(), "http://file:1", "an empty variable is unset");

    std::env::remove_var("XDG_CONFIG_HOME");
    std::env::set_var("HOME", dir.path());
    assert_eq!(
        default_path().as_deref(),
        Some(Path::new(
            &dir.path().join(".config/torrentctl/config.toml")
        )),
        "under ~/.config without $XDG_CONFIG_HOME"
    );
}
