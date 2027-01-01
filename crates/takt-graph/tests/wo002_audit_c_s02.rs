//! Audit C probe (reviewer): `**/dir/**` covers everything below `dir`, at every depth, also when
//! `dir` is the first component of the path.
use takt_graph::frozen::{is_frozen_path, simple_glob_match};

#[test]
fn double_star_around_a_folder_matches_at_every_depth() {
    for path in [
        "golden/a.txt",
        "golden/a/b.txt",
        "golden/a/b/c.txt",
        "x/golden/a/b/c.txt",
    ] {
        assert!(
            simple_glob_match("**/golden/**", path),
            "`**/golden/**` must match `{path}`"
        );
    }
}

#[test]
fn a_frozen_folder_is_frozen_at_every_depth() {
    let frozen = vec!["**/golden/**".to_string()];
    for path in ["golden/a.txt", "golden/a/b.txt", "golden/a/b/c.txt"] {
        assert!(
            is_frozen_path(path, false, &frozen),
            "`{path}` is under a frozen folder"
        );
    }
}
