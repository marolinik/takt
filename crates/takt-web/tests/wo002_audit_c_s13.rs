//! Audit C probe (reviewer): text of neighbouring elements stays apart, and text that merely
//! contains a `<` is not cut off.
use takt_web::strip_html_structure;

#[test]
fn words_of_neighbouring_elements_stay_apart() {
    assert_eq!(
        strip_html_structure("<ul><li>one</li><li>two</li></ul>"),
        "one two"
    );
    assert_eq!(strip_html_structure("line<br>next"), "line next");
    assert_eq!(
        strip_html_structure("<h2>Title</h2><p>Body</p>"),
        "Title Body"
    );
}

#[test]
fn text_after_a_less_than_sign_is_kept() {
    let out = strip_html_structure("if (a<b) { x = 1; }");
    assert!(
        out.contains("x = 1"),
        "the rest of the text was dropped: {out:?}"
    );
}
