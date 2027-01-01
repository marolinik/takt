//! WO-002 held-out case S13 (FROZEN - do not edit).
//! Target file: crates/takt-web/src/lib.rs
//!
//! `strip_html_structure` turns a fetched page into the text a reader would see:
//! - an entity is decoded once: `&amp;lt;` is the text `&lt;`, not `<`;
//! - `script`, `style`, `nav`, `header`, `footer`, `noscript` and `svg` blocks are dropped as a
//!   whole, also when one of them sits inside another;
//! - comments are dropped as a whole, also when they contain `>` or markup.

use takt_web::strip_html_structure;

#[test]
fn an_entity_is_decoded_exactly_once() {
    assert_eq!(
        strip_html_structure("<p>Write &amp;lt;T&amp;gt; for generics</p>"),
        "Write &lt;T&gt; for generics"
    );
    assert_eq!(
        strip_html_structure("<code>a &amp;amp; b</code>"),
        "a &amp; b"
    );
    assert_eq!(
        strip_html_structure("<li>&amp;quot;quoted&amp;quot;</li>"),
        "&quot;quoted&quot;"
    );
}

#[test]
fn ordinary_entities_are_still_decoded() {
    assert_eq!(
        strip_html_structure("<b>Tom &amp; Jerry &lt;3</b>"),
        "Tom & Jerry <3"
    );
    assert_eq!(
        strip_html_structure("<i>&quot;a&quot;&nbsp;&#39;b&#39; &gt; c</i>"),
        "\"a\" 'b' > c"
    );
}

#[test]
fn a_dropped_block_inside_another_dropped_block_takes_nothing_out_with_it() {
    let page =
        "<header><nav><a href=\"/\">Home</a></nav><span>ACME Docs</span></header><p>Body text</p>";
    assert_eq!(strip_html_structure(page), "Body text");

    let page = "<p>Kept</p><footer>Legal <svg><path d=\"M0 0\"/></svg> ACME Corp <style>a{}</style> 2026</footer>";
    assert_eq!(strip_html_structure(page), "Kept");
}

#[test]
fn a_comment_is_dropped_whole_even_when_it_contains_angle_brackets() {
    assert_eq!(
        strip_html_structure("<p>Visible</p><!-- if a > b then hidden --><p>Also visible</p>"),
        "Visible Also visible"
    );
    assert_eq!(strip_html_structure("<!-- <p>old draft</p> -->Now"), "Now");
    assert_eq!(
        strip_html_structure("A<!--\n multi\n line > note\n-->B"),
        "A B"
    );
}

#[test]
fn plain_markup_keeps_its_text_and_collapses_blanks() {
    let page = "<html><body>\n  <h1>Title</h1>\n  <script>var x = 1 < 2;</script>\n  <p>First   paragraph.</p>\n</body></html>";
    assert_eq!(strip_html_structure(page), "Title First paragraph.");
}
