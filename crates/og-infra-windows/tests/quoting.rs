//! Command-line quoting for the elevated helper: the helper must receive
//! exactly the exclusion path or value the user typed.

use og_infra_windows::quote_argument;

#[test]
fn simple_arguments_are_left_alone() {
    assert_eq!(quote_argument("exclusions"), "exclusions");
    assert_eq!(quote_argument(r"C:\Proyectos\build"), r"C:\Proyectos\build");
}

#[test]
fn spaces_and_empty_arguments_are_quoted() {
    assert_eq!(quote_argument(""), r#""""#);
    assert_eq!(
        quote_argument(r"C:\Program Files\App"),
        r#""C:\Program Files\App""#
    );
}

#[test]
fn quotes_and_the_backslashes_before_them_are_escaped() {
    assert_eq!(quote_argument(r#"say "hi""#), r#""say \"hi\"""#);
    assert_eq!(quote_argument(r#"a\"b"#), r#""a\\\"b""#);
}

/// A trailing backslash would otherwise escape the closing quote.
#[test]
fn backslashes_before_the_closing_quote_are_doubled() {
    assert_eq!(quote_argument(r"C:\a b\"), r#""C:\a b\\""#);
}
