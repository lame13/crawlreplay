pub(crate) fn terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                match character {
                    '\n' | '\r' | '\t' => ' ',
                    _ => '�',
                }
            } else {
                character
            }
        })
        .collect()
}

pub(crate) fn markdown_text(value: &str) -> String {
    terminal_text(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;")
        .replace('`', "&#96;")
}

pub(crate) fn html_text(value: &str) -> String {
    terminal_text(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(crate) fn truncate_chars(value: &str, max_chars: usize) -> String {
    let mut characters = value.chars();
    let truncated: String = characters.by_ref().take(max_chars).collect();
    if characters.next().is_some() {
        format!("{truncated}…")
    } else {
        truncated
    }
}

pub(crate) fn human_rule_name(rule_id: &str) -> String {
    let text = rule_id.replace('_', " ");
    let mut characters = text.chars();
    match characters.next() {
        Some(first) => first.to_uppercase().collect::<String>() + characters.as_str(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_controls() {
        assert_eq!(terminal_text("safe\u{1b}[31munsafe"), "safe�[31munsafe");
    }

    #[test]
    fn truncates_on_character_boundaries() {
        assert_eq!(truncate_chars("ééé", 2), "éé…");
    }
}
