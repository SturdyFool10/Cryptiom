//! Fuzzy matching for the settings search, ported from the Vertex launcher's. A query is words; every word has to be found in some field of a
//! setting (its name, its section, its keywords). A word is found when it is part of a field, when its letters appear in order with no more than
//! three skipped between neighbours ("grphcs" finds Graphics), or when it is a near miss of one of the field's words: a prefix of one, or one
//! that is a letter or two off ("themme", "setings").

/// Whether every word of `query` is found in some one of `fields`. An empty query matches everything.
pub fn fuzzy_matches(query: &str, fields: &[&str]) -> bool {
    let fields: Vec<Vec<char>> = fields.iter().map(|field| field.to_lowercase().chars().collect()).collect();
    query.to_lowercase().split_whitespace().all(|word| {
        let word: Vec<char> = word.chars().collect();
        fields.iter().any(|field| fuzzy_in(&word, field) || near_a_word(&word, field))
    })
}

fn fuzzy_in(word: &[char], field: &[char]) -> bool {
    const MAX_GAP: usize = 3;
    let Some(first) = word.first() else { return true };
    (0..field.len()).filter(|&start| field[start] == *first).any(|start| {
        let mut at = start;
        for letter in &word[1..] {
            let window_end = (at + 1 + MAX_GAP + 1).min(field.len());
            match field[at + 1..window_end].iter().position(|c| c == letter) {
                Some(offset) => at += 1 + offset,
                None => return false,
            }
        }
        true
    })
}

/// Whether `word` is within a couple of edits of a whole word of `field`, or of the start of one.
fn near_a_word(word: &[char], field: &[char]) -> bool {
    if word.len() < 3 {
        return false;
    }
    let allowed = if word.len() >= 7 { 2 } else { 1 };
    field.split(|c| !c.is_alphanumeric()).filter(|token| !token.is_empty()).any(|token| {
        let prefix = &token[..token.len().min(word.len())];
        edit_distance(word, token) <= allowed || edit_distance(word, prefix) <= allowed
    })
}

/// Levenshtein distance, with a swap of two neighbouring letters counting as one edit.
fn edit_distance(a: &[char], b: &[char]) -> usize {
    let mut rows = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in rows.iter_mut().enumerate() {
        row[0] = i;
    }
    for j in 0..=b.len() {
        rows[0][j] = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (rows[i - 1][j] + 1).min(rows[i][j - 1] + 1).min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = best;
        }
    }
    rows[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::fuzzy_matches;

    #[test]
    fn finds_substrings_skipped_letters_and_near_misses() {
        assert!(fuzzy_matches("graph", &["Graphics and performance"]));
        assert!(fuzzy_matches("grphcs", &["Graphics"]));
        assert!(fuzzy_matches("themme", &["Theme"]));
        assert!(fuzzy_matches("setings", &["Settings"]));
        assert!(fuzzy_matches("frame limit", &["Frame limiter", "Frame limit in frames per second"]));
        assert!(!fuzzy_matches("zebra", &["Graphics", "Theme"]));
        assert!(!fuzzy_matches("gpu", &["Theme"]));
    }

    #[test]
    fn every_word_has_to_be_found_and_an_empty_query_finds_everything() {
        assert!(fuzzy_matches("", &["anything"]));
        assert!(fuzzy_matches("hdr white", &["HDR", "UI paper white"]));
        assert!(!fuzzy_matches("hdr zebra", &["HDR", "UI paper white"]));
    }
}
