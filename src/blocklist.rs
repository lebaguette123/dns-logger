use std::collections::HashSet;
use std::fs;
use tracing::warn;

pub fn is_blocked(name: &str, list: &HashSet<String>) -> bool {
    let mut candidate = name;
    while let Some(dot) = candidate.find('.') {
        if list.contains(candidate) {
            return true;
        }
        candidate = &candidate[dot + 1..];
    }
    false
}

pub fn load(path: &str) -> anyhow::Result<HashSet<String>>{
    let content = fs::read_to_string(path)?;
    Ok(parse(&content))
}

fn parse(content: &str) -> HashSet<String> {
    let mut list = HashSet::new();

    for (i, line) in content.strip_prefix('\u{feff}').unwrap_or(content).lines().enumerate(){
        let line = line.split('#').next().unwrap_or("").trim();
        let line = line.trim_end_matches('.');
        if line.is_empty() {
            continue;
        }
        if line.contains(char::is_whitespace){
            warn!(entry = line, line_no = i+1, "ignoring blocklist entry with whitespace");
            continue;
        }
        list.insert(line.to_lowercase());
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_normalized_entries_and_skips_invalid_lines() {
        let list = parse("\u{feff}  ExAmPlE.COM.  # ads\n\n # comment only\n.\nexample.com ads\ngood.com\n");

        assert_eq!(list, HashSet::from([
            "example.com".to_string(),
            "good.com".to_string(),
        ]));
        assert!(!list.contains("example.com ads"));
    }

    #[test]
    fn matches_entries_from_parser() {
        let list = parse(" Example.COM. # ads\ngood.com\n");

        assert!(is_blocked("example.com", &list));
        assert!(is_blocked("ads.example.com", &list));
        assert!(is_blocked("good.com", &list));
        assert!(!is_blocked("notexample.com", &list));
    }

    #[test]
    fn loads_normalized_entries_and_ignores_empty_ones() {
        let path = std::env::temp_dir().join(format!("dns-logger-blocklist-{}.txt", std::process::id()));
        fs::write(&path, "\u{feff}Example.COM. # ads\nexample.org\n.\n# comment\n").unwrap();
        let result = load(path.to_str().unwrap());
        fs::remove_file(path).unwrap();

        assert_eq!(result.unwrap(), HashSet::from([
            "example.com".to_string(),
            "example.org".to_string(),
        ]));
    }

    #[test]
    fn matches_domains_and_parents_only() {
        let list = HashSet::from(["example.com".to_string(), "com".to_string()]);

        assert!(is_blocked("example.com", &list));
        assert!(is_blocked("ads.example.com", &list));
        assert!(is_blocked("a.b.example.com", &list));
        assert!(!is_blocked("notexample.com", &list));
        assert!(!is_blocked("google.com", &list));
        assert!(!is_blocked("com", &list));
        assert!(!is_blocked("", &list));
    }

    #[test]
    fn blocking_a_subdomain_does_not_block_its_parent() {
        let list = HashSet::from(["ads.example.com".to_string()]);

        assert!(is_blocked("ads.example.com", &list));
        assert!(!is_blocked("example.com", &list));
    }
}