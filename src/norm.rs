const MAX: usize = 524_288;

fn unescape_html(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if c != '&' { o.push(c); continue; }
        let rest = &s[i..];
        let mut hit = false;
        for (pat, rep) in [("&quot;","\""),("&#39;","'"),("&apos;","'"),("&amp;","&"),
                           ("&lt;","<"),("&gt;",">"),("&nbsp;"," "),("&#x27;","'")] {
            if rest.starts_with(pat) {
                o.push_str(rep);
                for _ in 1..pat.len() { it.next(); }
                hit = true; break;
            }
        }
        if !hit { o.push(c); }
    }
    o
}

fn unescape_json(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 1 < b.len() {
            match b[i+1] {
                'n' | 'r' => { o.push('\n'); i += 2; }
                't' => { o.push(' '); i += 2; }
                '"' | '\'' | '\\' => { o.push(b[i+1]); i += 2; }
                'u' if i + 5 < b.len() => {
                    let h: String = b[i+2..i+6].iter().collect();
                    if let Ok(cp) = u32::from_str_radix(&h, 16) {
                        o.push(char::from_u32(cp).unwrap_or(' '));
                    }
                    i += 6;
                }
                'x' if i + 3 < b.len() => {
                    let h: String = b[i+2..i+4].iter().collect();
                    if let Ok(by) = u8::from_str_radix(&h, 16) { o.push(by as char); }
                    i += 4;
                }
                _ => { o.push(b[i+1]); i += 2; }
            }
        } else { o.push(b[i]); i += 1; }
    }
    o
}

fn fold(s: &str) -> String {
    s.chars().map(|c| match c {
        '\u{2018}'|'\u{2019}'|'\u{201A}'|'\u{201B}' => '\'',
        '\u{201C}'|'\u{201D}'|'\u{201E}' => '"',
        '\u{2013}'|'\u{2014}'|'\u{2212}' => '-',
        '\u{00A0}'|'\u{2007}'|'\u{202F}' => ' ',
        '\u{200B}'|'\u{200C}'|'\u{200D}'|'\u{FEFF}'|'\u{00AD}' => '\0',
        c if c.is_whitespace() => ' ',
        c => c,
    }).filter(|c| *c != '\0').collect()
}

fn strip_tags(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut tag = false;
    for c in s.chars() {
        match c { '<' => tag = true, '>' => { tag = false; o.push(' '); }
                  _ if !tag => o.push(c), _ => {} }
    }
    o
}

fn printable(s: &str) -> bool {
    if s.len() < 24 { return false; }
    let n = s.len() as f32;
    let good = s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\n').count() as f32;
    good / n > 0.90
}

fn peel(s: &str) -> Vec<String> {
    use base64::Engine;
    let eng = base64::engine::general_purpose::STANDARD;
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || b[i] == b'+' || b[i] == b'/' || b[i] == b'=' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'+' || b[i] == b'/' || b[i] == b'=') { i += 1; }
            if i - st >= 64 {
                if let Ok(d) = eng.decode(s[st..i].trim_end_matches('=')) {
                    if let Ok(t) = String::from_utf8(d) {
                        if printable(&t) { out.push(t); }
                    }
                }
            }
        } else { i += 1; }
    }
    out
}

pub fn normalize(raw: &str) -> Vec<String> {
    let mut cut = raw.len().min(MAX);
    while cut > 0 && !raw.is_char_boundary(cut) { cut -= 1; }
    let mut s = raw[..cut].to_string();
    s = unescape_html(&s);
    s = unescape_json(&s);
    s = fold(&s);
    s = strip_tags(&s);
    let mut layers = vec![s.clone()];
    for a in peel(&s) { layers.push(a.clone()); for b in peel(&a) { layers.push(b); } }
    layers
}
