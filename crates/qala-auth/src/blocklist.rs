//! Password blocklist (NIST SP 800-63B-4: required). Passwords are at least 15 characters, so
//! short common passwords are already rejected; this catches long but predictable ones:
//!
//! - repetition of a single unit (`aaaaaaaaaaaaaaa`, `abcabcabcabcabc`, `parolaparola123`),
//! - sequences (`123456789012345`, `abcdefghijklmnop`, and their reverses),
//! - keyboard walks (`qwertyuiopasdfgh`, `1qaz2wsx3edc4rfv`, `1234567890qwert`),
//! - an embedded list of common words / phrases (Turkish, Azerbaijani, English), plus their
//!   repetitions or versions padded with leading / trailing digits and symbols,
//! - context words: the email address, its local part, the domain, "qala".
//!
//! The comparison uses the whole lowercased password (no substring search: a passphrase
//! containing "dragon" is not rejected).
// shortcut: rules + a short list instead of a ~100,000-entry fst list from SecLists; extending
// the list (and per-project additions) comes with the settings module.

/// Common words and phrases (lowercase, no spaces). Repetitions and digit-padded versions are
/// caught too.
const COMMON: &[&str] = &[
    "password",
    "passw0rd",
    "p@ssword",
    "p@ssw0rd",
    "qwerty",
    "iloveyou",
    "admin",
    "administrator",
    "welcome",
    "letmein",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "basketball",
    "soccer",
    "sunshine",
    "princess",
    "superman",
    "batman",
    "spiderman",
    "master",
    "shadow",
    "trustno1",
    "michael",
    "jennifer",
    "jordan",
    "hunter",
    "freedom",
    "whatever",
    "starwars",
    "pokemon",
    "minecraft",
    "fortnite",
    "computer",
    "internet",
    "secret",
    "changeme",
    "default",
    "login",
    "access",
    "flower",
    "loveyou",
    "lovely",
    "babygirl",
    "summer",
    "winter",
    "spring",
    "autumn",
    "hello",
    "helloworld",
    "abc",
    "test",
    "testing",
    "guest",
    "user",
    "root",
    "qwertz",
    "azerty",
    "asdf",
    "zxcv",
    "pass",
    "mypassword",
    "yourpassword",
    "thepassword",
    "newpassword",
    "oldpassword",
    "correcthorsebatterystaple",
    "thequickbrownfoxjumpsoverthelazydog",
    "iloveyousomuch",
    "letmeinplease",
    "opensesame",
    "nopassword",
    "supersecret",
    "supersecretpassword",
    "verysecurepassword",
    "strongpassword",
    "securepassword",
    "passwordpassword",
    "mypasswordisverylong",
    // Turkish / Azerbaijani
    "parola",
    "sifre",
    "şifre",
    "parolam",
    "sifrem",
    "şifrem",
    "yenisifre",
    "yenişifre",
    "gizli",
    "gizlisifre",
    "gizlişifre",
    "seviyorum",
    "seniseviyorum",
    "askim",
    "aşkım",
    "canim",
    "canım",
    "sevgilim",
    "hayatim",
    "hayatım",
    "bebegim",
    "bebeğim",
    "anneciğim",
    "babam",
    "annem",
    "kardesim",
    "kardeşim",
    "galatasaray",
    "fenerbahce",
    "fenerbahçe",
    "besiktas",
    "beşiktaş",
    "trabzonspor",
    "qarabag",
    "qarabağ",
    "neftci",
    "neftçi",
    "turkiye",
    "türkiye",
    "azerbaycan",
    "azerbaijan",
    "azərbaycan",
    "istanbul",
    "ankara",
    "izmir",
    "baku",
    "bakı",
    "gence",
    "gəncə",
    "bismillah",
    "allah",
    "allahuekber",
    "mashallah",
    "maşallah",
    "inshallah",
    "inşallah",
    "mustafa",
    "mehmet",
    "ahmet",
    "ali",
    "ayse",
    "ayşe",
    "fatma",
    "elvin",
    "aysel",
    "leyla",
    "murad",
    "orxan",
    "elnur",
    "merhaba",
    "selam",
    "salam",
    "sağol",
    "tesekkurler",
    "teşekkürler",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "klavye",
    "bilgisayar",
    "kompyuter",
    "internet",
    "dunya",
    "dünya",
];

/// Keyboard rows (a walk is a contiguous substring of one; the reverse direction is tried too).
const KEYBOARDS: &[&str] = &[
    "`1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./",
    "1234567890qwertyuiopasdfghjklzxcvbnm",
    "1234567890qwertzuiopasdfghjklyxcvbnm",
    "1234567890azertyuiopqsdfghjklmwxcvbn",
    "1234567890qwertyuiopğüasdfghjklşizxcvbnmöç",
    "qazwsxedcrfvtgbyhnujmikolp",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
];

/// Context word: Qala's name, in every project.
const PRODUCT: &str = "qala";

/// Whether the password is blocklisted. `context`: account-specific words such as the email.
pub fn is_blocked(password: &str, context: &[&str]) -> bool {
    let s: String = password.to_lowercase();
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if repetitive(&compact) || sequence(&compact) || keyboard_walk(&compact) {
        return true;
    }
    let base = strip_affixes(&compact);
    let mut words: Vec<String> = COMMON.iter().map(|w| (*w).to_owned()).collect();
    words.push(PRODUCT.to_owned());
    for c in context {
        let c = c.trim().to_lowercase();
        if c.is_empty() {
            continue;
        }
        if let Some((local, domain)) = c.split_once('@') {
            words.push(local.to_owned());
            words.push(domain.to_owned());
            if let Some((label, _)) = domain.split_once('.') {
                words.push(label.to_owned());
            }
        }
        words.push(c);
    }
    words
        .iter()
        .filter(|w| !w.is_empty())
        .any(|w| compact == *w || base == *w || is_repeat_of(&compact, w) || is_repeat_of(base, w))
        || (base.chars().count() >= 4
            && (repetitive(base) || sequence(base) || keyboard_walk(base)))
}

/// The string with leading and trailing runs of digits / symbols removed
/// (`!!parola2024` → `parola`).
fn strip_affixes(s: &str) -> &str {
    s.trim_matches(|c: char| !c.is_alphabetic())
}

/// Whether `s` is entirely a repetition of `unit` (at least twice; the last one may be partial).
fn is_repeat_of(s: &str, unit: &str) -> bool {
    let (sl, ul) = (s.chars().count(), unit.chars().count());
    if ul == 0 || sl < 2 * ul {
        return false;
    }
    s.chars().zip(unit.chars().cycle()).all(|(a, b)| a == b)
}

/// Repetition of a single unit (at most half the length).
fn repetitive(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    (1..=chars.len() / 2).any(|n| {
        chars
            .iter()
            .enumerate()
            .skip(n)
            .all(|(i, c)| *c == chars[i % n])
    })
}

/// A sequence with a constant ±1 step: digits wrap around (`...890123`), letters are
/// alphabetical.
fn sequence(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 4 {
        return false;
    }
    let step = |a: char, b: char| -> Option<i32> {
        if a.is_ascii_digit() && b.is_ascii_digit() {
            let d = (b as i32 - a as i32).rem_euclid(10);
            return match d {
                1 => Some(1),
                9 => Some(-1),
                _ => None,
            };
        }
        if a.is_ascii_lowercase() && b.is_ascii_lowercase() {
            return match b as i32 - a as i32 {
                1 => Some(1),
                -1 => Some(-1),
                _ => None,
            };
        }
        None
    };
    let Some(first) = step(chars[0], chars[1]) else {
        return false;
    };
    chars.windows(2).all(|w| step(w[0], w[1]) == Some(first))
}

/// A contiguous substring of a (cyclic) keyboard row, or its reverse.
fn keyboard_walk(s: &str) -> bool {
    if s.chars().count() < 4 {
        return false;
    }
    let rev: String = s.chars().rev().collect();
    KEYBOARDS.iter().any(|k| {
        let doubled = format!("{k}{k}");
        doubled.contains(s) || doubled.contains(rev.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predictable_passwords_are_blocked() {
        for p in [
            "aaaaaaaaaaaaaaa",
            "abcabcabcabcabc",
            "123456789012345",
            "987654321098765",
            "abcdefghijklmnop",
            "qwertyuiopasdfgh",
            "1234567890qwerty",
            "passwordpassword",
            "PasswordPassword1",
            "password1234567",
            "!!galatasaray1905",
            "seni seviyorum 123",
            "qalaqalaqalaqala",
            "Correct Horse Battery Staple",
            "parolaparolaparola",
        ] {
            assert!(is_blocked(p, &[]), "{p}");
        }
    }

    #[test]
    fn context_words_are_blocked() {
        let ctx = ["alice.smith@examplecorp.az"];
        assert!(is_blocked("alice.smith@examplecorp.az", &ctx));
        assert!(is_blocked("examplecorp.az2024!!!", &ctx));
        assert!(is_blocked("examplecorpexamplecorp", &ctx));
        assert!(!is_blocked("had coffee with examplecorp", &ctx));
    }

    #[test]
    fn real_passphrases_pass() {
        for p in [
            "ağaç altında oturan kedi",
            "doğru at pil zımba",
            "mavi bisiklet yağmurda ıslandı",
            "Xk9#mQ2$vL7@pR4!",
            "bakıda dəniz kənarında gəzirik",
            "kediler ve köpekler kardeştir",
        ] {
            assert!(!is_blocked(p, &["alice@example.com"]), "{p}");
        }
    }
}
