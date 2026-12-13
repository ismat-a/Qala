//! Parola kara listesi (NIST SP 800-63B-4: zorunlu). Parola en az 15 karakter olduğu için
//! kısa yaygın parolalar zaten elenir; burada uzun ama tahmin edilebilir olanlar yakalanır:
//!
//! - tek bir birimin tekrarı (`aaaaaaaaaaaaaaa`, `abcabcabcabcabc`, `parolaparola123`),
//! - ardışık diziler (`123456789012345`, `abcdefghijklmnop`, tersleri),
//! - klavye yürüyüşleri (`qwertyuiopasdfgh`, `1qaz2wsx3edc4rfv` değil ama `1234567890qwert`),
//! - gömülü yaygın kelime / ifade listesi (Türkçe, Azerbaycan Türkçesi, İngilizce) ve bunların
//!   tekrarı ya da baş / sondaki rakam ve sembollerle uzatılmış hâli,
//! - bağlam kelimeleri: e-posta adresi, e-postanın yerel kısmı, alan adı, "qala".
//!
//! Karşılaştırma küçük harfe çevrilmiş parolanın tamamıyla yapılır (alt dize araması yok:
//! "kedi" geçen bir parola cümlesi reddedilmez).
// shortcut: SecLists kaynaklı ~100.000 kayıtlık fst listesi yerine kural + kısa liste; liste
// genişletilmesi (ve proje başına ekler) ayar modülüyle gelir.

/// Yaygın kelimeler ve ifadeler (küçük harf, boşluksuz). Tekrarı ve rakamla uzatılmışı da yakalanır.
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
    // Türkçe / Azerbaycan Türkçesi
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

/// Klavye satırları (yürüyüş: bunların ardışık alt dizileri; ters yön de denenir).
const KEYBOARDS: &[&str] = &[
    "`1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./",
    "1234567890qwertyuiopasdfghjklzxcvbnm",
    "1234567890qwertzuiopasdfghjklyxcvbnm",
    "1234567890azertyuiopqsdfghjklmwxcvbn",
    "1234567890qwertyuiopğüasdfghjklşizxcvbnmöç",
    "qazwsxedcrfvtgbyhnujmikolp",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
];

/// Bağlam kelimesi: Qala'nın adı her projede.
const PRODUCT: &str = "qala";

/// Parola kara listede mi. `context`: e-posta gibi bu hesaba özel kelimeler.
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

/// Baştaki ve sondaki rakam / sembol öbekleri atılmış hâli (`!!parola2024` → `parola`).
fn strip_affixes(s: &str) -> &str {
    s.trim_matches(|c: char| !c.is_alphabetic())
}

/// `s` tamamen `unit`'in tekrarı mı (en az iki kez; son tekrar yarım kalabilir).
fn is_repeat_of(s: &str, unit: &str) -> bool {
    let (sl, ul) = (s.chars().count(), unit.chars().count());
    if ul == 0 || sl < 2 * ul {
        return false;
    }
    s.chars().zip(unit.chars().cycle()).all(|(a, b)| a == b)
}

/// Tek bir birimin (en çok uzunluğun yarısı) tekrarı.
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

/// Sabit ±1 adımlı dizi: rakamlar döngüsel (`...890123`), harfler alfabetik.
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

/// Bir klavye satırının (döngüsel) ardışık alt dizisi veya tersi.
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
        let ctx = ["ismet.yilmaz@ornekfirma.az"];
        assert!(is_blocked("ismet.yilmaz@ornekfirma.az", &ctx));
        assert!(is_blocked("ornekfirma.az2024!!!", &ctx));
        assert!(is_blocked("ornekfirmaornekfirma", &ctx));
        assert!(!is_blocked("ornekfirma ile kahve içtik", &ctx));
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
            assert!(!is_blocked(p, &["ali@example.com"]), "{p}");
        }
    }
}
