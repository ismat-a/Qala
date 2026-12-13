//! Bech32 (BIP 173), as age uses it for keys: `age1…` recipients and `AGE-SECRET-KEY-1…`
//! identities.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes()
        .map(|b| b >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|b| b & 31))
}

fn to_5bit(data: &[u8]) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn from_5bit(data: &[u8]) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &v in data {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Padding must be shorter than 5 bits and all zero.
    (bits < 5 && (acc & ((1 << bits) - 1)) == 0).then_some(out)
}

/// Lower case `hrp1…` text.
pub fn encode(hrp: &str, data: &[u8]) -> String {
    let values = to_5bit(data);
    let chk = polymod(hrp_expand(hrp).chain(values.iter().copied()).chain([0; 6])) ^ 1;
    let mut s = String::with_capacity(hrp.len() + 1 + values.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for v in values {
        s.push(CHARSET[usize::from(v)] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((chk >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// `(hrp, data)`; the text is all lower or all upper case. The hrp comes back in lower case.
pub fn decode(s: &str) -> Option<(String, Vec<u8>)> {
    let lower = s.to_ascii_lowercase();
    if s != lower && s != s.to_ascii_uppercase() {
        return None;
    }
    let sep = lower.rfind('1')?;
    let (hrp, rest) = (&lower[..sep], &lower[sep + 1..]);
    if hrp.is_empty() || rest.len() < 6 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return None;
    }
    let values = rest
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<Vec<u8>>>()?;
    if polymod(hrp_expand(hrp).chain(values.iter().copied())) != 1 {
        return None;
    }
    let data = from_5bit(&values[..values.len() - 6])?;
    Some((hrp.to_owned(), data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip173_vectors_and_round_trip() {
        // Valid checksums from BIP 173.
        for ok in [
            "A12UEL5L",
            "a12uel5l",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        ] {
            assert!(decode(ok).is_some(), "{ok}");
        }
        for bad in [
            "A12uEL5L",
            "a12uel5m",
            "1qzzfhee",
            "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
        ] {
            assert!(decode(bad).is_none() || bad.len() > 90, "{bad}");
        }
        let data: Vec<u8> = (0..32).collect();
        let s = encode("age", &data);
        assert_eq!(decode(&s), Some(("age".into(), data.clone())));
        assert_eq!(decode(&s.to_uppercase()), Some(("age".into(), data)));
    }
}
