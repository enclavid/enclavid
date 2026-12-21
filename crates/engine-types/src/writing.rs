//! The stretches of a disclosure value the consent page marks: letters of
//! another writing system than most of the value's, and digits of another
//! number system. Letters alike in look (Latin A, Cyrillic А) are sealed as
//! different characters but drawn the same, so a policy could hide data in
//! the choice between them; the mark shows the applicant where the choice
//! was made.
//!
//! A writing system is a script, or one of the sets UTS #39 lets mix — Han
//! with Hiragana and Katakana, with Hangul, or with Bopomofo — each of them
//! also with Latin, as its "highly restrictive" level allows. A letter with
//! no script of its own (𝙹, ℝ, µ), or a letter-number spelled with letters
//! under NFKC (Ⅰ), is a styled letter: a writing system of its own. Fullwidth
//! digits are ASCII ones here; their width shows.

use std::ops::Range;

use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;
use unicode_script::{Script, ScriptExtension, UnicodeScript};
use unicode_security::mixed_script::AugmentedScriptSet;

/// ISO 15924's code a styled letter goes by.
pub const STYLED: &str = "Zmth";

/// What [`mixed`] found in a value.
#[derive(Debug, PartialEq, Eq)]
pub struct Mixed {
    /// Its letters are of more than one writing system.
    pub letters: Option<Letters>,
    /// Its digits are of more than one number system.
    pub digits: bool,
    /// The marked stretches, in characters (code points), in order.
    pub marked: Vec<Range<usize>>,
}

/// Letters of more than one writing system in a value. Writing systems go by
/// their ISO 15924 codes.
#[derive(Debug, PartialEq, Eq)]
pub struct Letters {
    /// The one most of them are in.
    pub main: &'static str,
    /// Those of the marked letters, in the order they first come.
    pub others: Vec<&'static str>,
}

/// What a character counts as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A letter of the writing systems of its set.
    Letter(AugmentedScriptSet),
    Styled,
    Digit(System),
    /// Spaces, punctuation and symbols every script shares.
    Neither,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum System {
    Ascii,
    Styled,
    Script(Script),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Writing {
    Script(Script),
    Japanese,
    Korean,
    HanWithBopomofo,
    Styled,
}

/// Where `value`'s letters are of more than one writing system, or its digits
/// of more than one number system; none when neither is.
pub fn mixed(value: &str) -> Option<Mixed> {
    let main = main_writing(&letters(value));
    let digits: Vec<System> = value
        .chars()
        .filter_map(|c| match kind(c) {
            Kind::Digit(system) => Some(system),
            _ => None,
        })
        .collect();
    let system = main_system(&digits);
    if main.is_none() && system.is_none() {
        return None;
    }

    let mut others: Vec<&'static str> = Vec::new();
    let mut marked: Vec<Range<usize>> = Vec::new();
    // A letter with the marks after it, marked whole when any of them is.
    let mut cluster: Option<(Range<usize>, bool)> = None;
    let mut close = |cluster: Option<(Range<usize>, bool)>| {
        if let Some((range, true)) = cluster {
            match marked.last_mut() {
                Some(last) if last.end == range.start => last.end = range.end,
                _ => marked.push(range),
            }
        }
    };
    for (at, c) in value.chars().enumerate() {
        let kind = kind(c);
        let other = match kind {
            Kind::Letter(_) | Kind::Styled => main.is_some_and(|main| !main.holds(kind)),
            Kind::Digit(own) => system.is_some_and(|main| main != own),
            Kind::Neither => false,
        };
        if other && kind.is_letter() {
            let name = name(c, kind);
            if !others.contains(&name) {
                others.push(name);
            }
        }
        match &mut cluster {
            Some((range, any)) if is_mark(c) => {
                range.end = at + 1;
                *any |= other;
            }
            _ => close(cluster.replace((at..at + 1, other))),
        }
    }
    close(cluster);

    Some(Mixed {
        letters: main.map(|main| Letters {
            main: main.code(),
            others,
        }),
        digits: system.is_some(),
        marked,
    })
}

fn kind(c: char) -> Kind {
    use GeneralCategory::*;
    let category = get_general_category(c);
    if category == DecimalNumber {
        return Kind::Digit(match c {
            '0'..='9' | '\u{FF10}'..='\u{FF19}' => System::Ascii,
            _ => match c.script() {
                Script::Common | Script::Inherited => System::Styled,
                script => System::Script(script),
            },
        });
    }
    if category == LetterNumber && std::iter::once(c).nfkc().ne(std::iter::once(c)) {
        return Kind::Styled;
    }
    let set = AugmentedScriptSet::for_char(c);
    if !set.is_all() {
        Kind::Letter(set)
    } else if matches!(
        category,
        UppercaseLetter | LowercaseLetter | TitlecaseLetter | OtherLetter
    ) {
        Kind::Styled
    } else {
        Kind::Neither
    }
}

fn is_mark(c: char) -> bool {
    use GeneralCategory::*;
    matches!(
        get_general_category(c),
        NonspacingMark | SpacingMark | EnclosingMark
    )
}

fn letters(text: &str) -> Vec<Kind> {
    text.chars()
        .map(kind)
        .filter(|kind| kind.is_letter())
        .collect()
}

impl Kind {
    fn is_letter(self) -> bool {
        matches!(self, Kind::Letter(_) | Kind::Styled)
    }

    fn writings(self) -> Vec<Writing> {
        match self {
            Kind::Styled => vec![Writing::Styled],
            Kind::Letter(set) => {
                let mut all: Vec<Writing> = set.base.iter().map(Writing::Script).collect();
                if set.jpan {
                    all.push(Writing::Japanese);
                }
                if set.kore {
                    all.push(Writing::Korean);
                }
                if set.hanb {
                    all.push(Writing::HanWithBopomofo);
                }
                all
            }
            Kind::Digit(_) | Kind::Neither => Vec::new(),
        }
    }
}

impl Writing {
    fn holds(self, kind: Kind) -> bool {
        let latin = |set: AugmentedScriptSet| set.base.contains_script(Script::Latin);
        match (self, kind) {
            (Writing::Styled, Kind::Styled) => true,
            (Writing::Script(script), Kind::Letter(set)) => set.base.contains_script(script),
            (Writing::Japanese, Kind::Letter(set)) => set.jpan || latin(set),
            (Writing::Korean, Kind::Letter(set)) => set.kore || latin(set),
            (Writing::HanWithBopomofo, Kind::Letter(set)) => set.hanb || latin(set),
            _ => false,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Writing::Script(script) => script.short_name(),
            Writing::Japanese => "Jpan",
            Writing::Korean => "Kore",
            Writing::HanWithBopomofo => "Hanb",
            Writing::Styled => STYLED,
        }
    }
}

/// The writing system most of `letters` are in — a script before styled
/// letters, the first to come on a tie — when no one holds them all.
fn main_writing(letters: &[Kind]) -> Option<Writing> {
    let mut candidates: Vec<Writing> = Vec::new();
    for kind in letters {
        for writing in kind.writings() {
            if !candidates.contains(&writing) {
                candidates.push(writing);
            }
        }
    }
    let held = |writing: Writing| letters.iter().filter(|kind| writing.holds(**kind)).count();
    if candidates
        .iter()
        .any(|writing| held(*writing) == letters.len())
    {
        return None;
    }
    candidates
        .into_iter()
        .rev()
        .max_by_key(|writing| (held(*writing), *writing != Writing::Styled))
}

/// The number system most of `digits` are in, the first to come on a tie,
/// when they are of more than one.
fn main_system(digits: &[System]) -> Option<System> {
    let mut systems: Vec<System> = Vec::new();
    for system in digits {
        if !systems.contains(system) {
            systems.push(*system);
        }
    }
    if systems.len() < 2 {
        return None;
    }
    systems
        .into_iter()
        .rev()
        .max_by_key(|system| digits.iter().filter(|digit| *digit == system).count())
}

/// The writing system a marked letter goes by: its script, or the first of
/// the scripts it is used in when it has none of its own.
fn name(c: char, kind: Kind) -> &'static str {
    match (kind, c.script()) {
        (Kind::Styled, _) => STYLED,
        (_, Script::Common | Script::Inherited) => ScriptExtension::from(c)
            .iter()
            .next()
            .map_or(STYLED, Script::short_name),
        (_, script) => script.short_name(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `value` with its marked stretches in brackets.
    fn drawn(value: &str) -> String {
        let chars: Vec<char> = value.chars().collect();
        let mut drawn = String::new();
        let mut at = 0;
        for range in mixed(value).map(|m| m.marked).unwrap_or_default() {
            drawn.extend(&chars[at..range.start]);
            drawn.push('[');
            drawn.extend(&chars[range.clone()]);
            drawn.push(']');
            at = range.end;
        }
        drawn.extend(&chars[at..]);
        drawn
    }

    fn letters_of(value: &str) -> Option<(&'static str, Vec<&'static str>)> {
        mixed(value)?.letters.map(|l| (l.main, l.others))
    }

    /// A value in one writing system, or in one UTS #39 lets mix, is not
    /// marked: names, addresses and numbers as documents write them.
    #[test]
    fn a_value_in_one_writing_system_is_not_marked() {
        for value in [
            "JOHN SMITH",
            "Nguy\u{1EC5}n V\u{0103}n A",
            "Jose\u{0301}",
            "O\u{02BB}zbekiston",
            "Calle Mayor 2\u{00BA} B",
            "AB1234567",
            "2026-12-17",
            "Москва, ул. Ленина, д. 5",
            "\u{0639}\u{064E}\u{0644}\u{0650}\u{064A} 12",
            "\u{0936}\u{094D}\u{0930}\u{0940} \u{0930}\u{093E}\u{092E}",
            "東京都渋谷区 1-2-3 Shibuya",
            "JR東日本",
            "ＡＢＣビル",
            "東京都港区六本木６-10-1",
            "JOHN\u{30FB}SMITH",
            "서울특별시 中區",
            "Dhaka \u{09E7}\u{09E8}\u{09E6}\u{09EB}",
            "",
        ] {
            assert_eq!(mixed(value), None, "{value:?}");
        }
    }

    /// The letters of the fewer writing system are marked, of any script, in
    /// a word or as words of their own: Cyrillic, Armenian or Lisu letters
    /// among Latin ones, a styled letter, a Latin word in a Cyrillic address.
    #[test]
    fn a_letter_of_another_writing_system_is_marked() {
        assert_eq!(drawn("JO\u{041D}N SMITH"), "JO[\u{041D}]N SMITH");
        assert_eq!(
            letters_of("JO\u{041D}N SMITH"),
            Some(("Latn", vec!["Cyrl"]))
        );
        assert_eq!(drawn("A\u{0410}\u{0412}"), "[A]\u{0410}\u{0412}");
        assert_eq!(drawn("J\u{0555}HN"), "J[\u{0555}]HN");
        assert_eq!(drawn("SM\u{A4F2}TH"), "SM[\u{A4F2}]TH");
        assert_eq!(drawn("\u{1D679}OHN"), "[\u{1D679}]OHN");
        assert_eq!(drawn("SM\u{2160}TH"), "SM[\u{2160}]TH");
        assert_eq!(letters_of("SM\u{2160}TH"), Some(("Latn", vec![STYLED])));
        assert_eq!(
            letters_of("J\u{0555}HN \u{0391}"),
            Some(("Latn", vec!["Armn", "Grek"]))
        );
        assert_eq!(
            drawn("ул. Ленина, д. 5, кв. 12, Moscow"),
            "ул. Ленина, д. 5, кв. 12, [Moscow]"
        );
        assert_eq!(
            letters_of("ул. Ленина, д. 5, кв. 12, Moscow"),
            Some(("Cyrl", vec!["Latn"]))
        );
        assert_eq!(drawn("Dubai دبي"), "Dubai [دبي]");
        assert_eq!(drawn("JOHN 東京 Москва"), "JOHN 東京 [Москва]");
        assert_eq!(letters_of("JOHN 東京 Москва"), Some(("Jpan", vec!["Cyrl"])));
    }

    /// A mark goes with the letter before it, marked when either is.
    #[test]
    fn a_letter_is_marked_with_its_marks() {
        assert_eq!(drawn("\u{0410}\u{0301}nna"), "[\u{0410}\u{0301}]nna");
        assert_eq!(drawn("e\u{0E48}x"), "[e\u{0E48}]x");
    }

    /// Digits of another number system than most of the value's are marked,
    /// whatever its letters: a Bengali digit or a styled one among ASCII.
    #[test]
    fn a_digit_of_another_number_system_is_marked() {
        assert_eq!(drawn("1990-04-1\u{09E8}"), "1990-04-1[\u{09E8}]");
        assert_eq!(drawn("199\u{1D7E2}-04-12"), "199[\u{1D7E2}]-04-12");
        let found = mixed("1990-04-1\u{09E8}").unwrap();
        assert!(found.digits);
        assert_eq!(found.letters, None);
        assert_eq!(
            drawn("\u{0661}\u{0669}\u{0669}0"),
            "\u{0661}\u{0669}\u{0669}[0]"
        );
    }
}
