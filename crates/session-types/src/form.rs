//! A form as the runtime renders it, and the applicant's answers to it —
//! sealed mirrors of `enclavid:host-form`'s records and of
//! `enclavid:host-prompt`'s `field-value`, every ref resolved.

use engine_types::limits::{
    MAX_ANSWERS_BYTES, MAX_FIELD_OPTIONS, MAX_FORM_ACTIONS, MAX_FORM_FIELDS,
};
use serde::{Deserialize, Serialize};

use crate::Localized;

/// A form's prompt: what `create` made of its spec, with the errors
/// `with-errors` put under its fields and the answers `with-values` filled in.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormSpec {
    pub title: Localized,
    pub description: Option<Localized>,
    /// In the order the page shows them.
    #[serde(deserialize_with = "bounded::<_, _, MAX_FORM_FIELDS>")]
    pub fields: Vec<Field>,
    /// Under the fields, in this order.
    #[serde(deserialize_with = "bounded::<_, _, MAX_FORM_ACTIONS>")]
    pub actions: Vec<FormAction>,
}

/// One field of a form.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Field {
    /// The name its answer is read by, once in the form.
    pub key: String,
    pub label: Localized,
    pub description: Option<Localized>,
    pub placeholder: Option<Localized>,
    pub required: bool,
    pub autocomplete: Option<Autocomplete>,
    pub kind: FieldKind,
    /// The error `with-errors` put under it.
    pub error: Option<Localized>,
    /// The answer `with-values` filled it in with.
    pub value: Option<FieldValue>,
}

/// What a field takes, and the rules its answer is checked against.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum FieldKind {
    TextInput {
        min_length: Option<u32>,
        max_length: u32,
    },
    Textarea {
        min_length: Option<u32>,
        max_length: u32,
    },
    EmailInput,
    PhoneInput {
        /// The country calling code the field starts with; none for none.
        default_country_code: Option<u16>,
    },
    NumberInput {
        min: Option<f64>,
        max: Option<f64>,
        step: Option<f64>,
    },
    DatePicker {
        earliest: Option<CalendarDate>,
        latest: Option<CalendarDate>,
    },
    #[default]
    Checkbox,
    RadioGroup {
        #[serde(deserialize_with = "bounded::<_, _, MAX_FIELD_OPTIONS>")]
        options: Vec<OptionItem>,
        style: OptionStyle,
    },
    CheckboxGroup {
        #[serde(deserialize_with = "bounded::<_, _, MAX_FIELD_OPTIONS>")]
        options: Vec<OptionItem>,
        min_selected: Option<u32>,
        max_selected: Option<u32>,
        style: OptionStyle,
    },
    Dropdown {
        #[serde(deserialize_with = "bounded::<_, _, MAX_FIELD_OPTIONS>")]
        options: Vec<OptionItem>,
    },
}

/// What a field holds, by the HTML `autocomplete` token of the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Autocomplete {
    Name,
    GivenName,
    AdditionalName,
    FamilyName,
    HonorificPrefix,
    HonorificSuffix,
    Bday,
    Sex,
    Organization,
    OrganizationTitle,
    StreetAddress,
    AddressLine1,
    AddressLine2,
    AddressLine3,
    AddressLevel1,
    AddressLevel2,
    AddressLevel3,
    AddressLevel4,
    PostalCode,
    Country,
    CountryName,
    Email,
    Tel,
}

/// One option of a radio group, a checkbox group or a dropdown.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OptionItem {
    /// What the answer gives when it is picked, once in the field.
    pub value: String,
    pub label: Localized,
    /// The icon's name; none for the text alone.
    pub icon: Option<String>,
}

/// How the options of a radio group or a checkbox group look.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OptionStyle {
    #[default]
    Rows,
    Cards,
}

/// One way to send a form: a button under its fields.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormAction {
    /// What the submission gives as its action, once in the form.
    pub key: String,
    pub label: Localized,
    /// The icon's name; none for the text alone.
    pub icon: Option<String>,
    /// Whether it checks the fields and sends the answers.
    pub validate: bool,
    /// Whether Enter in a field presses it: the first of the form's that does.
    pub submit: bool,
    pub style: ActionStyle,
}

/// How an action looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionStyle {
    #[default]
    Primary,
    Secondary,
    Tertiary,
}

/// A day of the calendar. Ordered as days are.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(default)]
pub struct CalendarDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl CalendarDate {
    /// Whether the calendar has this day.
    pub fn exists(&self) -> bool {
        let last = match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if self.is_leap_year() => 29,
            2 => 28,
            _ => return false,
        };
        (1..=last).contains(&self.day)
    }

    fn is_leap_year(&self) -> bool {
        let year = self.year;
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    }
}

/// One field's answer, as the applicant gave it and the platform checked it
/// against its field, by the kind of value it is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FieldValue {
    /// Of a text input, an email or phone input, or a textarea.
    Text(String),
    /// Of a number input.
    Number(f64),
    /// Of a date picker.
    Date(CalendarDate),
    /// Of a radio group or a dropdown: the picked option's value.
    Selected(String),
    /// Of a checkbox group: the picked options' values, in their order.
    SelectedList(#[serde(deserialize_with = "bounded::<_, _, MAX_FIELD_OPTIONS>")] Vec<String>),
    /// Of a checkbox.
    Checked(bool),
}

impl FieldValue {
    /// Whether a field of `kind` takes an answer of this kind of value.
    pub fn fits(&self, kind: &FieldKind) -> bool {
        matches!(
            (self, kind),
            (
                FieldValue::Text(_),
                FieldKind::TextInput { .. }
                    | FieldKind::Textarea { .. }
                    | FieldKind::EmailInput
                    | FieldKind::PhoneInput { .. }
            ) | (FieldValue::Number(_), FieldKind::NumberInput { .. })
                | (FieldValue::Date(_), FieldKind::DatePicker { .. })
                | (
                    FieldValue::Selected(_),
                    FieldKind::RadioGroup { .. } | FieldKind::Dropdown { .. }
                )
                | (FieldValue::SelectedList(_), FieldKind::CheckboxGroup { .. })
                | (FieldValue::Checked(_), FieldKind::Checkbox)
        )
    }
}

/// A field's answer, by the field's key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub key: String,
    pub value: FieldValue,
}

impl Answer {
    /// Its address in the session's record, `enclavid:host-prompt`'s
    /// `value-hash`: the hex of the BLAKE3 of its field's key, its kind and
    /// its value, each written with its length.
    pub fn hash(&self) -> String {
        let mut hasher = blake3::Hasher::new_derive_key("enclavid 2026-12-08 field-value");
        write_str(&mut hasher, &self.key);
        match &self.value {
            FieldValue::Text(text) => {
                hasher.update(&[0]);
                write_str(&mut hasher, text);
            }
            FieldValue::Number(number) => {
                hasher.update(&[1]);
                hasher.update(&number.to_bits().to_le_bytes());
            }
            FieldValue::Date(date) => {
                hasher.update(&[2]);
                hasher.update(&date.year.to_le_bytes());
                hasher.update(&[date.month, date.day]);
            }
            FieldValue::Selected(value) => {
                hasher.update(&[3]);
                write_str(&mut hasher, value);
            }
            FieldValue::SelectedList(values) => {
                hasher.update(&[4]);
                hasher.update(&(values.len() as u64).to_le_bytes());
                for value in values {
                    write_str(&mut hasher, value);
                }
            }
            FieldValue::Checked(checked) => {
                hasher.update(&[5, u8::from(*checked)]);
            }
        }
        hasher.finalize().to_hex().to_string()
    }
}

fn write_str(hasher: &mut blake3::Hasher, text: &str) {
    hasher.update(&(text.len() as u64).to_le_bytes());
    hasher.update(text.as_bytes());
}

/// A form as the applicant sent it — sealed mirror of the WIT
/// `form-submission`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormSubmission {
    /// The key of the action that sent it.
    pub action: String,
    /// The answers, in the form's order.
    #[serde(deserialize_with = "bounded::<_, _, MAX_FORM_FIELDS>")]
    pub values: Vec<Answer>,
}

/// The answers a session keeps would come to more than
/// [`MAX_ANSWERS_BYTES`] encoded.
#[derive(Debug, PartialEq, Eq)]
pub struct AnswersFull;

impl std::fmt::Display for AnswersFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the session's answers would come to more than {MAX_ANSWERS_BYTES} bytes"
        )
    }
}

impl std::error::Error for AnswersFull {}

/// `stored` with `added` after it, each answer once.
pub fn with_answers(stored: &[Answer], added: &[Answer]) -> Result<Vec<Answer>, AnswersFull> {
    let mut answers = stored.to_vec();
    for answer in added {
        if !answers.contains(answer) {
            answers.push(answer.clone());
        }
    }
    let encoded = crate::encode(&answers).map_err(|_| AnswersFull)?;
    if encoded.len() > MAX_ANSWERS_BYTES {
        return Err(AnswersFull);
    }
    Ok(answers)
}

/// A list of at most `MAX` items, grown into what arrives.
fn bounded<'de, D, T, const MAX: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::{self, SeqAccess, Visitor};

    struct Bounded<T, const MAX: usize>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() == MAX {
                    return Err(de::Error::custom(format!("more than {MAX} items")));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    d.deserialize_seq(Bounded::<T, MAX>(std::marker::PhantomData))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(key: &str, value: FieldValue) -> Answer {
        Answer {
            key: key.into(),
            value,
        }
    }

    /// The calendar's days exist, and no others: the 29th of February only in
    /// a leap year, which a century is only every fourth time.
    #[test]
    fn a_day_exists_only_on_the_calendar() {
        let day = |year, month, day| CalendarDate { year, month, day };
        assert!(day(2024, 2, 29).exists());
        assert!(day(2000, 2, 29).exists());
        assert!(!day(1900, 2, 29).exists());
        assert!(!day(2023, 2, 29).exists());
        assert!(day(2023, 12, 31).exists());
        assert!(!day(2023, 4, 31).exists());
        assert!(!day(2023, 13, 1).exists());
        assert!(!day(2023, 1, 0).exists());
        assert!(day(2023, 1, 1) < day(2023, 1, 2));
        assert!(day(2022, 12, 31) < day(2023, 1, 1));
    }

    /// An answer's hash is its key's, its kind's and its value's: the same
    /// text in another field, or as another kind, is another answer.
    #[test]
    fn a_hash_tells_key_kind_and_value_apart() {
        let text = answer("city", FieldValue::Text("Berlin".into()));
        assert_eq!(text.hash(), text.clone().hash());
        assert_eq!(text.hash().len(), 64);
        for other in [
            answer("town", FieldValue::Text("Berlin".into())),
            answer("city", FieldValue::Selected("Berlin".into())),
            answer("city", FieldValue::Text("Bern".into())),
            answer("city", FieldValue::SelectedList(vec!["Berlin".into()])),
        ] {
            assert_ne!(text.hash(), other.hash(), "{other:?}");
        }
        let split = answer("ab", FieldValue::SelectedList(vec!["a".into(), "b".into()]));
        let joined = answer("ab", FieldValue::SelectedList(vec!["ab".into()]));
        assert_ne!(split.hash(), joined.hash());
    }

    /// Answers are kept once each, in the order they came, up to the bytes a
    /// session keeps.
    #[test]
    fn answers_are_kept_once_up_to_the_bound() {
        let city = answer("city", FieldValue::Text("Berlin".into()));
        let ticked = answer("terms", FieldValue::Checked(true));
        let kept =
            with_answers(std::slice::from_ref(&city), &[ticked.clone(), city.clone()]).unwrap();
        assert_eq!(kept, [city.clone(), ticked]);
        let long = answer("story", FieldValue::Text("a".repeat(MAX_ANSWERS_BYTES)));
        assert_eq!(with_answers(&[city], &[long]), Err(AnswersFull));
    }

    /// A field takes an answer of its own kind of value alone.
    #[test]
    fn an_answer_fits_its_kind_of_field() {
        let text = FieldValue::Text("x".into());
        assert!(text.fits(&FieldKind::EmailInput));
        assert!(!text.fits(&FieldKind::Checkbox));
        let picked = FieldValue::Selected("DE".into());
        assert!(picked.fits(&FieldKind::Dropdown { options: vec![] }));
        assert!(!picked.fits(&FieldKind::CheckboxGroup {
            options: vec![],
            min_selected: None,
            max_selected: None,
            style: OptionStyle::Rows,
        }));
    }

    /// A submission of more answers than a form has fields does not decode.
    #[test]
    fn a_submission_is_bounded_by_the_fields_a_form_has() {
        let submission = |count| FormSubmission {
            action: "continue".into(),
            values: vec![answer("x", FieldValue::Checked(true)); count],
        };
        let decoded =
            |s: &FormSubmission| crate::decode::<FormSubmission>(&crate::encode(s).unwrap());
        assert!(decoded(&submission(MAX_FORM_FIELDS)).is_ok());
        assert!(decoded(&submission(MAX_FORM_FIELDS + 1)).is_err());
    }
}
