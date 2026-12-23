//! A form's answers, as the page sends them: the key of the action pressed, and
//! each field's answer by its key. They are checked against the form the
//! session awaits, by the rules of `enclavid:host-form`, before the policy sees
//! any of them.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Map, Value};

use engine_types::limits::TEXT_INPUT_MAX_CHARS;

use crate::dto;
use crate::limits::SCREEN_STEP_BYTES;
use session_types::{Answer, CalendarDate, Field, FieldKind, FieldValue, FormSpec, FormSubmission};

/// Why the platform refuses an answer: a fixed set, which the page shows in the
/// applicant's language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fault {
    Required,
    TooShort,
    TooLong,
    BelowMin,
    AboveMax,
    OffStep,
    NotAnEmail,
    NotAPhone,
    NoSuchDay,
    TooEarly,
    TooLate,
    NotAnOption,
    TooFew,
    TooMany,
    /// The whole form's: its answers and those the session keeps are too long
    /// together.
    AnswersTooLong,
}

/// A field's refused answer.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct FieldFault {
    pub key: String,
    pub fault: Fault,
}

/// Why a submission is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not of the form's shape: an action or a field it lacks, an answer of a
    /// type its field does not take. The page's error, not the applicant's.
    Malformed,
    /// Answers the fields refuse, each with why.
    Faults(Vec<FieldFault>),
    /// Answers the fields take, past what the session keeps with those it
    /// has.
    AnswersFull,
}

/// 400 for a malformed submission; 422 with each field's fault for refused
/// answers, or with the form's for answers past what the session keeps — in
/// a screen's step, as long whichever fields failed.
impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Faults {
            faults: Vec<FieldFault>,
            #[serde(skip_serializing_if = "Option::is_none")]
            form: Option<Fault>,
        }

        let faults = match self {
            Refusal::Malformed => return StatusCode::BAD_REQUEST.into_response(),
            Refusal::Faults(faults) => Faults { faults, form: None },
            Refusal::AnswersFull => Faults {
                faults: Vec::new(),
                form: Some(Fault::AnswersTooLong),
            },
        };
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            dto::json_in_step(&faults, SCREEN_STEP_BYTES),
        )
            .into_response()
    }
}

/// How one field's answer fails.
enum Failure {
    Malformed,
    Fault(Fault),
}

/// The submission of `form` by the action `action`, its answers read from
/// `values`, a JSON object of each answer by its field's key: a text, an
/// email or a phone as a string, a number as a number, a day as `YYYY-MM-DD`,
/// a pick as its option's value, a checkbox group's picks as a list of them,
/// a checkbox as a boolean. An empty string, an empty list or a missing key
/// is a field left empty. An action that does not validate takes no answers.
pub fn submission(
    form: &FormSpec,
    action: &str,
    values: Option<&[u8]>,
) -> Result<FormSubmission, Refusal> {
    let pressed = form
        .actions
        .iter()
        .find(|a| a.key == action)
        .ok_or(Refusal::Malformed)?;
    let values: Map<String, Value> = match values {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| Refusal::Malformed)?,
        None => Map::new(),
    };
    if !pressed.validate {
        if !values.is_empty() {
            return Err(Refusal::Malformed);
        }
        return Ok(FormSubmission {
            action: action.to_owned(),
            values: Vec::new(),
        });
    }
    if values
        .keys()
        .any(|key| !form.fields.iter().any(|f| &f.key == key))
    {
        return Err(Refusal::Malformed);
    }
    let mut answers = Vec::new();
    let mut faults = Vec::new();
    for field in &form.fields {
        let fault = match answer(field, values.get(&field.key)) {
            Err(Failure::Malformed) => return Err(Refusal::Malformed),
            Err(Failure::Fault(fault)) => Some(fault),
            Ok(None) => field.required.then_some(Fault::Required),
            Ok(Some(FieldValue::Checked(false))) if field.required => Some(Fault::Required),
            Ok(Some(value)) => {
                answers.push(Answer {
                    key: field.key.clone(),
                    value,
                });
                None
            }
        };
        if let Some(fault) = fault {
            faults.push(FieldFault {
                key: field.key.clone(),
                fault,
            });
        }
    }
    if !faults.is_empty() {
        return Err(Refusal::Faults(faults));
    }
    Ok(FormSubmission {
        action: action.to_owned(),
        values: answers,
    })
}

/// The answer to `field` in `raw`, checked against its rules; none for a field
/// left empty. A checkbox always has one: a missing one is unticked.
fn answer(field: &Field, raw: Option<&Value>) -> Result<Option<FieldValue>, Failure> {
    let fault = |fault| Err(Failure::Fault(fault));
    let value = match (&field.kind, raw) {
        (FieldKind::Checkbox, None | Some(Value::Null)) => {
            return Ok(Some(FieldValue::Checked(false)));
        }
        (FieldKind::Checkbox, Some(Value::Bool(checked))) => {
            return Ok(Some(FieldValue::Checked(*checked)));
        }
        (_, None | Some(Value::Null)) => return Ok(None),
        (_, Some(value)) => value,
    };
    let answer = match &field.kind {
        FieldKind::TextInput {
            min_length,
            max_length,
        }
        | FieldKind::Textarea {
            min_length,
            max_length,
        } => {
            let text = string(value)?;
            if text.is_empty() {
                return Ok(None);
            }
            let chars = text.chars().count();
            if min_length.is_some_and(|min| chars < min as usize) {
                return fault(Fault::TooShort);
            }
            if chars > *max_length as usize {
                return fault(Fault::TooLong);
            }
            FieldValue::Text(text.to_owned())
        }
        FieldKind::EmailInput => {
            let text = string(value)?;
            if text.is_empty() {
                return Ok(None);
            }
            if text.chars().count() > TEXT_INPUT_MAX_CHARS as usize {
                return fault(Fault::TooLong);
            }
            if !is_email(text) {
                return fault(Fault::NotAnEmail);
            }
            FieldValue::Text(text.to_owned())
        }
        FieldKind::PhoneInput { .. } => {
            let text = string(value)?;
            if text.is_empty() {
                return Ok(None);
            }
            if !is_phone(text) {
                return fault(Fault::NotAPhone);
            }
            FieldValue::Text(text.to_owned())
        }
        FieldKind::NumberInput { min, max, step } => {
            let number = value.as_f64().ok_or(Failure::Malformed)?;
            if min.is_some_and(|min| number < min) {
                return fault(Fault::BelowMin);
            }
            if max.is_some_and(|max| number > max) {
                return fault(Fault::AboveMax);
            }
            if step.is_some_and(|step| !on_step(number, min.unwrap_or(0.0), step)) {
                return fault(Fault::OffStep);
            }
            FieldValue::Number(number)
        }
        FieldKind::DatePicker { earliest, latest } => {
            let text = string(value)?;
            if text.is_empty() {
                return Ok(None);
            }
            let date = day(text)?;
            if earliest.is_some_and(|earliest| date < earliest) {
                return fault(Fault::TooEarly);
            }
            if latest.is_some_and(|latest| date > latest) {
                return fault(Fault::TooLate);
            }
            FieldValue::Date(date)
        }
        FieldKind::RadioGroup { options, .. } | FieldKind::Dropdown { options } => {
            let picked = string(value)?;
            if picked.is_empty() {
                return Ok(None);
            }
            if !options.iter().any(|o| o.value == picked) {
                return fault(Fault::NotAnOption);
            }
            FieldValue::Selected(picked.to_owned())
        }
        FieldKind::CheckboxGroup {
            options,
            min_selected,
            max_selected,
            ..
        } => {
            let Value::Array(items) = value else {
                return Err(Failure::Malformed);
            };
            if items.is_empty() {
                return Ok(None);
            }
            // Each pick is an option, and once: the loop ends by the pick past
            // the options, however long the array is.
            let mut picked: Vec<&str> = Vec::with_capacity(options.len());
            for item in items {
                let item = string(item)?;
                if !options.iter().any(|o| o.value == item) {
                    return fault(Fault::NotAnOption);
                }
                if picked.contains(&item) {
                    return Err(Failure::Malformed);
                }
                picked.push(item);
            }
            if min_selected.is_some_and(|min| picked.len() < min as usize) {
                return fault(Fault::TooFew);
            }
            if max_selected.is_some_and(|max| picked.len() > max as usize) {
                return fault(Fault::TooMany);
            }
            // In the options' order, whatever the page sent them in.
            FieldValue::SelectedList(
                options
                    .iter()
                    .filter(|o| picked.contains(&o.value.as_str()))
                    .map(|o| o.value.clone())
                    .collect(),
            )
        }
        FieldKind::Checkbox => return Err(Failure::Malformed),
    };
    Ok(Some(answer))
}

/// The string `value` holds.
fn string(value: &Value) -> Result<&str, Failure> {
    value.as_str().ok_or(Failure::Malformed)
}

/// The day `text` names as `YYYY-MM-DD`, as an HTML date input writes it.
fn day(text: &str) -> Result<CalendarDate, Failure> {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if !shaped {
        return Err(Failure::Malformed);
    }
    let date = CalendarDate {
        year: digits(&text[0..4])?,
        month: digits(&text[5..7])?,
        day: digits(&text[8..10])?,
    };
    if !date.exists() {
        return Err(Failure::Fault(Fault::NoSuchDay));
    }
    Ok(date)
}

/// The number written in `digits`.
fn digits<T: std::str::FromStr>(digits: &str) -> Result<T, Failure> {
    digits.parse().map_err(|_| Failure::Malformed)
}

/// Whether `number` lies a whole number of `step`s from `base`, within a
/// billionth of a step.
fn on_step(number: f64, base: f64, step: f64) -> bool {
    let steps = (number - base) / step;
    (steps - steps.round()).abs() <= 1e-9
}

/// Whether `text` is a valid email address as the HTML standard defines it:
/// a local part of letters, digits and `.!#$%&'*+/=?^_`{|}~-`, then `@` and a
/// domain of labels of letters, digits and inner hyphens, at most 63 each,
/// joined by dots.
fn is_email(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(c));
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    local_ok && domain.split('.').all(label_ok)
}

/// Whether `text` is a phone number in E.164: `+` and 8 to 15 digits.
fn is_phone(text: &str) -> bool {
    text.strip_prefix('+').is_some_and(|digits| {
        (8..=15).contains(&digits.len())
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !digits.starts_with('0')
    })
}

#[cfg(test)]
mod tests {
    use session_types::{ActionStyle, FormAction, Localized, OptionItem, OptionStyle};

    use super::*;

    fn field(key: &str, required: bool, kind: FieldKind) -> Field {
        Field {
            key: key.into(),
            required,
            kind,
            ..Default::default()
        }
    }

    fn action(key: &str, validate: bool) -> FormAction {
        FormAction {
            key: key.into(),
            label: Localized::default(),
            icon: None,
            validate,
            submit: validate,
            style: ActionStyle::Primary,
        }
    }

    fn options(values: &[&str]) -> Vec<OptionItem> {
        values
            .iter()
            .map(|value| OptionItem {
                value: (*value).into(),
                ..Default::default()
            })
            .collect()
    }

    /// A form of one field of each kind, sent by `continue` or by `decline`,
    /// which does not validate.
    fn form() -> FormSpec {
        FormSpec {
            fields: vec![
                field(
                    "name",
                    true,
                    FieldKind::TextInput {
                        min_length: Some(2),
                        max_length: 5,
                    },
                ),
                field("email", false, FieldKind::EmailInput),
                field(
                    "phone",
                    false,
                    FieldKind::PhoneInput {
                        default_country_code: Some(49),
                    },
                ),
                field(
                    "age",
                    false,
                    FieldKind::NumberInput {
                        min: Some(18.0),
                        max: Some(120.0),
                        step: Some(1.0),
                    },
                ),
                field(
                    "birthday",
                    false,
                    FieldKind::DatePicker {
                        earliest: Some(CalendarDate {
                            year: 1900,
                            month: 1,
                            day: 1,
                        }),
                        latest: Some(CalendarDate {
                            year: 2008,
                            month: 12,
                            day: 9,
                        }),
                    },
                ),
                field(
                    "document",
                    false,
                    FieldKind::RadioGroup {
                        options: options(&["passport", "id-card"]),
                        style: OptionStyle::Cards,
                    },
                ),
                field(
                    "languages",
                    false,
                    FieldKind::CheckboxGroup {
                        options: options(&["en", "de", "fr"]),
                        min_selected: Some(1),
                        max_selected: Some(2),
                        style: OptionStyle::Rows,
                    },
                ),
                field("terms", true, FieldKind::Checkbox),
            ],
            actions: vec![action("continue", true), action("decline", false)],
            ..Default::default()
        }
    }

    fn sent(json: &str) -> Result<FormSubmission, Refusal> {
        submission(&form(), "continue", Some(json.as_bytes()))
    }

    fn faults(refusal: Result<FormSubmission, Refusal>) -> Vec<(String, Fault)> {
        match refusal {
            Err(Refusal::Faults(faults)) => faults.into_iter().map(|f| (f.key, f.fault)).collect(),
            other => panic!("not refused by its fields: {other:?}"),
        }
    }

    /// Answers of every kind are taken in the form's order, a checkbox group's
    /// picks in its options' order, and empty fields give none.
    #[test]
    fn answers_are_taken_in_the_forms_order() {
        let submission = sent(
            r#"{"terms": true, "languages": ["fr", "en"], "document": "id-card",
                "birthday": "1990-02-28", "age": 34, "phone": "+4915112345678",
                "email": "", "name": "Ann"}"#,
        )
        .unwrap();
        assert_eq!(submission.action, "continue");
        let values: Vec<_> = submission
            .values
            .into_iter()
            .map(|a| (a.key, a.value))
            .collect();
        assert_eq!(
            values,
            [
                ("name".to_string(), FieldValue::Text("Ann".into())),
                ("phone".into(), FieldValue::Text("+4915112345678".into())),
                ("age".into(), FieldValue::Number(34.0)),
                (
                    "birthday".into(),
                    FieldValue::Date(CalendarDate {
                        year: 1990,
                        month: 2,
                        day: 28
                    })
                ),
                ("document".into(), FieldValue::Selected("id-card".into())),
                (
                    "languages".into(),
                    FieldValue::SelectedList(vec!["en".into(), "fr".into()])
                ),
                ("terms".into(), FieldValue::Checked(true)),
            ]
        );
    }

    /// Each rule refuses its answer with its own fault, and a required field
    /// left empty, or a required checkbox left unticked, is required.
    #[test]
    fn each_rule_refuses_with_its_fault() {
        let cases: [(&str, &str, Fault); 14] = [
            ("name", r#""A""#, Fault::TooShort),
            ("name", r#""Annabel""#, Fault::TooLong),
            ("email", r#""ann@""#, Fault::NotAnEmail),
            ("phone", r#""+49 151""#, Fault::NotAPhone),
            ("phone", r#""4915112345678""#, Fault::NotAPhone),
            ("age", "17", Fault::BelowMin),
            ("age", "121", Fault::AboveMax),
            ("age", "30.5", Fault::OffStep),
            ("birthday", r#""2023-02-29""#, Fault::NoSuchDay),
            ("birthday", r#""1899-12-31""#, Fault::TooEarly),
            ("birthday", r#""2010-01-01""#, Fault::TooLate),
            ("document", r#""visa""#, Fault::NotAnOption),
            ("languages", r#"["en", "de", "fr"]"#, Fault::TooMany),
            ("languages", r#"["es"]"#, Fault::NotAnOption),
        ];
        for (key, value, fault) in cases {
            let json = format!(r#"{{"name": "Ann", "terms": true, "{key}": {value}}}"#);
            assert_eq!(
                faults(sent(&json)),
                [(key.to_string(), fault)],
                "{key}: {value}"
            );
        }
        assert_eq!(
            faults(sent(r#"{"name": "", "terms": false}"#)),
            [
                ("name".to_string(), Fault::Required),
                ("terms".to_string(), Fault::Required)
            ]
        );
    }

    /// A checkbox group's array, however long, is refused at its first pick
    /// that is no option, or that is given again.
    #[test]
    fn a_long_array_of_picks_stops_at_its_first_bad_one() {
        let picks = |picks: Vec<String>| {
            format!(
                r#"{{"name": "Ann", "terms": true, "languages": [{}]}}"#,
                picks.join(",")
            )
        };
        let strangers = (0..20_000).map(|i| format!(r#""x{i}""#)).collect();
        assert_eq!(
            faults(sent(&picks(strangers))),
            [("languages".to_string(), Fault::NotAnOption)]
        );
        let repeats = vec![r#""en""#.to_string(); 20_000];
        assert_eq!(sent(&picks(repeats)), Err(Refusal::Malformed));
    }

    /// What is not of the form's shape is malformed: an action or a field it
    /// lacks, an answer of the wrong type, a day not written as one, a pick
    /// given twice, answers to an action that does not validate.
    #[test]
    fn what_is_not_of_the_forms_shape_is_malformed() {
        for json in [
            r#"{"name": "Ann", "terms": true, "nickname": "A"}"#,
            r#"{"name": 7, "terms": true}"#,
            r#"{"name": "Ann", "terms": "yes"}"#,
            r#"{"name": "Ann", "terms": true, "age": "34"}"#,
            r#"{"name": "Ann", "terms": true, "birthday": "28.02.1990"}"#,
            r#"{"name": "Ann", "terms": true, "languages": ["en", "en"]}"#,
            r#"["name"]"#,
        ] {
            assert_eq!(sent(json), Err(Refusal::Malformed), "{json}");
        }
        assert_eq!(
            submission(&form(), "send", Some(b"{}")),
            Err(Refusal::Malformed)
        );
        assert_eq!(
            submission(&form(), "decline", Some(br#"{"name": "Ann"}"#)),
            Err(Refusal::Malformed)
        );
        assert_eq!(
            submission(&form(), "decline", None),
            Ok(FormSubmission {
                action: "decline".into(),
                values: Vec::new(),
            })
        );
    }

    /// Emails as HTML takes them, phones in E.164.
    #[test]
    fn emails_and_phones_are_of_their_shapes() {
        for good in ["ann@example.com", "a.b+c@x-y.example", "ann@localhost"] {
            assert!(is_email(good), "{good}");
        }
        for bad in [
            "ann",
            "@example.com",
            "ann@",
            "ann@-x.com",
            "ann@x..com",
            "a n@x.com",
        ] {
            assert!(!is_email(bad), "{bad}");
        }
        assert!(is_phone("+12025550123"));
        assert!(!is_phone("+1234567"));
        assert!(!is_phone("+1234567890123456"));
        assert!(!is_phone("+01512345678"));
    }
}
