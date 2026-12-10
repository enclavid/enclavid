//! The host-owned `enclavid:host-form` resource, a form's `field`, made by the
//! `create` of its kind's interface, and the form's own `create`, which makes
//! a prompt of its fields.
//!
//! Every one of them takes the token the policy's `init` is handed, and traps
//! once `init` has returned, so what a form asks cannot depend on the
//! applicant. Each traps on what the page could not show: a key or an
//! option's value given twice, or not in its shape, no options or no actions,
//! rules that contradict — and on more than the round, the form or the field
//! may hold.

use wasmtime::component::Resource;

use session_types::{
    ActionStyle, Autocomplete, Field, FieldKind, FormAction, FormSpec, OptionItem, OptionStyle,
    Prompt, Screen,
};

use crate::enclavid::host_form::{
    checkbox, checkbox_group, date_picker, dropdown, email_input, form as wit_form, number_input,
    phone_input, radio_group, text_input, textarea,
};
use crate::enclavid::host_prompt::prompt as wit_prompt;
use crate::limits::{
    MAX_FIELD_OPTIONS, MAX_FORM_ACTIONS, MAX_FORM_FIELDS, MAX_FORM_KEY_BYTES, MAX_ROUND_FIELDS,
    TEXT_INPUT_MAX_CHARS, TEXTAREA_MAX_CHARS,
};
use crate::prompt::{OnInitTokenRep, PromptRep, date_to_domain};
use crate::runner::convert;
use crate::state::HostState;

/// Backing rep for a `field` handle: the field, resolved.
pub struct FieldRep(pub Field);

impl HostState {
    /// Push a field `init` made of `base` and `kind` with `token`, the round's
    /// fields counted: the one past [`MAX_ROUND_FIELDS`] traps.
    fn made_field(
        &mut self,
        token: &Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        kind: FieldKind,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        self.check_token(token, "a form's field")?;
        if self.fields_made == MAX_ROUND_FIELDS {
            return Err(wasmtime::Error::msg(format!(
                "`init` makes at most {MAX_ROUND_FIELDS} fields a round"
            )));
        }
        check_key(&base.key, "a field's key")?;
        let field = Field {
            label: convert::localized(&self.table, &base.label)?,
            description: convert::localized_opt(&self.table, &base.description)?,
            placeholder: convert::localized_opt(&self.table, &base.placeholder)?,
            key: base.key,
            required: base.required,
            autocomplete: base.autocomplete.map(autocomplete_to_domain),
            kind,
            error: None,
            value: None,
        };
        self.fields_made += 1;
        Ok(self.table.push(FieldRep(field))?)
    }

    /// The options of a field, resolved: one at least, each value in its shape
    /// and once.
    fn options(&self, options: &[wit_form::OptionItem]) -> wasmtime::Result<Vec<OptionItem>> {
        if options.is_empty() || options.len() > MAX_FIELD_OPTIONS {
            return Err(wasmtime::Error::msg(format!(
                "a field has {} options, outside 1..={MAX_FIELD_OPTIONS}",
                options.len()
            )));
        }
        let mut resolved: Vec<OptionItem> = Vec::with_capacity(options.len());
        for option in options {
            check_option_value(&option.value)?;
            if resolved.iter().any(|o| o.value == option.value) {
                return Err(wasmtime::Error::msg(format!(
                    "a field gives the option `{}` twice",
                    option.value
                )));
            }
            resolved.push(OptionItem {
                value: option.value.clone(),
                label: convert::localized(&self.table, &option.label)?,
                icon: option
                    .icon
                    .as_ref()
                    .map(|icon| convert::icon_name(&self.table, icon))
                    .transpose()?,
            });
        }
        Ok(resolved)
    }
}

impl wit_form::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        spec: wit_form::FormSpec,
        navigation: Option<wit_prompt::Navigation>,
    ) -> wasmtime::Result<Resource<PromptRep>> {
        self.check_token(&token, "a form's prompt")?;
        if spec.fields.len() > MAX_FORM_FIELDS {
            return Err(wasmtime::Error::msg(format!(
                "a form has at most {MAX_FORM_FIELDS} fields"
            )));
        }
        if spec.actions.is_empty() || spec.actions.len() > MAX_FORM_ACTIONS {
            return Err(wasmtime::Error::msg(format!(
                "a form has {} actions, outside 1..={MAX_FORM_ACTIONS}",
                spec.actions.len()
            )));
        }
        let mut fields: Vec<Field> = Vec::with_capacity(spec.fields.len());
        for field in &spec.fields {
            let field = self.table.get(field)?.0.clone();
            if fields.iter().any(|f| f.key == field.key) {
                return Err(wasmtime::Error::msg(format!(
                    "a form has two fields of the key `{}`",
                    field.key
                )));
            }
            fields.push(field);
        }
        let mut actions: Vec<FormAction> = Vec::with_capacity(spec.actions.len());
        for action in &spec.actions {
            check_key(&action.key, "an action's key")?;
            if actions.iter().any(|a| a.key == action.key) {
                return Err(wasmtime::Error::msg(format!(
                    "a form has two actions of the key `{}`",
                    action.key
                )));
            }
            actions.push(FormAction {
                key: action.key.clone(),
                label: convert::localized(&self.table, &action.label)?,
                icon: action
                    .icon
                    .as_ref()
                    .map(|icon| convert::icon_name(&self.table, icon))
                    .transpose()?,
                validate: action.behavior.contains(wit_form::ActionBehavior::VALIDATE),
                submit: action.behavior.contains(wit_form::ActionBehavior::SUBMIT),
                style: action_style_to_domain(action.style),
            });
        }
        let screen = Screen {
            prompt: Prompt::Form(FormSpec {
                title: convert::localized(&self.table, &spec.title)?,
                description: convert::localized_opt(&self.table, &spec.description)?,
                fields,
                actions,
            }),
            navigation: convert::navigation_to_domain(&navigation, &self.table)?,
        };
        self.made_prompt(screen)
    }
}

impl wit_form::HostField for HostState {
    async fn drop(&mut self, rep: Resource<FieldRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl text_input::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        rules: text_input::Rules,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let (min_length, max_length) =
            lengths(rules.min_length, rules.max_length, TEXT_INPUT_MAX_CHARS)?;
        self.made_field(
            &token,
            base,
            FieldKind::TextInput {
                min_length,
                max_length,
            },
        )
    }
}

impl textarea::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        rules: textarea::Rules,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let (min_length, max_length) =
            lengths(rules.min_length, rules.max_length, TEXTAREA_MAX_CHARS)?;
        self.made_field(
            &token,
            base,
            FieldKind::Textarea {
                min_length,
                max_length,
            },
        )
    }
}

impl email_input::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        self.made_field(&token, base, FieldKind::EmailInput)
    }
}

impl phone_input::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        default_country_code: Option<u16>,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        if default_country_code.is_some_and(|code| !(1..=999).contains(&code)) {
            return Err(wasmtime::Error::msg(
                "a phone input's default country code is not 1 to 999",
            ));
        }
        self.made_field(
            &token,
            base,
            FieldKind::PhoneInput {
                default_country_code,
            },
        )
    }
}

impl number_input::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        rules: number_input::Rules,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let finite = |n: Option<f64>| n.is_none_or(f64::is_finite);
        if !finite(rules.min) || !finite(rules.max) || !finite(rules.step) {
            return Err(wasmtime::Error::msg(
                "a number input's rules hold a number that is not finite",
            ));
        }
        if let (Some(min), Some(max)) = (rules.min, rules.max)
            && min > max
        {
            return Err(wasmtime::Error::msg(
                "a number input's minimum is above its maximum",
            ));
        }
        if rules.step.is_some_and(|step| step <= 0.0) {
            return Err(wasmtime::Error::msg(
                "a number input's step is not above zero",
            ));
        }
        self.made_field(
            &token,
            base,
            FieldKind::NumberInput {
                min: rules.min,
                max: rules.max,
                step: rules.step,
            },
        )
    }
}

impl date_picker::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        rules: date_picker::Rules,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let earliest = rules.earliest.map(date_to_domain).transpose()?;
        let latest = rules.latest.map(date_to_domain).transpose()?;
        if let (Some(earliest), Some(latest)) = (earliest, latest)
            && earliest > latest
        {
            return Err(wasmtime::Error::msg(
                "a date picker's earliest day is after its latest",
            ));
        }
        self.made_field(&token, base, FieldKind::DatePicker { earliest, latest })
    }
}

impl checkbox::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        self.made_field(&token, base, FieldKind::Checkbox)
    }
}

impl radio_group::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        options: Vec<wit_form::OptionItem>,
        style: wit_form::OptionStyle,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let options = self.options(&options)?;
        self.made_field(
            &token,
            base,
            FieldKind::RadioGroup {
                options,
                style: option_style_to_domain(style),
            },
        )
    }
}

impl checkbox_group::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        options: Vec<wit_form::OptionItem>,
        rules: checkbox_group::Rules,
        style: wit_form::OptionStyle,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let options = self.options(&options)?;
        if let (Some(min), Some(max)) = (rules.min_selected, rules.max_selected)
            && min > max
        {
            return Err(wasmtime::Error::msg(
                "a checkbox group's fewest picked is above its most",
            ));
        }
        if rules
            .min_selected
            .is_some_and(|min| min as usize > options.len())
        {
            return Err(wasmtime::Error::msg(
                "a checkbox group asks more picked than it has options",
            ));
        }
        self.made_field(
            &token,
            base,
            FieldKind::CheckboxGroup {
                options,
                min_selected: rules.min_selected,
                max_selected: rules.max_selected,
                style: option_style_to_domain(style),
            },
        )
    }
}

impl dropdown::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        base: wit_form::FieldBase,
        options: Vec<wit_form::OptionItem>,
    ) -> wasmtime::Result<Resource<FieldRep>> {
        let options = self.options(&options)?;
        self.made_field(&token, base, FieldKind::Dropdown { options })
    }
}

/// A text's bounds: the fewest characters, and the most, at most `ceiling`
/// and `ceiling` where none is given.
fn lengths(
    min: Option<u32>,
    max: Option<u32>,
    ceiling: u32,
) -> wasmtime::Result<(Option<u32>, u32)> {
    let max = max.unwrap_or(ceiling);
    if max == 0 || max > ceiling {
        return Err(wasmtime::Error::msg(format!(
            "a text's most characters, {max}, is outside 1..={ceiling}"
        )));
    }
    if min.is_some_and(|min| min > max) {
        return Err(wasmtime::Error::msg(
            "a text's fewest characters are above its most",
        ));
    }
    Ok((min, max))
}

/// Trap unless `key` is kebab-case: words of small letters and digits, the
/// first starting with a letter, joined by hyphens.
fn check_key(key: &str, what: &str) -> wasmtime::Result<()> {
    let shaped = key.len() <= MAX_FORM_KEY_BYTES
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key.split('-').all(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
    if !shaped {
        return Err(wasmtime::Error::msg(format!(
            "{what} `{key}` is not kebab-case of at most {MAX_FORM_KEY_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Trap unless `value` is words of letters and digits, each all small or all
/// capitals, joined by hyphens.
fn check_option_value(value: &str) -> wasmtime::Result<()> {
    let shaped = value.len() <= MAX_FORM_KEY_BYTES
        && value.split('-').all(|word| {
            !word.is_empty()
                && (word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    || word
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
        });
    if !shaped {
        return Err(wasmtime::Error::msg(format!(
            "an option's value `{value}` is not words of small or capital letters and digits"
        )));
    }
    Ok(())
}

fn option_style_to_domain(style: wit_form::OptionStyle) -> OptionStyle {
    match style {
        wit_form::OptionStyle::Rows => OptionStyle::Rows,
        wit_form::OptionStyle::Cards => OptionStyle::Cards,
    }
}

fn action_style_to_domain(style: wit_form::ActionStyle) -> ActionStyle {
    match style {
        wit_form::ActionStyle::Primary => ActionStyle::Primary,
        wit_form::ActionStyle::Secondary => ActionStyle::Secondary,
        wit_form::ActionStyle::Tertiary => ActionStyle::Tertiary,
    }
}

fn autocomplete_to_domain(autocomplete: wit_form::Autocomplete) -> Autocomplete {
    use wit_form::Autocomplete as W;
    match autocomplete {
        W::Name => Autocomplete::Name,
        W::GivenName => Autocomplete::GivenName,
        W::AdditionalName => Autocomplete::AdditionalName,
        W::FamilyName => Autocomplete::FamilyName,
        W::HonorificPrefix => Autocomplete::HonorificPrefix,
        W::HonorificSuffix => Autocomplete::HonorificSuffix,
        W::Bday => Autocomplete::Bday,
        W::Sex => Autocomplete::Sex,
        W::Organization => Autocomplete::Organization,
        W::OrganizationTitle => Autocomplete::OrganizationTitle,
        W::StreetAddress => Autocomplete::StreetAddress,
        W::AddressLine1 => Autocomplete::AddressLine1,
        W::AddressLine2 => Autocomplete::AddressLine2,
        W::AddressLine3 => Autocomplete::AddressLine3,
        W::AddressLevel1 => Autocomplete::AddressLevel1,
        W::AddressLevel2 => Autocomplete::AddressLevel2,
        W::AddressLevel3 => Autocomplete::AddressLevel3,
        W::AddressLevel4 => Autocomplete::AddressLevel4,
        W::PostalCode => Autocomplete::PostalCode,
        W::Country => Autocomplete::Country,
        W::CountryName => Autocomplete::CountryName,
        W::Email => Autocomplete::Email,
        W::Tel => Autocomplete::Tel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompt::testing::{action, base, form, host, lend, text, token};
    use crate::state::Phase;

    /// A form traps on what the page could not show: one key for two of its
    /// fields or of its actions, and no action at all.
    #[tokio::test]
    async fn a_form_has_its_keys_once_and_an_action() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let terms_base = base(&mut host, "terms");
        let terms = checkbox::Host::create(&mut host, lend(&token), terms_base)
            .await
            .unwrap();
        assert!(
            form(&mut host, &token, vec![lend(&terms), lend(&terms)])
                .await
                .is_err()
        );
        let title = text(&mut host, "Details");
        for actions in [
            vec![action(&mut host, "go"), action(&mut host, "go")],
            Vec::new(),
        ] {
            let spec = wit_form::FormSpec {
                title: lend(&title),
                description: None,
                fields: Vec::new(),
                actions,
            };
            assert!(
                wit_form::Host::create(&mut host, lend(&token), spec, None)
                    .await
                    .is_err()
            );
        }
        assert!(form(&mut host, &token, vec![lend(&terms)]).await.is_ok());
    }

    /// A phone input starts with a country calling code of 1 to 999, or with
    /// none; another traps.
    #[tokio::test]
    async fn a_phone_inputs_default_country_code_is_1_to_999() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        for code in [None, Some(1), Some(49), Some(999)] {
            let field_base = base(&mut host, "phone");
            let field = phone_input::Host::create(&mut host, lend(&token), field_base, code)
                .await
                .unwrap();
            assert_eq!(
                host.table.get(&field).unwrap().0.kind,
                FieldKind::PhoneInput {
                    default_country_code: code
                }
            );
        }
        for code in [0, 1000] {
            let field_base = base(&mut host, "phone");
            assert!(
                phone_input::Host::create(&mut host, lend(&token), field_base, Some(code))
                    .await
                    .is_err(),
                "{code}"
            );
        }
    }

    /// What pressing an action does besides sending the form reaches the page
    /// as the policy gave it.
    #[tokio::test]
    async fn an_actions_behavior_is_kept() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let title = text(&mut host, "Details");
        let mut skip = action(&mut host, "skip");
        skip.behavior = wit_form::ActionBehavior::empty();
        let spec = wit_form::FormSpec {
            title: lend(&title),
            description: None,
            fields: Vec::new(),
            actions: vec![action(&mut host, "continue"), skip],
        };
        let prompt = wit_form::Host::create(&mut host, lend(&token), spec, None)
            .await
            .unwrap();
        let Prompt::Form(form) = &host.table.get(&prompt).unwrap().screen.prompt else {
            panic!("not a form");
        };
        let behaviors: Vec<_> = form
            .actions
            .iter()
            .map(|a| (a.validate, a.submit))
            .collect();
        assert_eq!(behaviors, [(true, true), (false, false)]);
    }

    /// A field's options are given once each, one at least.
    #[tokio::test]
    async fn options_are_given_once_each() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let option = |host: &mut HostState, value: &str| wit_form::OptionItem {
            label: text(host, value),
            value: value.into(),
            icon: None,
        };
        let twice = vec![option(&mut host, "passport"), option(&mut host, "passport")];
        let document = base(&mut host, "document");
        let style = wit_form::OptionStyle::Rows;
        assert!(
            radio_group::Host::create(&mut host, lend(&token), document, twice, style)
                .await
                .is_err()
        );
        let document = base(&mut host, "document");
        assert!(
            dropdown::Host::create(&mut host, lend(&token), document, Vec::new())
                .await
                .is_err()
        );
        let once = vec![option(&mut host, "passport"), option(&mut host, "id-card")];
        let document = base(&mut host, "document");
        let style = wit_form::OptionStyle::Cards;
        assert!(
            radio_group::Host::create(&mut host, lend(&token), document, once, style)
                .await
                .is_ok()
        );
    }

    /// A date picker's days exist, its earliest not after its latest.
    #[tokio::test]
    async fn a_date_pickers_days_exist_in_order() {
        let day = |year, month, day| wit_prompt::CalendarDate { year, month, day };
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        for (earliest, latest) in [
            (Some(day(2023, 2, 29)), None),
            (Some(day(2024, 1, 2)), Some(day(2024, 1, 1))),
        ] {
            let birthday = base(&mut host, "birthday");
            let rules = date_picker::Rules { earliest, latest };
            assert!(
                date_picker::Host::create(&mut host, lend(&token), birthday, rules)
                    .await
                    .is_err()
            );
        }
        let birthday = base(&mut host, "birthday");
        let rules = date_picker::Rules {
            earliest: Some(day(1900, 1, 1)),
            latest: Some(day(2008, 12, 8)),
        };
        assert!(
            date_picker::Host::create(&mut host, lend(&token), birthday, rules)
                .await
                .is_ok()
        );
    }

    /// A number input's bounds are finite and in order, its step above zero.
    #[tokio::test]
    async fn a_number_inputs_rules_agree() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        for (min, max, step) in [
            (None, None, Some(0.0)),
            (Some(2.0), Some(1.0), None),
            (Some(f64::NAN), None, None),
            (None, Some(f64::INFINITY), None),
        ] {
            let age = base(&mut host, "age");
            let rules = number_input::Rules { min, max, step };
            assert!(
                number_input::Host::create(&mut host, lend(&token), age, rules)
                    .await
                    .is_err(),
                "{min:?} {max:?} {step:?}"
            );
        }
        let age = base(&mut host, "age");
        let rules = number_input::Rules {
            min: Some(18.0),
            max: None,
            step: Some(1.0),
        };
        assert!(
            number_input::Host::create(&mut host, lend(&token), age, rules)
                .await
                .is_ok()
        );
    }

    /// A key is kebab-case: small letters and digits, a letter first, words
    /// joined by single hyphens.
    #[test]
    fn a_key_is_kebab_case() {
        for key in ["city", "postal-code", "line-2", "a1"] {
            assert!(check_key(key, "a key").is_ok(), "{key}");
        }
        for key in [
            "",
            "City",
            "2nd",
            "postal--code",
            "-city",
            "city-",
            "post_code",
        ] {
            assert!(check_key(key, "a key").is_err(), "{key}");
        }
        assert!(check_key(&"a".repeat(MAX_FORM_KEY_BYTES + 1), "a key").is_err());
    }

    /// An option's value is words each all small or all capitals.
    #[test]
    fn an_option_value_is_small_or_capital_words() {
        for value in ["id-card", "DE", "US-CA", "x1", "2"] {
            assert!(check_option_value(value).is_ok(), "{value}");
        }
        for value in ["", "Id-card", "De", "a--b", "a b"] {
            assert!(check_option_value(value).is_err(), "{value}");
        }
    }

    /// A text's most characters default to its ceiling, which it may not
    /// pass, and its fewest may not be above its most.
    #[test]
    fn a_texts_lengths_are_held_to_its_ceiling() {
        assert_eq!(lengths(None, None, 256).unwrap(), (None, 256));
        assert_eq!(lengths(Some(5), Some(10), 256).unwrap(), (Some(5), 10));
        assert!(lengths(None, Some(257), 256).is_err());
        assert!(lengths(None, Some(0), 256).is_err());
        assert!(lengths(Some(11), Some(10), 256).is_err());
    }
}
