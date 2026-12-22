//! The host-owned `enclavid:host-prompt` resources — the `on-init-token`
//! `init` is handed, a `prompt`, and a form's `field-error` and `field-value`
//! — and the capture's `create`, which makes a prompt.
//!
//! A prompt is made only with the token, while the policy's `init` runs,
//! before anything of the session reaches it, and at most
//! [`MAX_ROUND_PROMPTS`] a round: `handle` can only pick one. Its rep holds
//! what it shows resolved, so rendering it reads no handle again. A form's
//! errors are made with the token too, each for one form, at most
//! [`MAX_FORM_FIELD_ERRORS`] for it: `with-errors` shows those `handle` picks.
//! `with-values` fills a form in, in `handle`, with answers the applicant
//! gave: each a `field-value` minted from the event, or found by its hash
//! among the answers the session keeps.

use wasmtime::component::Resource;

use session_types::{Answer, CalendarDate, FieldValue, Localized, Prompt, Screen};

use crate::embedded::LocalizedRef;
use crate::enclavid::host_capture::capture as wit_capture;
use crate::enclavid::host_prompt::prompt as wit_prompt;
use crate::limits::{MAX_FORM_FIELD_ERRORS, MAX_ROUND_FIELD_ERRORS, MAX_ROUND_PROMPTS};
use crate::runner::convert;
use crate::state::{HostState, Phase};

/// Backing rep for the `on-init-token` handle `init` is handed, one a round.
pub struct OnInitTokenRep;

/// Backing rep for a `prompt` handle: what the page shows, resolved, and the
/// number `init` made it under, which the prompts `with-errors` and
/// `with-values` make of it keep.
pub struct PromptRep {
    pub screen: Screen,
    pub id: usize,
}

/// Backing rep for a `field-value` handle: the answer, by its field's key.
pub struct FieldValueRep(pub Answer);

/// Backing rep for a `field-error` handle: the number of the form it is made
/// for, the key of the field it goes under, and the error, resolved.
pub struct FieldErrorRep {
    pub form: usize,
    pub key: String,
    pub text: Localized,
}

impl HostState {
    /// Trap unless `init` is still running: the token it was handed is spent
    /// when it returns, whoever kept the handle.
    pub(crate) fn check_token(
        &self,
        token: &Resource<OnInitTokenRep>,
        what: &str,
    ) -> wasmtime::Result<()> {
        self.table.get(token)?;
        if self.phase != Phase::Init {
            return Err(wasmtime::Error::msg(format!(
                "{what}: the token `init` was handed is spent once it returns"
            )));
        }
        Ok(())
    }

    /// Push a prompt `init` made, the round's prompts counted and numbered:
    /// the one past [`MAX_ROUND_PROMPTS`] traps.
    pub(crate) fn made_prompt(&mut self, screen: Screen) -> wasmtime::Result<Resource<PromptRep>> {
        if self.prompts_made == MAX_ROUND_PROMPTS {
            return Err(wasmtime::Error::msg(format!(
                "`init` makes at most {MAX_ROUND_PROMPTS} prompts a round"
            )));
        }
        let id = self.prompts_made;
        self.prompts_made += 1;
        self.field_errors_by_prompt.push(0);
        Ok(self.table.push(PromptRep { screen, id })?)
    }
}

impl wit_capture::Host for HostState {
    async fn create(
        &mut self,
        token: Resource<OnInitTokenRep>,
        spec: wit_capture::MediaSpec,
        navigation: Option<wit_prompt::Navigation>,
    ) -> wasmtime::Result<Resource<PromptRep>> {
        self.check_token(&token, "a capture's prompt")?;
        let screen = Screen {
            prompt: Prompt::Media(convert::media_spec_to_domain(spec, &self.table)?),
            navigation: convert::navigation_to_domain(&navigation, &self.table)?,
        };
        self.made_prompt(screen)
    }
}

impl wit_prompt::Host for HostState {}

impl wit_prompt::HostOnInitToken for HostState {
    async fn drop(&mut self, rep: Resource<OnInitTokenRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_prompt::HostFieldError for HostState {
    async fn new(
        &mut self,
        token: Resource<OnInitTokenRep>,
        form: Resource<PromptRep>,
        key: String,
        text: Resource<LocalizedRef>,
    ) -> wasmtime::Result<Resource<FieldErrorRep>> {
        self.check_token(&token, "a field error")?;
        if self.field_errors_made == MAX_ROUND_FIELD_ERRORS {
            return Err(wasmtime::Error::msg(format!(
                "`init` makes at most {MAX_ROUND_FIELD_ERRORS} field errors a round"
            )));
        }
        let PromptRep { screen, id } = self.table.get(&form)?;
        let Prompt::Form(spec) = &screen.prompt else {
            return Err(wasmtime::Error::msg("a field error is for a form's prompt"));
        };
        if !spec.fields.iter().any(|field| field.key == key) {
            return Err(wasmtime::Error::msg(format!(
                "a field error for `{key}`, which its form lacks"
            )));
        }
        let id = *id;
        if self.field_errors_by_prompt[id] == MAX_FORM_FIELD_ERRORS {
            return Err(wasmtime::Error::msg(format!(
                "`init` makes at most {MAX_FORM_FIELD_ERRORS} field errors for a form"
            )));
        }
        let text = convert::localized(&self.table, &text)?;
        self.field_errors_made += 1;
        self.field_errors_by_prompt[id] += 1;
        Ok(self.table.push(FieldErrorRep {
            form: id,
            key,
            text,
        })?)
    }

    async fn drop(&mut self, rep: Resource<FieldErrorRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_prompt::HostPrompt for HostState {
    async fn with_errors(
        &mut self,
        prompt: Resource<PromptRep>,
        errors: Vec<Resource<FieldErrorRep>>,
    ) -> wasmtime::Result<Resource<PromptRep>> {
        let PromptRep { screen, id } = self.table.get(&prompt)?;
        let (mut screen, id) = (screen.clone(), *id);
        let Prompt::Form(form) = &mut screen.prompt else {
            return Err(wasmtime::Error::msg("`with-errors` is for a form's prompt"));
        };
        for field in &mut form.fields {
            field.error = None;
        }
        for error in &errors {
            let FieldErrorRep {
                form: made_for,
                key,
                text,
            } = self.table.get(error)?;
            if *made_for != id {
                return Err(wasmtime::Error::msg(format!(
                    "`with-errors` gives an error under `{key}` made for another form"
                )));
            }
            let Some(field) = form.fields.iter_mut().find(|f| &f.key == key) else {
                return Err(wasmtime::Error::msg(format!(
                    "`with-errors` gives an error for `{key}`, which the form lacks"
                )));
            };
            if field.error.is_some() {
                return Err(wasmtime::Error::msg(format!(
                    "`with-errors` gives `{key}` two errors"
                )));
            }
            field.error = Some(text.clone());
        }
        Ok(self.table.push(PromptRep { screen, id })?)
    }

    async fn with_values(
        &mut self,
        prompt: Resource<PromptRep>,
        values: Vec<Resource<FieldValueRep>>,
    ) -> wasmtime::Result<Resource<PromptRep>> {
        let PromptRep { screen, id } = self.table.get(&prompt)?;
        let (mut screen, id) = (screen.clone(), *id);
        let Prompt::Form(form) = &mut screen.prompt else {
            return Err(wasmtime::Error::msg("`with-values` is for a form's prompt"));
        };
        let mut filled: Vec<&str> = Vec::with_capacity(values.len());
        for value in &values {
            let Answer { key, value } = &self.table.get(value)?.0;
            if filled.contains(&key.as_str()) {
                return Err(wasmtime::Error::msg(format!(
                    "`with-values` gives two answers for `{key}`"
                )));
            }
            filled.push(key);
            let Some(field) = form.fields.iter_mut().find(|f| &f.key == key) else {
                return Err(wasmtime::Error::msg(format!(
                    "`with-values` gives an answer for `{key}`, which the form lacks"
                )));
            };
            if !value.fits(&field.kind) {
                return Err(wasmtime::Error::msg(format!(
                    "`with-values` gives `{key}` an answer of another kind than its field"
                )));
            }
            field.value = Some(value.clone());
        }
        Ok(self.table.push(PromptRep { screen, id })?)
    }

    async fn drop(&mut self, rep: Resource<PromptRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl wit_prompt::HostFieldValue for HostState {
    async fn new(
        &mut self,
        hash: wit_prompt::ValueHash,
    ) -> wasmtime::Result<Resource<FieldValueRep>> {
        self.in_handle("`field-value`'s constructor")?;
        let Some(answer) = self.answers.iter().find(|a| a.hash() == hash) else {
            return Err(wasmtime::Error::msg(
                "`field-value`: no answer of the session has this hash",
            ));
        };
        let answer = answer.clone();
        Ok(self.table.push(FieldValueRep(answer))?)
    }

    async fn hash(
        &mut self,
        value: Resource<FieldValueRep>,
    ) -> wasmtime::Result<wit_prompt::ValueHash> {
        Ok(self.table.get(&value)?.0.hash())
    }

    async fn text(&mut self, value: Resource<FieldValueRep>) -> wasmtime::Result<String> {
        match &self.table.get(&value)?.0.value {
            FieldValue::Text(text) => Ok(text.clone()),
            _ => Err(other_kind("text")),
        }
    }

    async fn number(&mut self, value: Resource<FieldValueRep>) -> wasmtime::Result<f64> {
        match &self.table.get(&value)?.0.value {
            FieldValue::Number(number) => Ok(*number),
            _ => Err(other_kind("number")),
        }
    }

    async fn date(
        &mut self,
        value: Resource<FieldValueRep>,
    ) -> wasmtime::Result<wit_prompt::CalendarDate> {
        match &self.table.get(&value)?.0.value {
            FieldValue::Date(date) => Ok(date_to_wit(*date)),
            _ => Err(other_kind("date")),
        }
    }

    async fn selected(&mut self, value: Resource<FieldValueRep>) -> wasmtime::Result<String> {
        match &self.table.get(&value)?.0.value {
            FieldValue::Selected(value) => Ok(value.clone()),
            _ => Err(other_kind("selected")),
        }
    }

    async fn selected_list(
        &mut self,
        value: Resource<FieldValueRep>,
    ) -> wasmtime::Result<Vec<String>> {
        match &self.table.get(&value)?.0.value {
            FieldValue::SelectedList(values) => Ok(values.clone()),
            _ => Err(other_kind("selected-list")),
        }
    }

    async fn checked(&mut self, value: Resource<FieldValueRep>) -> wasmtime::Result<bool> {
        match &self.table.get(&value)?.0.value {
            FieldValue::Checked(checked) => Ok(*checked),
            _ => Err(other_kind("checked")),
        }
    }

    async fn drop(&mut self, rep: Resource<FieldValueRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

/// Trap for an answer asked for another kind of value than it holds.
fn other_kind(method: &str) -> wasmtime::Error {
    wasmtime::Error::msg(format!(
        "`field-value.{method}` asked of an answer of another kind"
    ))
}

/// A day as the policy reads it.
pub(crate) fn date_to_wit(date: CalendarDate) -> wit_prompt::CalendarDate {
    wit_prompt::CalendarDate {
        year: date.year,
        month: date.month,
        day: date.day,
    }
}

/// A day as the policy gave it, trapping where the calendar has no such day.
pub(crate) fn date_to_domain(date: wit_prompt::CalendarDate) -> wasmtime::Result<CalendarDate> {
    let date = CalendarDate {
        year: date.year,
        month: date.month,
        day: date.day,
    };
    if !date.exists() {
        return Err(wasmtime::Error::msg(format!(
            "no such day: {}-{}-{}",
            date.year, date.month, date.day
        )));
    }
    Ok(date)
}

/// A round's host to call the host functions of directly, with nothing behind
/// its media and its models.
#[cfg(test)]
pub(crate) mod testing {
    use std::future::Future;
    use std::os::unix::net::UnixStream;
    use std::pin::Pin;
    use std::sync::Arc;

    use engine_types::picture::PictureBounds;
    use engine_types::text::{Localized, Translation};
    use wasmtime::component::Resource;

    use crate::embedded::{EmbeddedRegistry, LocalizedRef};
    use crate::enclavid::host_form::{form as wit_form, text_input};
    use crate::image::MediaStarter;
    use crate::media_store::MediaStore;
    use crate::models::ModelStarter;
    use crate::round::Round;
    use crate::state::{HostState, Phase};

    use super::{OnInitTokenRep, PromptRep};

    struct Nothing;

    impl MediaStore for Nothing {
        fn load<'a>(
            &'a self,
            _: &'a [u8; 32],
        ) -> Pin<Box<dyn Future<Output = wasmtime::Result<Option<Arc<Vec<u8>>>>> + Send + 'a>>
        {
            Box::pin(async { Ok(None) })
        }
    }

    impl ModelStarter for Nothing {
        fn start(
            &self,
            _: u32,
        ) -> Pin<Box<dyn Future<Output = wasmtime::Result<UnixStream>> + Send + '_>> {
            Box::pin(async { Err(wasmtime::Error::msg("no model runs here")) })
        }
    }

    impl MediaStarter for Nothing {
        fn start(
            &self,
            _: u32,
        ) -> Pin<Box<dyn Future<Output = wasmtime::Result<UnixStream>> + Send + '_>> {
            Box::pin(async { Err(wasmtime::Error::msg("no capture is decoded here")) })
        }
    }

    /// A round's host, in `phase`.
    pub(crate) fn host(phase: Phase) -> HostState {
        let registry = EmbeddedRegistry::builder()
            .build()
            .expect("no catalogs read");
        let mut host = HostState::new(
            None,
            Arc::new(registry),
            Arc::new(Nothing),
            Arc::new(Nothing),
            Arc::new(Nothing),
            PictureBounds::DEFAULT,
            Round::starting_now(),
            0,
            Vec::new(),
        );
        host.phase = phase;
        host
    }

    /// A token, as the round hands `init` one.
    pub(crate) fn token(host: &mut HostState) -> Resource<OnInitTokenRep> {
        host.table.push(OnInitTokenRep).expect("a token")
    }

    /// A text of one language, as a slot mints it.
    pub(crate) fn text(host: &mut HostState, words: &str) -> Resource<LocalizedRef> {
        let text = Localized {
            translations: vec![Translation {
                language: "en".into(),
                text: words.into(),
            }],
        };
        host.table.push(LocalizedRef(text)).expect("a text")
    }

    /// A borrow of `handle`, as a record that only goes in carries it.
    pub(crate) fn lend<T: 'static>(handle: &Resource<T>) -> Resource<T> {
        Resource::new_borrow(handle.rep())
    }

    /// What every field has, a required one of `key`.
    pub(crate) fn base(host: &mut HostState, key: &str) -> wit_form::FieldBase {
        wit_form::FieldBase {
            label: text(host, key),
            key: key.into(),
            description: None,
            placeholder: None,
            required: true,
            autocomplete: None,
        }
    }

    /// One action, of the key `key`, that checks the fields and that Enter
    /// presses.
    pub(crate) fn action(host: &mut HostState, key: &str) -> wit_form::FormAction {
        wit_form::FormAction {
            label: text(host, key),
            key: key.into(),
            icon: None,
            style: wit_form::ActionStyle::Primary,
            behavior: wit_form::ActionBehavior::VALIDATE | wit_form::ActionBehavior::SUBMIT,
        }
    }

    /// A form of `fields`, sent by `continue`, made with `token`.
    pub(crate) async fn form(
        host: &mut HostState,
        token: &Resource<OnInitTokenRep>,
        fields: Vec<Resource<crate::form::FieldRep>>,
    ) -> wasmtime::Result<Resource<PromptRep>> {
        let spec = wit_form::FormSpec {
            title: text(host, "Your details"),
            description: None,
            fields,
            actions: vec![action(host, "continue")],
        };
        wit_form::Host::create(host, lend(token), spec, None).await
    }

    /// A text input of the key `key`, made with `token`.
    pub(crate) async fn text_input(
        host: &mut HostState,
        token: &Resource<OnInitTokenRep>,
        key: &str,
    ) -> wasmtime::Result<Resource<crate::form::FieldRep>> {
        let base = base(host, key);
        let rules = text_input::Rules {
            min_length: None,
            max_length: None,
        };
        text_input::Host::create(host, lend(token), base, rules).await
    }

    /// A form of a text input of each of `keys`, made with `token`.
    pub(crate) async fn text_form(
        host: &mut HostState,
        token: &Resource<OnInitTokenRep>,
        keys: &[&str],
    ) -> wasmtime::Result<Resource<PromptRep>> {
        let mut fields = Vec::new();
        for key in keys {
            fields.push(text_input(host, token, key).await?);
        }
        form(host, token, fields).await
    }
}

#[cfg(test)]
mod tests {
    use session_types::{FieldKind, MediaSpec};

    use super::testing::{base, form, host, lend, text, text_form, text_input, token};
    use super::*;
    use crate::enclavid::host_form::checkbox;
    use crate::enclavid::host_prompt::prompt::{HostFieldError, HostFieldValue, HostPrompt};

    /// The fields of a form's prompt.
    fn fields(host: &HostState, prompt: &Resource<PromptRep>) -> Vec<session_types::Field> {
        match &host.table.get(prompt).unwrap().screen.prompt {
            Prompt::Form(form) => form.fields.clone(),
            other => panic!("not a form: {other:?}"),
        }
    }

    /// A prompt, and the fields it is made of, are made while `init` runs and
    /// at no other time, the token in hand or not.
    #[tokio::test]
    async fn a_prompt_is_made_while_init_runs_alone() {
        for phase in [Phase::Instantiating, Phase::Handle] {
            let mut host = host(phase);
            let token = token(&mut host);
            assert!(
                text_form(&mut host, &token, &["city"]).await.is_err(),
                "{phase:?}"
            );
            assert!(
                form(&mut host, &token, Vec::new()).await.is_err(),
                "{phase:?}"
            );
        }
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let prompt = text_form(&mut host, &token, &["city"]).await.unwrap();
        assert_eq!(fields(&host, &prompt)[0].key, "city");
    }

    /// An error under the field of `key` of `form`, made with `token`.
    async fn error(
        host: &mut HostState,
        token: &Resource<OnInitTokenRep>,
        form: &Resource<PromptRep>,
        key: &str,
    ) -> wasmtime::Result<Resource<FieldErrorRep>> {
        let words = text(host, &format!("Not a {key} we know"));
        HostFieldError::new(host, lend(token), lend(form), key.into(), words).await
    }

    /// The token `init` is handed is spent when it returns: kept and given to
    /// a call after, it traps, whatever the call makes.
    #[tokio::test]
    async fn a_token_kept_past_init_traps() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let prompt = text_form(&mut host, &token, &["city"]).await.unwrap();
        host.phase = Phase::Handle;
        assert!(text_input(&mut host, &token, "postal-code").await.is_err());
        assert!(form(&mut host, &token, Vec::new()).await.is_err());
        assert!(error(&mut host, &token, &prompt, "city").await.is_err());
    }

    /// `init` makes at most 64 prompts, 32 field errors for a form and 64 in
    /// all: the one past each traps.
    #[tokio::test]
    async fn init_makes_64_prompts_and_errors_32_for_a_form() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let mut forms = Vec::new();
        for _ in 0..MAX_ROUND_PROMPTS {
            forms.push(text_form(&mut host, &token, &["city"]).await.unwrap());
        }
        assert!(form(&mut host, &token, Vec::new()).await.is_err());
        for _ in 0..MAX_FORM_FIELD_ERRORS {
            error(&mut host, &token, &forms[0], "city").await.unwrap();
        }
        assert!(error(&mut host, &token, &forms[0], "city").await.is_err());
        for _ in MAX_FORM_FIELD_ERRORS..MAX_ROUND_FIELD_ERRORS {
            error(&mut host, &token, &forms[1], "city").await.unwrap();
        }
        assert!(error(&mut host, &token, &forms[2], "city").await.is_err());
    }

    /// An error is made for a field its form has: for a key the form lacks,
    /// or for a prompt that is not a form, it traps.
    #[tokio::test]
    async fn an_error_is_made_for_a_field_of_its_form() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let prompt = text_form(&mut host, &token, &["city"]).await.unwrap();
        let capture = host
            .made_prompt(Screen {
                prompt: Prompt::Media(MediaSpec::default()),
                navigation: None,
            })
            .unwrap();
        assert!(error(&mut host, &token, &prompt, "city").await.is_ok());
        assert!(error(&mut host, &token, &prompt, "street").await.is_err());
        assert!(error(&mut host, &token, &capture, "city").await.is_err());
    }

    /// `handle` shows any of the errors `init` made for a form, each under the
    /// field of its key, replacing those the form had, on it and on the forms
    /// `with-errors` and `with-values` make of it; an error made for another
    /// form, or two for one field, traps.
    #[tokio::test]
    async fn handle_shows_any_errors_init_made_for_the_form() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let prompt = text_form(&mut host, &token, &["city", "postal-code"])
            .await
            .unwrap();
        let other = text_form(&mut host, &token, &["city"]).await.unwrap();
        let city = error(&mut host, &token, &prompt, "city").await.unwrap();
        let unknown_city = error(&mut host, &token, &prompt, "city").await.unwrap();
        let postal = error(&mut host, &token, &prompt, "postal-code")
            .await
            .unwrap();
        let other_city = error(&mut host, &token, &other, "city").await.unwrap();
        host.phase = Phase::Handle;
        let shown = |host: &HostState, prompt| -> Vec<bool> {
            fields(host, prompt)
                .iter()
                .map(|f| f.error.is_some())
                .collect()
        };
        let both =
            HostPrompt::with_errors(&mut host, lend(&prompt), vec![lend(&city), lend(&postal)])
                .await
                .unwrap();
        let one = HostPrompt::with_errors(&mut host, lend(&both), vec![lend(&postal)])
            .await
            .unwrap();
        let filled = HostPrompt::with_values(&mut host, lend(&prompt), Vec::new())
            .await
            .unwrap();
        let filled = HostPrompt::with_errors(&mut host, lend(&filled), vec![lend(&city)])
            .await
            .unwrap();
        assert_eq!(shown(&host, &prompt), [false, false]);
        assert_eq!(shown(&host, &both), [true, true]);
        assert_eq!(shown(&host, &one), [false, true]);
        assert_eq!(shown(&host, &filled), [true, false]);
        for bad in [
            vec![lend(&other_city)],
            vec![lend(&city), lend(&unknown_city)],
        ] {
            assert!(
                HostPrompt::with_errors(&mut host, lend(&prompt), bad)
                    .await
                    .is_err()
            );
        }
    }

    /// Answers fill in the fields of their keys, each of its own kind; an
    /// answer for a field the form lacks, of another kind than its field, or
    /// a second for one field, traps.
    #[tokio::test]
    async fn answers_fill_in_the_fields_of_their_kind() {
        let mut host = host(Phase::Init);
        let token = token(&mut host);
        let city = text_input(&mut host, &token, "city").await.unwrap();
        let terms_base = base(&mut host, "terms");
        let terms = checkbox::Host::create(&mut host, lend(&token), terms_base)
            .await
            .unwrap();
        let prompt = form(&mut host, &token, vec![lend(&city), lend(&terms)])
            .await
            .unwrap();
        host.phase = Phase::Handle;
        let mut answer = |key: &str, value| {
            host.table
                .push(FieldValueRep(Answer {
                    key: key.into(),
                    value,
                }))
                .unwrap()
        };
        let berlin = answer("city", FieldValue::Text("Berlin".into()));
        let ticked = answer("terms", FieldValue::Checked(true));
        let worded = answer("terms", FieldValue::Text("yes".into()));
        let street = answer("street", FieldValue::Text("Unter den Linden".into()));
        let filled =
            HostPrompt::with_values(&mut host, lend(&prompt), vec![lend(&berlin), lend(&ticked)])
                .await
                .unwrap();
        let values: Vec<_> = fields(&host, &filled)
            .into_iter()
            .map(|f| f.value)
            .collect();
        assert_eq!(
            values,
            [
                Some(FieldValue::Text("Berlin".into())),
                Some(FieldValue::Checked(true))
            ]
        );
        assert!(fields(&host, &prompt).iter().all(|f| f.value.is_none()));
        for wrong in [
            vec![lend(&worded)],
            vec![lend(&street)],
            vec![lend(&berlin), lend(&berlin)],
        ] {
            assert!(
                HostPrompt::with_values(&mut host, lend(&prompt), wrong)
                    .await
                    .is_err()
            );
        }
        assert!(matches!(
            fields(&host, &filled)[1].kind,
            FieldKind::Checkbox
        ));
    }

    /// An answer the session keeps comes back by its hash, and only in
    /// `handle`; read as another kind of value than it holds, it traps.
    #[tokio::test]
    async fn an_answer_comes_back_by_its_hash_in_handle_alone() {
        let kept = Answer {
            key: "city".into(),
            value: FieldValue::Text("Berlin".into()),
        };
        let mut host = host(Phase::Init);
        host.answers = vec![kept.clone()];
        assert!(HostFieldValue::new(&mut host, kept.hash()).await.is_err());
        host.phase = Phase::Handle;
        let value = HostFieldValue::new(&mut host, kept.hash()).await.unwrap();
        assert_eq!(
            HostFieldValue::hash(&mut host, lend(&value)).await.unwrap(),
            kept.hash()
        );
        assert_eq!(
            HostFieldValue::text(&mut host, lend(&value)).await.unwrap(),
            "Berlin"
        );
        assert!(
            HostFieldValue::number(&mut host, lend(&value))
                .await
                .is_err()
        );
        assert!(
            HostFieldValue::checked(&mut host, lend(&value))
                .await
                .is_err()
        );
        assert!(
            HostFieldValue::new(&mut host, "0".repeat(64))
                .await
                .is_err()
        );
    }
}
