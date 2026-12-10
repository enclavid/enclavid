//! `forms`: ready forms of `form-fields`' fields, with this plugin's texts,
//! each sent by one primary action, "Continue".

use crate::WellKnown;
use crate::enclavid::host_form::form::{
    self, ActionBehavior, ActionStyle, Field, FormAction, FormSpec, OptionStyle,
};
use crate::enclavid::host_prompt::prompt::{CalendarDate, Navigation, OnInitToken, Prompt};
use crate::enclavid_ext::well_known::i18n::{Key, localized};
use crate::exports::enclavid::well_known::form_fields::{Countries, Document};
use crate::exports::enclavid::well_known::forms::Guest;
use crate::form_fields;

/// A form of `fields` titled `title`, sent by "Continue", which checks the
/// fields and which Enter presses.
fn form(
    token: &OnInitToken,
    title: Key,
    description: Option<Key>,
    fields: &[Field],
    navigation: Option<Navigation>,
) -> Prompt {
    let title = localized(title);
    let description = description.map(localized);
    let label = localized(Key::ContinueButton);
    form::create(
        token,
        &FormSpec {
            title: &title,
            description: description.as_ref(),
            fields: fields.iter().collect(),
            actions: vec![FormAction {
                key: "continue".into(),
                label: &label,
                icon: None,
                style: ActionStyle::Primary,
                behavior: ActionBehavior::VALIDATE | ActionBehavior::SUBMIT,
            }],
        },
        navigation.as_ref(),
    )
}

impl Guest for WellKnown {
    fn document_type(
        token: &OnInitToken,
        documents: Vec<Document>,
        style: OptionStyle,
        navigation: Option<Navigation>,
    ) -> Prompt {
        let fields = [form_fields::document_type(token, &documents, style, true)];
        form(token, Key::DocumentTitle, None, &fields, navigation)
    }

    fn personal_details(
        token: &OnInitToken,
        countries: Countries,
        latest: Option<CalendarDate>,
        navigation: Option<Navigation>,
    ) -> Prompt {
        let fields = [
            form_fields::given_name(token, false),
            form_fields::family_name(token, true),
            form_fields::date_of_birth(token, latest, true),
            form_fields::nationality(token, &countries, true),
        ];
        form(
            token,
            Key::PersonalDetailsTitle,
            Some(Key::PersonalDetailsDescription),
            &fields,
            navigation,
        )
    }

    fn address(
        token: &OnInitToken,
        countries: Countries,
        navigation: Option<Navigation>,
    ) -> Prompt {
        let fields = [
            form_fields::street_address(token, true),
            form_fields::city(token, true),
            form_fields::postal_code(token, true),
            form_fields::residence_country(token, &countries, true),
        ];
        form(
            token,
            Key::AddressTitle,
            Some(Key::AddressDescription),
            &fields,
            navigation,
        )
    }

    fn contacts(
        token: &OnInitToken,
        default_country_code: Option<u16>,
        navigation: Option<Navigation>,
    ) -> Prompt {
        let fields = [
            form_fields::email(token, true),
            form_fields::phone(token, default_country_code, true),
        ];
        form(token, Key::ContactsTitle, None, &fields, navigation)
    }
}
