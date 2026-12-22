//! `form-fields`: ready fields for the policy's own forms, with this plugin's
//! texts and the host's icons, made with the token the policy's `init` is
//! handed.

use crate::WellKnown;
use crate::countries;
use crate::enclavid::host::refs::LocalizedRef;
use crate::enclavid::host_form::form::{Autocomplete, Field, FieldBase, OptionItem, OptionStyle};
use crate::enclavid::host_form::{
    date_picker, dropdown, email_input, phone_input, radio_group, text_input,
};
use crate::enclavid::host_icons::icons;
use crate::enclavid::host_prompt::prompt::{CalendarDate, OnInitToken};
use crate::enclavid_ext::well_known::i18n::{Key, localized};
use crate::exports::enclavid::well_known::form_fields::{Countries, Document, Guest};

/// What every field of this plugin's has: its key, its label, whether it is
/// required, the browser's autocomplete for it.
fn base<'a>(
    key: &str,
    label: &'a LocalizedRef,
    placeholder: Option<&'a LocalizedRef>,
    required: bool,
    autocomplete: Option<Autocomplete>,
) -> FieldBase<'a> {
    FieldBase {
        key: key.into(),
        label,
        description: None,
        placeholder,
        required,
        autocomplete,
    }
}

/// A line of text of the key `key`, labelled `label`.
fn text(
    token: &OnInitToken,
    key: &str,
    label: Key,
    required: bool,
    autocomplete: Autocomplete,
) -> Field {
    let label = localized(label);
    text_input::create(
        token,
        &base(key, &label, None, required, Some(autocomplete)),
        text_input::Rules {
            min_length: None,
            max_length: None,
        },
    )
}

/// A dropdown of `countries` by their names, of the key `key`.
fn country(
    token: &OnInitToken,
    key: &str,
    label: Key,
    countries: &Countries,
    required: bool,
    autocomplete: Option<Autocomplete>,
) -> Field {
    let label = localized(label);
    let placeholder = localized(Key::CountryPlaceholder);
    let names: Vec<(&str, LocalizedRef)> = countries::chosen(countries)
        .into_iter()
        .map(|(code, name)| (code, localized(name)))
        .collect();
    let options: Vec<OptionItem> = names
        .iter()
        .map(|(code, name)| OptionItem {
            value: (*code).into(),
            label: name,
            icon: None,
        })
        .collect();
    dropdown::create(
        token,
        &base(key, &label, Some(&placeholder), required, autocomplete),
        &options,
    )
}

pub(crate) fn document_type(
    token: &OnInitToken,
    documents: &[Document],
    style: OptionStyle,
    required: bool,
) -> Field {
    let label = localized(Key::DocumentQuestion);
    let answers: Vec<_> = documents
        .iter()
        .map(|document| match document {
            Document::Passport => (
                "passport",
                localized(Key::PassportAnswer),
                icons::passport(),
            ),
            Document::IdCard => ("id-card", localized(Key::IdCardAnswer), icons::id_card()),
            Document::DriversLicense => (
                "drivers-license",
                localized(Key::DriversLicenseAnswer),
                icons::drivers_license(),
            ),
        })
        .collect();
    let options: Vec<OptionItem> = answers
        .iter()
        .map(|(value, label, icon)| OptionItem {
            value: (*value).into(),
            label,
            icon: Some(icon),
        })
        .collect();
    radio_group::create(
        token,
        &base("document-type", &label, None, required, None),
        &options,
        style,
    )
}

pub(crate) fn given_name(token: &OnInitToken, required: bool) -> Field {
    text(
        token,
        "given-name",
        Key::GivenNameLabel,
        required,
        Autocomplete::GivenName,
    )
}

pub(crate) fn family_name(token: &OnInitToken, required: bool) -> Field {
    text(
        token,
        "family-name",
        Key::FamilyNameLabel,
        required,
        Autocomplete::FamilyName,
    )
}

pub(crate) fn date_of_birth(
    token: &OnInitToken,
    latest: Option<CalendarDate>,
    required: bool,
) -> Field {
    let label = localized(Key::DateOfBirthLabel);
    date_picker::create(
        token,
        &base(
            "date-of-birth",
            &label,
            None,
            required,
            Some(Autocomplete::Bday),
        ),
        date_picker::Rules {
            earliest: None,
            latest,
        },
    )
}

pub(crate) fn nationality(token: &OnInitToken, countries: &Countries, required: bool) -> Field {
    country(
        token,
        "nationality",
        Key::NationalityLabel,
        countries,
        required,
        None,
    )
}

pub(crate) fn residence_country(
    token: &OnInitToken,
    countries: &Countries,
    required: bool,
) -> Field {
    country(
        token,
        "residence-country",
        Key::ResidenceCountryLabel,
        countries,
        required,
        Some(Autocomplete::Country),
    )
}

pub(crate) fn street_address(token: &OnInitToken, required: bool) -> Field {
    text(
        token,
        "street-address",
        Key::StreetAddressLabel,
        required,
        Autocomplete::AddressLine1,
    )
}

pub(crate) fn city(token: &OnInitToken, required: bool) -> Field {
    text(
        token,
        "city",
        Key::CityLabel,
        required,
        Autocomplete::AddressLevel2,
    )
}

pub(crate) fn postal_code(token: &OnInitToken, required: bool) -> Field {
    text(
        token,
        "postal-code",
        Key::PostalCodeLabel,
        required,
        Autocomplete::PostalCode,
    )
}

pub(crate) fn email(token: &OnInitToken, required: bool) -> Field {
    let label = localized(Key::EmailLabel);
    email_input::create(
        token,
        &base("email", &label, None, required, Some(Autocomplete::Email)),
    )
}

pub(crate) fn phone(
    token: &OnInitToken,
    default_country_code: Option<u16>,
    required: bool,
) -> Field {
    let label = localized(Key::PhoneLabel);
    phone_input::create(
        token,
        &base("phone", &label, None, required, Some(Autocomplete::Tel)),
        default_country_code,
    )
}

impl Guest for WellKnown {
    fn document_type(
        token: &OnInitToken,
        documents: Vec<Document>,
        style: OptionStyle,
        required: bool,
    ) -> Field {
        document_type(token, &documents, style, required)
    }

    fn given_name(token: &OnInitToken, required: bool) -> Field {
        given_name(token, required)
    }

    fn family_name(token: &OnInitToken, required: bool) -> Field {
        family_name(token, required)
    }

    fn date_of_birth(token: &OnInitToken, latest: Option<CalendarDate>, required: bool) -> Field {
        date_of_birth(token, latest, required)
    }

    fn nationality(token: &OnInitToken, countries: Countries, required: bool) -> Field {
        nationality(token, &countries, required)
    }

    fn residence_country(token: &OnInitToken, countries: Countries, required: bool) -> Field {
        residence_country(token, &countries, required)
    }

    fn street_address(token: &OnInitToken, required: bool) -> Field {
        street_address(token, required)
    }

    fn city(token: &OnInitToken, required: bool) -> Field {
        city(token, required)
    }

    fn postal_code(token: &OnInitToken, required: bool) -> Field {
        postal_code(token, required)
    }

    fn email(token: &OnInitToken, required: bool) -> Field {
        email(token, required)
    }

    fn phone(token: &OnInitToken, default_country_code: Option<u16>, required: bool) -> Field {
        phone(token, default_country_code, required)
    }
}
