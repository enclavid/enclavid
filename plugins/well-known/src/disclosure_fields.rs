//! `disclosure-fields`: labels for the policy's fields, this plugin's texts.

use crate::WellKnown;
use crate::enclavid::host::refs::LocalizedRef;
use crate::enclavid_ext::well_known::i18n::{Key, localized};
use crate::exports::enclavid::well_known::disclosure_fields::Guest;

impl Guest for WellKnown {
    // Document identifiers
    fn passport_number() -> LocalizedRef {
        localized(Key::PassportNumberLabel)
    }
    fn id_card_number() -> LocalizedRef {
        localized(Key::IdCardNumberLabel)
    }
    fn drivers_license_number() -> LocalizedRef {
        localized(Key::DriversLicenseNumberLabel)
    }
    fn document_issuing_country() -> LocalizedRef {
        localized(Key::DocumentIssuingCountryLabel)
    }
    fn document_expiry() -> LocalizedRef {
        localized(Key::DocumentExpiryLabel)
    }
    fn document_issued() -> LocalizedRef {
        localized(Key::DocumentIssuedLabel)
    }

    // Identity
    fn given_name() -> LocalizedRef {
        localized(Key::GivenNameLabel)
    }
    fn family_name() -> LocalizedRef {
        localized(Key::FamilyNameLabel)
    }
    fn full_name() -> LocalizedRef {
        localized(Key::FullNameLabel)
    }
    fn date_of_birth() -> LocalizedRef {
        localized(Key::DateOfBirthLabel)
    }
    fn sex() -> LocalizedRef {
        localized(Key::SexLabel)
    }
    fn nationality() -> LocalizedRef {
        localized(Key::NationalityLabel)
    }

    // Contact / location
    fn residence_country() -> LocalizedRef {
        localized(Key::ResidenceCountryLabel)
    }
    fn address() -> LocalizedRef {
        localized(Key::AddressLabel)
    }
    fn email() -> LocalizedRef {
        localized(Key::EmailLabel)
    }
    fn phone() -> LocalizedRef {
        localized(Key::PhoneLabel)
    }

    // Other
    fn tax_id() -> LocalizedRef {
        localized(Key::TaxIdLabel)
    }
}
