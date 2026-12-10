//! The host-owned `enclavid:host-disclosure` resource, a consent screen, which
//! `handle` makes with the session's values and returns in
//! `action::disclose`. Made as the record says, every ref resolved: what the
//! applicant is shown is what, on their accept, the orchestrator seals.

use wasmtime::component::Resource;

use session_types::{Disclosure, DisplayField, Navigation, Prompt, Screen};

use crate::enclavid::host_disclosure::disclosure as wit_disclosure;
use crate::limits::{MAX_CONSENT_FIELDS, MAX_VALUE_LENGTH};
use crate::runner::convert;
use crate::sanitize;
use crate::state::HostState;

/// Backing rep for a `disclosure` handle: the consent screen, resolved.
pub struct DisclosureRep(pub Screen);

impl wit_disclosure::Host for HostState {
    /// Enforces the field-count and value-length limits (a breach is a
    /// covert-channel attempt or a policy bug, not user input, so it traps).
    /// Each value is sanitised; the keys, labels and texts are resolved from
    /// their ref handles.
    async fn create(
        &mut self,
        spec: wit_disclosure::DisclosureSpec,
    ) -> wasmtime::Result<Resource<DisclosureRep>> {
        if spec.fields.is_empty() || spec.fields.len() > MAX_CONSENT_FIELDS {
            return Err(wasmtime::Error::msg(format!(
                "a consent screen has {} fields, outside 1..={MAX_CONSENT_FIELDS}",
                spec.fields.len()
            )));
        }
        let mut fields: Vec<DisplayField> = Vec::with_capacity(spec.fields.len());
        for field in &spec.fields {
            let key = convert::df_key(&self.table, &field.key)?;
            if fields.iter().any(|f| f.key == key) {
                return Err(wasmtime::Error::msg(format!(
                    "a consent screen has two fields of the key `{key}`"
                )));
            }
            let value = convert::df_value(&self.table, &field.value)?;
            if value.len() > MAX_VALUE_LENGTH {
                return Err(wasmtime::Error::msg(format!(
                    "a consent screen's value exceeds {MAX_VALUE_LENGTH} bytes"
                )));
            }
            fields.push(DisplayField {
                key,
                label: convert::localized(&self.table, &field.label)?,
                value: sanitize::sanitize_string(&value),
            });
        }
        let disclosure = Disclosure {
            fields,
            reason: convert::localized_opt(&self.table, &spec.reason)?,
            requester: convert::localized(&self.table, &spec.requester)?,
            total_declared: self.embedded.disclosure_fields.distinct_declared_count(),
        };
        let back = convert::localized_opt(&self.table, &spec.back)?;
        let screen = Screen {
            prompt: Prompt::ConsentDisclosure(disclosure),
            navigation: back.map(|back| Navigation {
                back: Some(back),
                forward: None,
            }),
        };
        Ok(self.table.push(DisclosureRep(screen))?)
    }
}

impl wit_disclosure::HostDisclosure for HostState {
    async fn drop(&mut self, rep: Resource<DisclosureRep>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::{DisclosureFieldKeyRef, DisclosureFieldValueRef, LocalizedRef};
    use crate::prompt::testing::{host, lend, text};
    use crate::state::Phase;

    /// A consent screen shows each of its keys once, one at least, with a
    /// reason or none, and its back button as its one way out.
    #[tokio::test]
    async fn a_consent_screen_shows_each_key_once() {
        let mut host = host(Phase::Handle);
        let key = host
            .table
            .push(DisclosureFieldKeyRef("full-name".into()))
            .unwrap();
        let label = text(&mut host, "Full name");
        let value = host
            .table
            .push(DisclosureFieldValueRef("Jane Doe".into()))
            .unwrap();
        let requester = text(&mut host, "Acme");
        let back = text(&mut host, "Back");
        let field = || wit_disclosure::DisplayField {
            key: lend(&key),
            label: lend(&label),
            value: lend(&value),
        };
        let spec = |fields, back: Option<Resource<LocalizedRef>>| wit_disclosure::DisclosureSpec {
            fields,
            reason: None,
            requester: lend(&requester),
            back,
        };
        for fields in [Vec::new(), vec![field(), field()]] {
            assert!(
                wit_disclosure::Host::create(&mut host, spec(fields, None))
                    .await
                    .is_err()
            );
        }
        let screen =
            wit_disclosure::Host::create(&mut host, spec(vec![field()], Some(lend(&back))))
                .await
                .unwrap();
        let Screen {
            prompt: Prompt::ConsentDisclosure(disclosure),
            navigation: Some(navigation),
        } = &host.table.get(&screen).unwrap().0
        else {
            panic!("not a consent screen with a way out");
        };
        assert_eq!(disclosure.fields[0].value, "Jane Doe");
        assert!(disclosure.reason.is_none());
        assert!(navigation.back.is_some() && navigation.forward.is_none());
    }
}
