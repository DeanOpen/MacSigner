// When may a browser signing request skip the approval prompt?
//
// Only a vInvoice sign / signInvoices that carries an approval ticket (the user
// confirmed the getCert just before, see macsigner::vinvoice::ticket) and only
// when the choice is unambiguous and needs nothing from the user: exactly one
// certificate qualifies and it needs no PIN (a token that is already unlocked
// or a file key). In every other case the prompt is shown as usual, with the
// PIN field when the token needs it.

/// The id of the certificate to sign with, without asking, for a pre-approved
/// request. `candidates` are the offered certificates as (id, needs_pin).
pub fn unprompted_choice(pre_approved: bool, candidates: &[(&str, bool)]) -> Option<String> {
    match candidates {
        [(id, false)] if pre_approved => Some((*id).to_owned()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::unprompted_choice;

    #[test]
    fn a_pre_approved_unlocked_certificate_is_used_without_asking() {
        assert_eq!(unprompted_choice(true, &[("AB12", false)]), Some("AB12".into()));
    }

    #[test]
    fn a_certificate_that_needs_the_pin_is_always_prompted() {
        assert_eq!(unprompted_choice(true, &[("AB12", true)]), None);
    }

    #[test]
    fn without_a_ticket_the_user_is_asked() {
        assert_eq!(unprompted_choice(false, &[("AB12", false)]), None);
    }

    #[test]
    fn an_ambiguous_or_empty_choice_is_prompted() {
        assert_eq!(unprompted_choice(true, &[("AB12", false), ("CD34", false)]), None);
        assert_eq!(unprompted_choice(true, &[]), None);
    }
}
