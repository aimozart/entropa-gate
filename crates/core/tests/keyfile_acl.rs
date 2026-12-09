//! The owner-only rule for key files on Windows, tested on every platform over a model of the security descriptor (the system calls that read
//! a real one are Windows only and tested in CI there). Synthetic SIDs only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_core::keyfile_acl::{
    decide, decide_read, Ace, AceKind, KeyFileAcl, Refusal, Sid, SidType, SYSTEM_SID,
};
use proptest::prelude::*;

const ME: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";
const OTHER_USER: &str = "S-1-5-21-1000000001-1000000002-1000000003-1002";
const EVERYONE: &str = "S-1-1-0";
const USERS: &str = "S-1-5-32-545";
const AUTH_USERS: &str = "S-1-5-11";
const ADMINS: &str = "S-1-5-32-544";

fn sid(t: &str, kind: SidType) -> Sid {
    Sid {
        text: t.into(),
        kind,
    }
}
fn me() -> Sid {
    sid(ME, SidType::User)
}
fn system() -> Sid {
    sid(SYSTEM_SID, SidType::WellKnownGroup)
}
fn ace(kind: AceKind, s: Sid, inherited: bool) -> Ace {
    Ace {
        kind,
        sid: s,
        mask: 0x001F_01FF,
        inherited,
    }
}
fn allow(s: Sid) -> Ace {
    ace(AceKind::Allow, s, false)
}
fn acl(owner: Sid, aces: Vec<Ace>) -> KeyFileAcl {
    KeyFileAcl {
        owner,
        dacl: Some(aces),
    }
}

#[test]
fn a1_owner_only_and_owner_plus_system_pass() {
    assert_eq!(decide(&acl(me(), vec![allow(me())]), &me()), Ok(()));
    assert_eq!(
        decide(&acl(me(), vec![allow(me()), allow(system())]), &me()),
        Ok(())
    );
    // inherited entries for the owner or SYSTEM are judged like explicit ones and pass
    assert_eq!(
        decide(
            &acl(
                me(),
                vec![
                    ace(AceKind::Allow, me(), true),
                    ace(AceKind::Allow, system(), true)
                ]
            ),
            &me()
        ),
        Ok(())
    );
    // a deny entry for someone else is harmless on its own
    assert_eq!(
        decide(
            &acl(
                me(),
                vec![
                    allow(me()),
                    ace(AceKind::Deny, sid(EVERYONE, SidType::WellKnownGroup), false)
                ]
            ),
            &me()
        ),
        Ok(())
    );
}

#[test]
fn a1_any_other_principal_is_refused_explicit_or_inherited() {
    let others = [
        sid(EVERYONE, SidType::WellKnownGroup),
        sid(USERS, SidType::Alias),
        sid(AUTH_USERS, SidType::WellKnownGroup),
        sid(ADMINS, SidType::Alias),
        sid(OTHER_USER, SidType::User),
    ];
    for o in others {
        for inherited in [false, true] {
            let a = acl(
                me(),
                vec![allow(me()), ace(AceKind::Allow, o.clone(), inherited)],
            );
            assert_eq!(
                decide(&a, &me()),
                Err(Refusal::OtherPrincipal(o.text.clone())),
                "{} inherited={inherited}",
                o.text
            );
        }
    }
}

#[test]
fn a1_a_deny_entry_never_rescues_an_allow_for_another_principal() {
    let users = sid(USERS, SidType::Alias);
    for order in [true, false] {
        let mut aces = vec![
            ace(AceKind::Deny, users.clone(), false),
            allow(users.clone()),
        ];
        if !order {
            aces.reverse();
        }
        aces.push(allow(me()));
        assert_eq!(
            decide(&acl(me(), aces), &me()),
            Err(Refusal::OtherPrincipal(USERS.into()))
        );
    }
}

#[test]
fn a1_owner_null_empty_unknown_and_api_errors_are_refused() {
    assert_eq!(
        decide(
            &acl(sid(OTHER_USER, SidType::User), vec![allow(me())]),
            &me()
        ),
        Err(Refusal::OwnerNotCurrentUser)
    );
    assert_eq!(
        decide(&acl(system(), vec![allow(me())]), &me()),
        Err(Refusal::OwnerNotCurrentUser)
    );
    assert_eq!(
        decide(
            &KeyFileAcl {
                owner: me(),
                dacl: None
            },
            &me()
        ),
        Err(Refusal::NullDacl)
    );
    assert_eq!(decide(&acl(me(), vec![]), &me()), Err(Refusal::EmptyDacl));
    assert_eq!(
        decide(
            &acl(
                me(),
                vec![allow(me()), allow(sid("S-1-5-99-1", SidType::Unknown))]
            ),
            &me()
        ),
        Err(Refusal::UnknownSidType)
    );
    // an unknown SID type is refused even in a deny entry: the rule does not guess what it names
    assert_eq!(
        decide(
            &acl(
                me(),
                vec![
                    allow(me()),
                    ace(AceKind::Deny, sid("S-1-5-99-1", SidType::Unknown), false)
                ]
            ),
            &me()
        ),
        Err(Refusal::UnknownSidType)
    );
    assert_eq!(
        decide(
            &acl(me(), vec![allow(me()), ace(AceKind::Other, me(), false)]),
            &me()
        ),
        Err(Refusal::UnknownAceType)
    );
    assert_eq!(
        decide_read::<&str>(Err("access denied"), &me()),
        Err(Refusal::ApiError)
    );
    assert_eq!(
        decide_read::<&str>(Ok(acl(me(), vec![allow(me())])), &me()),
        Ok(())
    );
}

fn any_sid() -> impl Strategy<Value = Sid> {
    let texts = prop_oneof![
        Just(ME.to_string()),
        Just(SYSTEM_SID.to_string()),
        Just(OTHER_USER.to_string()),
        Just(EVERYONE.to_string()),
        Just(USERS.to_string()),
        Just(AUTH_USERS.to_string()),
        Just(ADMINS.to_string()),
        "S-1-5-21-[0-9]{1,10}-[0-9]{1,4}",
    ];
    let kinds = prop_oneof![
        Just(SidType::User),
        Just(SidType::Group),
        Just(SidType::WellKnownGroup),
        Just(SidType::Alias),
        Just(SidType::Unknown),
    ];
    (texts, kinds).prop_map(|(text, kind)| Sid { text, kind })
}
fn any_ace() -> impl Strategy<Value = Ace> {
    (
        prop_oneof![
            Just(AceKind::Allow),
            Just(AceKind::Deny),
            Just(AceKind::Other)
        ],
        any_sid(),
        1u32..,
        any::<bool>(),
    )
        .prop_map(|(kind, sid, mask, inherited)| Ace {
            kind,
            sid,
            mask,
            inherited,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("AT1_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(5_000)
    ))]
    /// A2: whatever else the list holds, an allow entry for a SID that is neither the current user nor LocalSystem is never accepted; and
    /// nothing is accepted unless every entry is understood and the owner is the current user.
    #[test]
    fn a2_no_list_with_another_allowed_principal_is_ever_accepted(owner in any_sid(), aces in proptest::collection::vec(any_ace(), 0..8)) {
        let a = KeyFileAcl { owner: owner.clone(), dacl: Some(aces.clone()) };
        let ok = decide(&a, &me()).is_ok();
        let foreign_allow = aces.iter().any(|e| e.kind == AceKind::Allow && e.mask != 0 && e.sid.text != ME && e.sid.text != SYSTEM_SID);
        let not_understood = aces.iter().any(|e| e.kind == AceKind::Other || e.sid.kind == SidType::Unknown);
        if ok {
            prop_assert!(!foreign_allow);
            prop_assert!(!not_understood);
            prop_assert!(!aces.is_empty());
            prop_assert_eq!(&owner.text, ME);
        }
    }
}
