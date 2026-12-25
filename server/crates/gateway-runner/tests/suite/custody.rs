//! Encryption at rest, the paid-key guard on logins, and the lease rules.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::GuardError;
use gateway_runner::{
    ClassBError, ClassBStore, CryptoError, Custody, CustodyConfig, EndedBy, Engine,
    InMemoryClassBStore, LeaseState, MasterKey, MasterKeyring, Revoker, SealedLogin,
    ValidatedLogin, CLASS_B_SCHEMA_SQL, ENV_CLASS_B_MASTER_KEYS,
};
use serde_json::{json, Value};

use crate::support::{keyring, login, login_json, master_key, Vault, ACCOUNT};

const TOKEN: &str = "vendor-access-token-0001";
const NEW_TOKEN: &str = "vendor-access-token-0002";

/// Short stand-ins with the prefixes of real paid keys.
const PAID_KEYS: &[&str] = &[
    "sk-ant-api03-notreal",
    "sk-ant-admin01-notreal",
    "sk-proj-notreal",
    "sk-svcacct-notreal",
    "sk-notreal0000",
    "AIzaNotReal0000",
    "xai-notreal",
];

fn token_of(login: &ValidatedLogin) -> String {
    let text = String::from_utf8(login.expose().to_vec()).expect("the login is JSON");
    [TOKEN, NEW_TOKEN]
        .into_iter()
        .find(|token| text.contains(token))
        .expect("a known token")
        .to_string()
}

fn holder(name: &str) -> Revoker {
    Revoker::Holder(name.to_string())
}

#[tokio::test]
async fn a_stored_login_is_encrypted_and_comes_back_whole() {
    for engine in Engine::ALL {
        let vault = Vault::new();
        vault.enrol(engine, ACCOUNT, TOKEN).await;
        let row = vault.store.sealed_login(engine, ACCOUNT).expect("a row");
        for column in [&row.ciphertext, &row.wrapped_key] {
            let text = String::from_utf8_lossy(column);
            assert!(!text.contains("vendor-access"), "{engine}");
        }
        let issued = vault.issue(engine, "app").await;
        assert_eq!(issued.login.expose(), login(engine, TOKEN).expose());
        assert_eq!(issued.lease.account_id, ACCOUNT);
    }
}

#[test]
fn every_changed_bit_of_a_stored_login_is_detected() {
    let keys = keyring(&["k1", "k2"]);
    let sealed = keys.seal(Engine::Claude, ACCOUNT, b"login").expect("seal");
    let open = |row: &SealedLogin| keys.open(Engine::Claude, ACCOUNT, row).err();
    assert_eq!(open(&sealed), None);

    let columns: [fn(&mut SealedLogin) -> &mut Vec<u8>; 4] = [
        |row| &mut row.wrap_nonce,
        |row| &mut row.wrapped_key,
        |row| &mut row.payload_nonce,
        |row| &mut row.ciphertext,
    ];
    for column in columns {
        let len = column(&mut sealed.clone()).len();
        for bit in 0..len * 8 {
            let mut row = sealed.clone();
            column(&mut row)[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(open(&row), Some(CryptoError::Rejected), "bit {bit}");
        }
        let mut short = sealed.clone();
        column(&mut short).pop();
        assert_eq!(open(&short), Some(CryptoError::Rejected));
        let mut empty = sealed.clone();
        column(&mut empty).clear();
        assert_eq!(open(&empty), Some(CryptoError::Rejected));
    }

    let renamed = SealedLogin {
        key_id: "k2".to_string(),
        ..sealed
    };
    assert_eq!(open(&renamed), Some(CryptoError::Rejected));
}

#[test]
fn a_row_copied_to_another_account_or_engine_does_not_open() {
    let keys = keyring(&["k1"]);
    let sealed = keys.seal(Engine::Claude, "ab", b"login").expect("seal");
    for (engine, account) in [
        (Engine::Claude, "other"),
        (Engine::Claude, "a"),
        (Engine::Codex, "ab"),
    ] {
        let result = keys.open(engine, account, &sealed);
        assert_eq!(result.err(), Some(CryptoError::Rejected), "{engine}");
    }
    // Parts of two rows of the same account do not mix either.
    let other = keys.seal(Engine::Claude, "ab", b"login").expect("seal");
    let mixed = SealedLogin {
        payload_nonce: other.payload_nonce,
        ciphertext: other.ciphertext,
        ..sealed
    };
    let result = keys.open(Engine::Claude, "ab", &mixed);
    assert_eq!(result.err(), Some(CryptoError::Rejected));
}

#[test]
fn two_seals_of_one_login_share_no_value() {
    let keys = keyring(&["k1"]);
    let [a, b] = [(); 2].map(|()| keys.seal(Engine::Grok, ACCOUNT, b"login").expect("seal"));
    assert_ne!(a.wrap_nonce, b.wrap_nonce);
    assert_ne!(a.wrapped_key, b.wrapped_key);
    assert_ne!(a.payload_nonce, b.payload_nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
}

#[test]
fn weak_or_ambiguous_master_keys_are_refused() {
    const GOOD: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let parse = |spec: &str| MasterKeyring::parse(spec).err();
    assert_eq!(parse(&format!("new:{GOOD}, old:{GOOD}")), None);
    assert_eq!(parse(""), Some(CryptoError::NoKey));
    assert_eq!(parse(GOOD), Some(CryptoError::InvalidKey));
    assert_eq!(parse("k1:c2hvcnQ="), Some(CryptoError::InvalidKey));
    let zeros = format!("k1:{}=", "A".repeat(43));
    assert_eq!(parse(&zeros), Some(CryptoError::InvalidKey));
    assert_eq!(
        parse(&format!("bad id:{GOOD}")),
        Some(CryptoError::InvalidKeyId)
    );
    assert_eq!(
        parse(&format!("k1:{GOOD},k1:{GOOD}")),
        Some(CryptoError::DuplicateKeyId("k1".to_string()))
    );
    assert_eq!(
        MasterKeyring::parse(&format!("new:{GOOD},old:{GOOD}"))
            .expect("valid keys")
            .active_key_id(),
        "new"
    );
}

#[test]
fn the_master_keys_come_from_the_environment() {
    const CHILD: &str = "MASTER_KEY_TEST_CHILD";
    let active = MasterKeyring::from_env().map(|keys| keys.active_key_id().to_string());
    if let Ok(expected) = std::env::var(CHILD) {
        assert_eq!(format!("{active:?}"), expected);
        return;
    }
    assert_eq!(active, Err(CryptoError::NoKey));
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    for (value, expected) in [
        (format!("new:{key},old:{key}").into(), "Ok(\"new\")"),
        (OsString::from_vec(vec![0xff]), "Err(InvalidKey)"),
    ] {
        // A second process, so no other test sees the variable.
        let output = Command::new(std::env::current_exe().expect("a path"))
            .args([
                "--exact",
                "custody::the_master_keys_come_from_the_environment",
            ])
            .env(CHILD, expected)
            .env(ENV_CLASS_B_MASTER_KEYS, value)
            .output()
            .expect("the test binary runs");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("1 passed"), "{text}");
    }
}

#[test]
fn a_custody_without_usable_time_limits_is_refused() {
    let good = CustodyConfig::default();
    for bad in [
        CustodyConfig {
            default_ttl: Duration::ZERO,
            ..good
        },
        CustodyConfig {
            default_ttl: good.max_ttl * 2,
            ..good
        },
        CustodyConfig {
            store_timeout: Duration::ZERO,
            ..good
        },
    ] {
        let store = Arc::new(InMemoryClassBStore::new());
        let error = Custody::new(store, keyring(&["k1"]), bad).err();
        assert!(
            matches!(error, Some(ClassBError::InvalidRequest(_))),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn debug_output_and_errors_never_show_a_secret() {
    const KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
    let key = MasterKey::from_bytes("k9", KEY).expect("valid key");
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let issued = vault.issue(Engine::Claude, "app").await;
    let row = vault.store.sealed_login(Engine::Claude, ACCOUNT);
    let shown = format!("{key:?} {:?} {issued:?} {row:?}", keyring(&["k1"]));
    for secret in ["0123456789abcdef", "vendor-access"] {
        assert!(!shown.contains(secret), "{shown}");
    }

    let paid = json!({"claudeAiOauth": {"accessToken": PAID_KEYS[0]}});
    let error = ValidatedLogin::from_value(Engine::Claude, &paid).expect_err("a paid key");
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("notreal"), "{shown}");
}

#[test]
fn a_paid_key_anywhere_in_a_login_is_refused() {
    let refused = |engine, value: &Value| {
        matches!(
            ValidatedLogin::from_value(engine, value),
            Err(ClassBError::Guard(
                GuardError::PaidApiKeyOnOAuthTrack { .. }
            ))
        )
    };
    for engine in Engine::ALL {
        for key in PAID_KEYS {
            assert!(refused(engine, &login_json(engine, key)), "{engine} {key}");
            let mut nested = login_json(engine, TOKEN);
            nested["extra"] = json!([{"note": format!("Bearer {key}")}]);
            assert!(refused(engine, &nested), "{engine} {key} nested");
            let mut name = login_json(engine, TOKEN);
            name[*key] = json!(true);
            assert!(refused(engine, &name), "{engine} {key} as a name");
        }
        // A key without a known prefix is still named as one.
        let mut hex = login_json(engine, TOKEN);
        hex["OPENAI_API_KEY"] = json!("0f0f0f0f0f0f0f0f");
        assert!(refused(engine, &hex), "{engine} named field");
    }
}

#[test]
fn a_login_must_have_the_shape_of_its_cli() {
    for engine in Engine::ALL {
        for bad in [json!({}), json!([]), json!("text"), login_json(engine, " ")] {
            let result = ValidatedLogin::from_value(engine, &bad);
            assert!(
                matches!(result, Err(ClassBError::InvalidLogin(_))),
                "{engine} {bad}"
            );
        }
    }
    let mut api_mode = login_json(Engine::Codex, TOKEN);
    api_mode["auth_mode"] = json!("apikey");
    assert!(ValidatedLogin::from_value(Engine::Codex, &api_mode).is_err());
}

#[tokio::test]
async fn an_account_id_must_be_plain_and_not_a_key() {
    let vault = Vault::new();
    let login = login(Engine::Claude, TOKEN);
    for bad in ["", "a b", "a\nb", "é", &"x".repeat(129), PAID_KEYS[2]] {
        let result = vault.custody.enrol(bad, &login, false).await;
        assert!(result.is_err(), "{bad}");
    }
    for good in ["team/claude:1", "a.b+c_d-e@example.com", &"x".repeat(128)] {
        let result = vault.custody.enrol(good, &login, false).await;
        assert!(result.is_ok(), "{good}");
        assert!(vault.can_lease(Engine::Claude, good).await, "{good}");
    }
}

#[tokio::test]
async fn one_login_has_one_lease_at_a_time() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let issue = |n: usize| {
        let custody = vault.custody.clone();
        tokio::spawn(async move {
            let app = format!("app-{n}");
            custody
                .issue_lease(Engine::Claude, None, &app, None)
                .await
                .is_ok()
        })
    };
    let mut winners = 0;
    for task in (0..16).map(issue).collect::<Vec<_>>() {
        winners += usize::from(task.await.expect("no panic"));
    }
    assert_eq!(winners, 1);
    // Another engine has its own pool.
    let other = vault
        .custody
        .issue_lease(Engine::Codex, None, "app", None)
        .await
        .err();
    assert!(matches!(other, Some(ClassBError::NoLoginAvailable)));
}

#[tokio::test]
async fn the_least_recently_leased_login_goes_first() {
    let vault = Vault::new();
    for account in ["a", "b"] {
        vault.enrol(Engine::Codex, account, TOKEN).await;
    }
    let mut order = Vec::new();
    for _ in 0..4 {
        vault.clock.advance(Duration::from_secs(1));
        let lease = vault.issue(Engine::Codex, "app").await.lease;
        vault
            .custody
            .revoke_lease(Engine::Codex, &lease.lease_id, &holder("app"), None)
            .await
            .expect("the holder ends its lease");
        order.push(lease.account_id);
    }
    assert_eq!(order, ["a", "b", "a", "b"]);
}

#[tokio::test]
async fn only_a_live_lease_renews_and_only_for_its_holder() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let lease = vault.issue(Engine::Claude, "app").await.lease;
    let renew = |engine, name: &'static str, ttl| {
        let (custody, id) = (vault.custody.clone(), lease.lease_id.clone());
        async move { custody.renew_lease(engine, &id, name, ttl, None).await }
    };

    let stranger = renew(Engine::Claude, "other", None).await.err();
    assert!(matches!(stranger, Some(ClassBError::LeaseNotFound)));
    let engine = renew(Engine::Codex, "app", None).await.err();
    assert!(matches!(engine, Some(ClassBError::LeaseNotFound)));

    vault.clock.advance(Duration::from_secs(600));
    let renewed = renew(Engine::Claude, "app", None).await.expect("live");
    assert_eq!(
        renewed.expires_at,
        vault.clock.now() + Duration::from_secs(900)
    );
    // A shorter renewal keeps the later expiry.
    let short = renew(Engine::Claude, "app", Some(Duration::from_secs(1))).await;
    assert_eq!(short.expect("live").expires_at, renewed.expires_at);

    vault.clock.advance(Duration::from_secs(900));
    let late = renew(Engine::Claude, "app", None).await.err();
    assert!(matches!(late, Some(ClassBError::LeaseExpired)));
    assert!(vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn a_lease_length_outside_the_limits_is_refused() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    for secs in [0, 3601, u64::MAX] {
        let ttl = Some(Duration::from_secs(secs));
        let result = vault
            .custody
            .issue_lease(Engine::Claude, None, "app", ttl)
            .await;
        assert!(
            matches!(result, Err(ClassBError::InvalidRequest(_))),
            "{secs}"
        );
    }
    assert!(vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[tokio::test]
async fn a_holder_can_return_a_refreshed_login() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let refreshed = login(Engine::Claude, NEW_TOKEN);
    let first = vault.issue(Engine::Claude, "app").await.lease;
    let ended = vault
        .custody
        .revoke_lease(
            Engine::Claude,
            &first.lease_id,
            &holder("app"),
            Some(&refreshed),
        )
        .await
        .expect("the holder ends its lease");
    assert!(ended.login_stored);
    assert_eq!(ended.lease.state, LeaseState::Revoked);
    assert_eq!(ended.lease.ended_by, Some(EndedBy::Holder));
    let next = vault.issue(Engine::Claude, "app").await;
    assert_eq!(token_of(&next.login), NEW_TOKEN);

    let wrong = login(Engine::Codex, TOKEN);
    let result = vault
        .custody
        .renew_lease(
            Engine::Claude,
            &next.lease.lease_id,
            "app",
            None,
            Some(&wrong),
        )
        .await;
    assert!(matches!(result, Err(ClassBError::InvalidLogin(_))));
}

#[tokio::test]
async fn a_late_login_counts_only_while_nobody_else_has_the_account() {
    let old = login(Engine::Claude, NEW_TOKEN);
    for taken in [false, true] {
        let vault = Vault::new();
        vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
        let first = vault.issue(Engine::Claude, "slow").await.lease;
        vault.clock.advance(Duration::from_secs(901));
        if taken {
            vault.issue(Engine::Claude, "next").await;
        }
        let ended = vault
            .custody
            .revoke_lease(Engine::Claude, &first.lease_id, &holder("slow"), Some(&old))
            .await
            .expect("a late return is not an error");
        assert_eq!(ended.login_stored, !taken);
        vault.clock.advance(Duration::from_secs(901));
        let stored = vault.issue(Engine::Claude, "app").await;
        let expected = if taken { TOKEN } else { NEW_TOKEN };
        assert_eq!(token_of(&stored.login), expected, "taken: {taken}");
    }
}

#[tokio::test]
async fn an_operator_revoke_is_final_and_keeps_the_login_reserved() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let lease = vault.issue(Engine::Claude, "app").await.lease;
    let revoke = |by: Revoker| {
        let (custody, id) = (vault.custody.clone(), lease.lease_id.clone());
        let late = login(Engine::Claude, NEW_TOKEN);
        async move {
            custody
                .revoke_lease(Engine::Claude, &id, &by, Some(&late))
                .await
                .expect("the lease exists")
        }
    };
    let ended = revoke(Revoker::Operator).await;
    assert!(!ended.login_stored);
    assert_eq!(ended.lease.ended_by, Some(EndedBy::Operator));
    assert!(!revoke(holder("app")).await.login_stored);
    let renewed = vault
        .custody
        .renew_lease(Engine::Claude, &lease.lease_id, "app", None, None)
        .await
        .err();
    assert!(matches!(renewed, Some(ClassBError::LeaseRevoked)));

    // The former holder may still run its CLI, so nobody else gets the login before the expiry.
    assert!(!vault.can_lease(Engine::Claude, ACCOUNT).await);
    vault.clock.advance(Duration::from_secs(901));
    let next = vault.issue(Engine::Claude, "app").await;
    assert_eq!(token_of(&next.login), TOKEN);
}

#[tokio::test]
async fn a_new_enrolment_needs_consent_to_end_a_lease() {
    let vault = Vault::new();
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let lease = vault.issue(Engine::Claude, "app").await.lease;
    let fresh = login(Engine::Claude, NEW_TOKEN);
    let refused = vault.custody.enrol(ACCOUNT, &fresh, false).await;
    assert!(matches!(refused, Err(ClassBError::LoginInUse)));

    vault
        .custody
        .enrol(ACCOUNT, &fresh, true)
        .await
        .expect("the owner agreed");
    let old = vault
        .store
        .find_lease(Engine::Claude, &lease.lease_id)
        .await
        .expect("the store works")
        .expect("the lease row stays");
    assert_eq!(old.ended_by, Some(EndedBy::Operator));
    let next = vault.issue(Engine::Claude, "app").await;
    assert_eq!(token_of(&next.login), NEW_TOKEN);
}

#[tokio::test]
async fn a_key_rotation_keeps_every_login_readable() {
    let vault = Vault::with_keys(keyring(&["old"]));
    for engine in Engine::ALL {
        vault.enrol(engine, ACCOUNT, TOKEN).await;
    }
    let config = *vault.custody.config();
    let custody = |keys: &[&str]| {
        gateway_runner::Custody::new(vault.store.clone(), keyring(keys), config).expect("valid")
    };
    let rotating = custody(&["new", "old"]);
    assert_eq!(rotating.rewrap().await.expect("both keys"), 4);
    assert_eq!(rotating.rewrap().await.expect("both keys"), 0);
    let issued = custody(&["new"])
        .issue_lease(Engine::Grok, None, "app", None)
        .await
        .expect("the old key is no longer needed");
    assert_eq!(token_of(&issued.login), TOKEN);
}

#[tokio::test]
async fn a_login_that_cannot_be_opened_is_not_left_leased() {
    let vault = Vault::with_keys(keyring(&["lost"]));
    vault.enrol(Engine::Claude, ACCOUNT, TOKEN).await;
    let config = *vault.custody.config();
    let other = gateway_runner::Custody::new(vault.store.clone(), keyring(&["k1"]), config)
        .expect("valid configuration");
    let result = other.issue_lease(Engine::Claude, None, "app", None).await;
    let expected = CryptoError::UnknownKey("lost".to_string());
    assert!(matches!(result, Err(ClassBError::Crypto(err)) if err == expected));
    assert!(vault.can_lease(Engine::Claude, ACCOUNT).await);
}

#[test]
fn a_keyring_refuses_a_repeated_key_id() {
    let result = MasterKeyring::new(master_key("k1"), vec![master_key("k1")]);
    assert!(matches!(result, Err(CryptoError::DuplicateKeyId(_))));
}

#[test]
fn the_migration_is_idempotent_and_stores_no_plaintext_column() {
    let sql = CLASS_B_SCHEMA_SQL;
    for table in ["encrypted_credentials", "class_b_leases", "runner_sessions"] {
        let create = format!("CREATE TABLE IF NOT EXISTS {table}");
        assert!(sql.contains(&create), "{table}");
    }
    for create in ["CREATE TABLE", "CREATE INDEX", "CREATE UNIQUE INDEX"] {
        let guarded = format!("{create} IF NOT EXISTS");
        assert_eq!(sql.matches(create).count(), sql.matches(&guarded).count());
    }
    let columns = sql.lines().filter(|line| !line.starts_with("--"));
    for line in columns {
        for word in ["login", "access_token", "refresh_token", "prompt"] {
            assert!(!line.contains(word), "{line}");
        }
    }
}
