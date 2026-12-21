use super::*;

const HOMELAB: &str = r#"
profile = "personal"
data_dir = "/var/lib/cryptiom"

[tls]
mode = "private"
hosts = ["chat.home.lan", "192.168.1.10"]

[identity]
listen = "0.0.0.0:7442"
registration = { policy = "invite-only" }

[guild]
listen = "0.0.0.0:7443"
realms = { policy = "allowlist", realms = [] }
"#;

fn homelab_with_realm() -> String {
    HOMELAB.replace("realms = []", &format!("realms = [{{ realm_address = \"{}\", public_key = \"{}\" }}]", "realm.example:7443", "cd".repeat(32)))
}

#[test]
fn a_homelab_config_parses_with_sensible_defaults() {
    let c = Config::parse(&homelab_with_realm()).unwrap();
    assert_eq!(c.profile, Profile::Personal);
    assert_eq!(c.guild_db(), PathBuf::from("/var/lib/cryptiom/guild.db"));
    assert_ne!(c.guild_db(), c.identity_db(), "identity and guild data are separate files");
    assert_eq!(c.logging, Logging { level: "info".into(), log_ip_prefixes: false }, "IP logging is off by default");
    assert!(matches!(c.tls, Tls::Private { ref hosts } if hosts.len() == 2));
}

#[test]
fn email_sms_and_other_unknown_settings_are_rejected_not_ignored() {
    for extra in ["email = \"admin@example.com\"", "smtp_host = \"mail.example.com\"", "sms_gateway = \"x\"", "phone_verification = true"] {
        let text = format!("{extra}\n{}", homelab_with_realm());
        assert!(matches!(Config::parse(&text), Err(ConfigError::Parse(_))), "{extra}");
    }
    let nested = homelab_with_realm().replace("[identity]\n", "[identity]\nemail_recovery = true\n");
    assert!(matches!(Config::parse(&nested), Err(ConfigError::Parse(_))));
}

#[test]
fn validation_catches_unsafe_or_unsupported_setups() {
    // A standalone Guild Server with an empty allowlist trusts nobody; all-in-one trusts its own realm.
    assert!(Config::parse(HOMELAB).is_ok(), "identity + guild together: the co-located realm is trusted automatically");
    let standalone = HOMELAB.replace("[identity]\nlisten = \"0.0.0.0:7442\"\nregistration = { policy = \"invite-only\" }\n", "");
    assert!(matches!(Config::parse(&standalone), Err(ConfigError::Invalid(m)) if m.contains("trusts nobody")));
    let with_realm = standalone.replace("realms = []", &format!("realms = [{{ realm_address = \"{}\", public_key = \"{}\" }}]", "realm.example:7443", "cd".repeat(32)));
    assert!(matches!(Config::parse(&with_realm), Err(ConfigError::Invalid(m)) if m.contains("identity_sources")), "a standalone guild must be told where to verify logins");
    let sourced = format!("{with_realm}\n[[guild.identity_sources]]\nrealm_address = \"{}\"\naddress = \"id.lan:7442\"\nroot_cert_file = \"/r.der\"\ninstallation_public_key = \"{}\"\n", "realm.example:7443", "ef".repeat(32));
    assert!(Config::parse(&sourced).is_ok(), "{:?}", Config::parse(&sourced));
    let ok = homelab_with_realm();
    assert!(matches!(Config::parse(&ok.replace("realm.example:7443", "not a realm")), Err(ConfigError::Invalid(_))), "bad realm address");
    assert!(matches!(Config::parse(&ok.replace("personal", "organization")), Err(ConfigError::Invalid(m)) if m.contains("PostgreSQL")), "multi-process needs shared state");
    assert!(matches!(Config::parse(&ok.replace("[\"chat.home.lan\", \"192.168.1.10\"]", "[]")), Err(ConfigError::Invalid(_))));
    assert!(matches!(Config::parse(&ok.replace("invite-only\" }", "open\", pow_bits = 0, per_prefix_per_day = 3 }")), Err(ConfigError::Invalid(_))));
    let neither = "profile = \"personal\"\ndata_dir = \"/x\"\n[tls]\nmode = \"private\"\nhosts = [\"a\"]\n";
    assert!(matches!(Config::parse(neither), Err(ConfigError::Invalid(_))));
    assert!(matches!(Config::parse(&ok.replace("data_dir", "data_directory")), Err(ConfigError::Parse(_))));
    let loud = format!("{ok}\n[logging]\nlevel = \"verbose\"\n");
    assert!(matches!(Config::parse(&loud), Err(ConfigError::Invalid(_))));
}

#[test]
fn open_realm_policy_and_public_tls_are_accepted() {
    let t = r#"
profile = "small-community"
data_dir = "/d"
[tls]
mode = "public"
cert_file = "/c.pem"
key_file = "/k.pem"
hosts = ["chat.example.org"]
[guild]
listen = "127.0.0.1:7443"
realms = { policy = "open" }
[[guild.identity_sources]]
realm_address = "realm.example:7443"
address = "id.lan:7442"
root_cert_file = "/r.der"
installation_public_key = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
[logging]
level = "debug"
log_ip_prefixes = true
"#;
    let c = Config::parse(t).unwrap();
    assert!(c.logging.log_ip_prefixes && c.identity.is_none());
    assert!(!c.profile.is_multi_process());
}

#[test]
fn the_example_configs_are_valid() {
    for (name, text) in [("dev", include_str!("../../../../deploy/examples/dev.toml")), ("home-lan", include_str!("../../../../deploy/examples/home-lan.toml"))] {
        let c = Config::parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(c.validate().is_ok(), "{name}");
    }
    let home = Config::parse(include_str!("../../../../deploy/examples/home-lan.toml")).unwrap();
    assert!(matches!(&home.tls, Tls::Private { hosts } if hosts.len() == 2), "a home server advertises its local and public names");
}

#[test]
fn a_guild_can_learn_its_realm_from_a_link() {
    let base = "profile = \"personal\"\ndata_dir = \"/x\"\n[tls]\nmode = \"private\"\nhosts = [\"a\"]\n[guild]\nlisten = \"0.0.0.0:7443\"\n";
    let open = format!("{base}realms = {{ policy = \"open\", denied = [] }}\nrealm_links = [\"cryptiom://server/abc\"]\n");
    assert!(Config::parse(&open).is_ok(), "an open guild needs no list, and a link is accepted");
    let bad = format!("{base}realms = {{ policy = \"open\" }}\nrealm_links = [\"https://example.org\"]\n");
    assert!(Config::parse(&bad).is_err(), "only enrollment links are accepted");
    let allow_none = format!("{base}realms = {{ policy = \"allowlist\", realms = [] }}\n");
    assert!(Config::parse(&allow_none).is_err(), "an allowlist with nothing and no way to find a realm trusts nobody");
}
