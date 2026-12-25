//! Price files on disk.

use std::path::Path;

use gateway_core::{ConfigError, ProviderKind};
use gateway_metering::{PriceCatalog, Usage};

#[test]
fn a_price_file_has_the_format_of_its_name() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let json = r#"{"prices": [{"provider": "openai", "models": ["m"], "rates": [{"unit": "request", "usd_micros": 3, "per": 1}]}]}"#;
    let toml = r#"prices = [{ provider = "openai", models = ["m"], rates = [{ unit = "request", usd_micros = 3, per = 1 }] }]"#;
    for (format, text) in [("json", json), ("toml", toml)] {
        let path = dir.join(format!("prices-{}.{format}", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let catalog = PriceCatalog::empty().overlay_file(&path);
        std::fs::remove_file(&path).unwrap();
        let cost = catalog
            .unwrap()
            .cost(ProviderKind::OpenAi, "m", &Usage::default());
        assert_eq!((cost.usd_micros, cost.unpriced), (3, None));
        assert!(matches!(
            PriceCatalog::empty().overlay_file(&path),
            Err(ConfigError::Io { .. })
        ));
    }
}
