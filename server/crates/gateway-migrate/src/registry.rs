//! The `identities.json` account registry of one legacy provider, and its pool rules.
//!
//! Only names and pool membership are read. Labels, folders, environment variables and descriptions
//! never leave this module.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::catalog::LegacyProvider;
use crate::error::MigrateError;
use crate::legacy::decode;

const REGISTRY_VERSION: u32 = 1;

/// The registries of a source, by legacy provider name.
pub type Registries = BTreeMap<String, Registry>;

#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    version: u32,
    identities: Vec<Identity>,
}

/// An account, or a pool of accounts when `swap_pool` is present.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub name: String,
    config_dir: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    retired: bool,
    swap_pool: Option<SwapPool>,
}

#[derive(Debug, Clone, Deserialize)]
struct SwapPool {
    accounts: Vec<String>,
    #[serde(default)]
    disallowed: Vec<String>,
}

/// Where the legacy gateway would look for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement<'a> {
    Pool(&'a str),
    /// The provider has pools and none of them lists the account. Only a pinned app reaches it.
    Unpooled,
    /// The provider has no pool record, so every account serves every pool app.
    ProviderWide,
}

impl Registry {
    pub fn parse(json: &str) -> Result<Self, String> {
        let registry: Self = decode(json)?;
        if registry.version != REGISTRY_VERSION {
            return Err(format!("version {} is not supported", registry.version));
        }
        Ok(registry)
    }

    /// Active accounts in registry order.
    pub fn accounts(&self) -> impl Iterator<Item = &Identity> {
        self.identities
            .iter()
            .filter(|identity| !identity.retired && identity.swap_pool.is_none())
    }

    /// Active pools. Of two pools that share a folder, the legacy gateway uses only the first.
    pub fn pools(&self) -> Vec<&Identity> {
        let mut folders = Vec::new();
        let mut pools = Vec::new();
        for identity in &self.identities {
            if identity.retired || identity.swap_pool.is_none() {
                continue;
            }
            let folder: Vec<&str> = path_segments(&identity.config_dir).collect();
            if !folders.contains(&folder) {
                folders.push(folder);
                pools.push(identity);
            }
        }
        pools
    }

    /// The active account that a name or an alias stands for.
    pub fn account(&self, key: &str) -> Option<&Identity> {
        self.accounts()
            .find(|identity| identity.name == key || identity.aliases.iter().any(|a| a == key))
    }

    /// The pools that may use `account`, in registry order.
    pub fn pools_of(&self, account: &Identity) -> Vec<&str> {
        self.pools()
            .into_iter()
            .filter(|pool| {
                pool.swap_pool.iter().any(|members| {
                    members
                        .accounts
                        .iter()
                        .filter(|key| !members.disallowed.contains(key))
                        .any(|key| self.account(key).is_some_and(|m| m.name == account.name))
                })
            })
            .map(|pool| pool.name.as_str())
            .collect()
    }

    pub fn placement(&self, account: &Identity) -> Placement<'_> {
        // Retired pools count here: a provider whose pools are all retired has no pool members.
        if self
            .identities
            .iter()
            .all(|identity| identity.swap_pool.is_none())
        {
            return Placement::ProviderWide;
        }
        self.pools_of(account)
            .first()
            .map_or(Placement::Unpooled, |pool| Placement::Pool(pool))
    }
}

fn path_segments(path: &str) -> impl Iterator<Item = &str> {
    path.split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
}

/// Reads `<legacy provider>.json` files. A missing folder is not an error: the caller decides.
pub fn read_registries(dir: &Path) -> Result<Registries, MigrateError> {
    let unreadable = |path: &Path, reason: String| {
        MigrateError::Source(format!("cannot read {}: {reason}", path.display()))
    };
    let mut registries = Registries::new();
    for entry in std::fs::read_dir(dir).map_err(|err| unreadable(dir, err.to_string()))? {
        let path = entry
            .map_err(|err| unreadable(dir, err.to_string()))?
            .path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let provider = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(LegacyProvider::find)
            .ok_or_else(|| {
                unreadable(
                    &path,
                    "the file name is not a legacy provider name".to_string(),
                )
            })?;
        let json =
            std::fs::read_to_string(&path).map_err(|err| unreadable(&path, err.to_string()))?;
        let registry = Registry::parse(&json).map_err(|reason| unreadable(&path, reason))?;
        registries.insert(provider.name.to_string(), registry);
    }
    Ok(registries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(identities: &str) -> Registry {
        Registry::parse(&format!(r#"{{"version":1,"identities":[{identities}]}}"#)).unwrap()
    }

    fn placement<'a>(registry: &'a Registry, name: &str) -> Placement<'a> {
        registry.placement(registry.account(name).unwrap())
    }

    const TWO_ACCOUNTS: &str = r#"
        {"name":"one","label":"x","configDir":"~/.one","aliases":["uno"]},
        {"name":"two","label":"x","configDir":"~/.two"},
        {"name":"old","label":"x","configDir":"~/.old","retired":true}"#;

    #[test]
    fn without_a_pool_record_every_account_serves_every_pool_app() {
        let registry = registry(TWO_ACCOUNTS);
        assert_eq!(registry.accounts().count(), 2);
        assert_eq!(placement(&registry, "two"), Placement::ProviderWide);
    }

    #[test]
    fn members_resolve_through_aliases_and_respect_the_exclusion_list() {
        let registry = registry(&format!(
            r#"{TWO_ACCOUNTS},
            {{"name":"main","label":"x","configDir":"/p","swapPool":{{"accounts":["uno","two"],"disallowed":["two"]}}}}"#
        ));
        assert_eq!(placement(&registry, "one"), Placement::Pool("main"));
        assert_eq!(placement(&registry, "two"), Placement::Unpooled);
    }

    #[test]
    fn a_retired_pool_never_widens_access_to_every_account() {
        let registry = registry(&format!(
            r#"{TWO_ACCOUNTS},
            {{"name":"main","label":"x","configDir":"/p","retired":true,"swapPool":{{"accounts":["one","two"]}}}}"#
        ));
        assert!(registry.pools().is_empty());
        assert_eq!(placement(&registry, "one"), Placement::Unpooled);
    }

    #[test]
    fn the_first_of_two_pools_with_one_folder_wins() {
        let registry = registry(&format!(
            r#"{TWO_ACCOUNTS},
            {{"name":"a","label":"x","configDir":"/p/q/","swapPool":{{"accounts":["one"]}}}},
            {{"name":"b","label":"x","configDir":"/p/./q","swapPool":{{"accounts":["one","two"]}}}}"#
        ));
        assert_eq!(registry.pools().len(), 1);
        assert_eq!(placement(&registry, "two"), Placement::Unpooled);
    }

    #[test]
    fn another_registry_version_is_refused() {
        let err = Registry::parse(r#"{"version":2,"identities":[]}"#).unwrap_err();
        assert_eq!(err, "version 2 is not supported");
    }
}
