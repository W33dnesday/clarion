use clarion_schema::{CapsLock, CrateCapEntry, Effect, SCHEMA_VERSION};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapLookup {
    Known(Vec<Effect>),
    Unverified(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsCheckReport {
    pub mismatches: Vec<String>,
    pub unverified_crates: Vec<String>,
    pub ok: bool,
}

/// Built-in minimal authoritative capability baseline for `core` / `alloc` / `std`.
pub fn lookup_builtin_std_effects(def_path: &str) -> Option<Vec<Effect>> {
    let normalized = def_path.trim_start_matches("::");
    let stripped = normalized.trim_start_matches('<');
    let root = stripped.split("::").next().unwrap_or("");
    if !matches!(root, "core" | "alloc" | "std") {
        return None;
    }

    let mut effects = BTreeSet::new();

    // Panicking runtime entrypoints & indexing operations
    if normalized.starts_with("core::panicking::")
        || normalized.starts_with("std::panicking::")
        || normalized.starts_with("std::rt::begin_panic")
        || normalized.starts_with("alloc::raw_vec::handle_error")
        || normalized.contains("::expect_failed")
        || normalized.contains("::unwrap_failed")
        || normalized.contains("::slice_index_fail")
        || normalized.contains("::slice_start_index_len_fail")
        || normalized.contains("::slice_end_index_len_fail")
        || normalized.contains("::Index::index")
        || normalized.contains("::IndexMut::index_mut")
        || (normalized.contains("ops::Index<") && normalized.ends_with(">::index"))
        || (normalized.contains("ops::IndexMut<") && normalized.ends_with(">::index_mut"))
        || normalized.ends_with("::unwrap")
        || normalized.ends_with("::expect")
    {
        effects.insert(Effect::PanicRisk);
    }

    // Filesystem
    if normalized.starts_with("std::fs::")
        || normalized.starts_with("std::sys::fs::")
        || normalized.contains("::fs::File::")
        || normalized.starts_with("std::path::Path::exists")
        || normalized.starts_with("std::path::Path::metadata")
        || normalized.starts_with("std::path::Path::canonicalize")
        || normalized.starts_with("std::path::Path::read_dir")
    {
        effects.insert(Effect::Fs);
    }

    // Network
    if normalized.starts_with("std::net::") || normalized.starts_with("std::sys::net::") {
        effects.insert(Effect::Net);
    }

    // Clock / sleep
    if normalized.starts_with("std::time::SystemTime::now")
        || normalized.starts_with("std::time::Instant::now")
        || normalized.starts_with("std::thread::sleep")
    {
        effects.insert(Effect::Clock);
    }

    // Env / process execution
    if normalized.starts_with("std::env::") || normalized.starts_with("std::process::") {
        effects.insert(Effect::Env);
    }

    // Shared mutable state / interior mutability primitives
    if normalized.starts_with("core::sync::atomic::")
        || normalized.starts_with("std::sync::atomic::")
        || normalized.starts_with("std::sync::mutex::")
        || normalized.starts_with("std::sync::Mutex::")
        || normalized.starts_with("std::sync::rwlock::")
        || normalized.starts_with("std::sync::RwLock::")
        || normalized.starts_with("std::sync::once_lock::")
        || normalized.starts_with("std::sync::OnceLock::")
        || normalized.starts_with("core::cell::")
        || normalized.starts_with("std::thread::LocalKey::")
    {
        effects.insert(Effect::SharedState);
    }

    Some(effects.into_iter().collect())
}

pub fn lookup_callee_effects(caps: &CapsLock, def_path: &str) -> CapLookup {
    if let Some(builtin) = lookup_builtin_std_effects(def_path) {
        return CapLookup::Known(builtin);
    }

    let normalized = def_path.trim_start_matches("::");
    let crate_prefix = normalized.split("::").next().unwrap_or("");
    let crate_prefix_dash = crate_prefix.replace('_', "-");

    for entry in &caps.crates {
        if let Some(ov) = entry.overrides.get(normalized) {
            if ov.tier == "tier3_unverified" {
                return CapLookup::Unverified(normalized.to_string());
            }
            let parsed: Vec<Effect> = ov
                .effects
                .iter()
                .filter_map(|t| Effect::from_tag(t))
                .collect();
            return CapLookup::Known(parsed);
        }
        let entry_norm = entry.name.replace('-', "_");
        if entry_norm == crate_prefix || entry.name == crate_prefix_dash {
            if entry.default_tier == "tier0_verified_pure"
                || entry.default_tier == "tier1_audited_pure"
            {
                return CapLookup::Known(vec![]);
            }
            return CapLookup::Unverified(normalized.to_string());
        }
    }

    CapLookup::Unverified(normalized.to_string())
}

pub fn load_caps_lock(path: &Path) -> Result<CapsLock, String> {
    if !path.exists() {
        return Ok(CapsLock::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    toml::from_str(&content).map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

pub fn save_caps_lock(path: &Path, caps: &CapsLock) -> Result<(), String> {
    let serialized = toml::to_string_pretty(caps)
        .map_err(|e| format!("failed to serialize clarion.caps.lock: {e}"))?;
    fs::write(path, serialized).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

#[derive(Debug, Deserialize)]
struct CargoLockFile {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
}

pub fn generate_initial_caps_lock(cargo_lock_path: &Path) -> Result<CapsLock, String> {
    let mut caps = CapsLock {
        schema_version: SCHEMA_VERSION,
        crates: Vec::new(),
    };
    if !cargo_lock_path.exists() {
        return Ok(caps);
    }
    let lock_text = fs::read_to_string(cargo_lock_path)
        .map_err(|e| format!("failed to read {}: {e}", cargo_lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&lock_text)
        .map_err(|e| format!("failed to parse {}: {e}", cargo_lock_path.display()))?;

    for pkg in parsed.package {
        if pkg.source.is_some() {
            caps.crates.push(CrateCapEntry {
                name: pkg.name,
                version: pkg.version,
                checksum: pkg.checksum.unwrap_or_else(|| "none".to_string()),
                default_tier: "tier3_unverified".to_string(),
                overrides: BTreeMap::new(),
            });
        }
    }
    Ok(caps)
}

pub fn verify_caps_against_cargo_lock(
    caps: &CapsLock,
    cargo_lock_path: &Path,
) -> Result<CapsCheckReport, String> {
    let mut mismatches = Vec::new();
    let mut unverified_crates = Vec::new();

    if !cargo_lock_path.exists() {
        if !caps.crates.is_empty() {
            mismatches.push(format!(
                "Cargo.lock missing at {}, cannot validate {} capability entries",
                cargo_lock_path.display(),
                caps.crates.len()
            ));
        }
        return Ok(CapsCheckReport {
            ok: mismatches.is_empty(),
            mismatches,
            unverified_crates,
        });
    }

    let lock_text = fs::read_to_string(cargo_lock_path)
        .map_err(|e| format!("failed to read {}: {e}", cargo_lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&lock_text)
        .map_err(|e| format!("failed to parse {}: {e}", cargo_lock_path.display()))?;

    let mut lock_map: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    let mut external_pkgs = BTreeSet::new();
    for pkg in &parsed.package {
        lock_map.insert(
            (pkg.name.clone(), pkg.version.clone()),
            pkg.checksum.clone(),
        );
        if pkg.source.is_some() {
            external_pkgs.insert(format!("{}@{}", pkg.name, pkg.version));
        }
    }

    let mut tracked_keys = BTreeSet::new();
    for entry in &caps.crates {
        let key = (entry.name.clone(), entry.version.clone());
        tracked_keys.insert(format!("{}@{}", entry.name, entry.version));
        match lock_map.get(&key) {
            None => {
                mismatches.push(format!(
                    "crate {}@{} declared in clarion.caps.lock is not present in Cargo.lock",
                    entry.name, entry.version
                ));
            }
            Some(actual_checksum) => {
                if entry.checksum != "local" {
                    let actual = actual_checksum.as_deref().unwrap_or("none");
                    if actual != entry.checksum {
                        mismatches.push(format!(
                            "checksum mismatch for {}@{}: caps.lock has '{}', Cargo.lock has '{}'",
                            entry.name, entry.version, entry.checksum, actual
                        ));
                    }
                }
            }
        }
    }

    for ext in external_pkgs {
        if !tracked_keys.contains(&ext) {
            unverified_crates.push(ext);
        }
    }

    Ok(CapsCheckReport {
        ok: mismatches.is_empty(),
        mismatches,
        unverified_crates,
    })
}
