// SPDX-License-Identifier: MPL-2.0

#![recursion_limit = "256"]

use serde::{Deserialize, Deserializer};

pub mod androiddns;
pub mod androidvpn;
pub mod api;
pub mod appconfig;
pub mod auth;
pub mod autostart;
pub mod config;
pub mod crypto;
pub mod embedded;
pub mod fileutil;
pub mod installer;
pub mod keyring;
pub mod orchestrator;
pub mod ruleset;
pub mod singbox;
pub mod storage;
pub mod systemproxy;
pub mod tun;
pub mod version;
pub mod xray;

/// Deserializes JSON `null` as `T::default()`, matching Go `encoding/json`
/// behavior where nil slices/maps marshal as `null`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
