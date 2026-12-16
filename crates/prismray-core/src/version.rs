// SPDX-License-Identifier: MPL-2.0

/// Canonical PrismRay application version.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// HTTP User-Agent string reported by PrismRay backend requests.
pub const USER_AGENT: &str = concat!("PrismRay/", env!("CARGO_PKG_VERSION"));
