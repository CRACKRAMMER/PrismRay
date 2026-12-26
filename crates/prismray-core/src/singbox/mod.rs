// SPDX-License-Identifier: MPL-2.0

pub mod clashapi;
pub mod compiler;
pub mod dns;
pub mod inbounds;
pub mod outbounds;
pub mod route;
pub mod system_mesh;

pub use clashapi::{
    ClashClient, ConnectionItem, ConnectionMetadata, ConnectionsSnapshot, DelayHistory,
    ProxiesResponse, ProxyInfo, TrafficFrame,
};

pub use compiler::{
    compile, effective_load_balance_shards, group_uses_any_native_load_balance,
    group_uses_native_load_balance, group_uses_native_load_balance_v2, CompileInput, CompileOutput,
    InterfaceDirectSubnet,
};
pub use outbounds::{
    cronet_available, format_go_duration, group_auto_tag, group_lb_tag, group_scoped_node_tag,
    group_tag, is_internal_lb_tag, lb_shard_selector_tag, node_tag, parse_go_duration,
    parse_internal_group_tag, parse_lb_shard_selector_tag, validate_all_detours,
    validate_detour_target, validate_group_detour_target, validate_group_interval,
    ANDROID_APP_INBOUND_TAG, ANDROID_APP_OTHER_USER, BLOCK_OUTBOUND_TAG, INTERNAL_AUTO_PREFIX,
    INTERNAL_LB_PREFIX, INTERNAL_SHARD_PREFIX, LINUX_AUTO_REDIRECT_OUTPUT_MARK,
    MAX_LOAD_BALANCE_SHARDS, MAX_LOAD_BALANCE_SHARDS_LIMIT,
};
pub use route::{build_domain_hash_bucket_regexes, domain_hash_shard_index};
pub use system_mesh::{
    detect_system_tailscale, detect_system_zerotier, detect_tun_exclude_interfaces,
    SystemTailscaleInfo, SystemZeroTierInfo,
};
