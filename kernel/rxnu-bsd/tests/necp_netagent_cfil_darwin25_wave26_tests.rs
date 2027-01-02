#![forbid(unsafe_code)]

//! Wave 26 Track 6 (Phase 159) — Darwin 25 `necp.h`, `network_agent.h`,
//! and `content_filter.h` parity tests.

use core::mem::size_of;
use rxnu_bsd::content_filter_cfil_consts::*;
use rxnu_bsd::necp_consts::*;

#[test]
fn necp_control_name_trie_flags_and_packet_types_match_darwin25() {
    assert_eq!(NECP_CONTROL_NAME, "com.apple.net.necp_control");
    assert_eq!(NECP_DOMAIN_TRIE_FLAG_REVERSE_SEARCH, 0x1);
    assert_eq!(NECP_DOMAIN_TRIE_FLAG_ALLOW_PARTIAL_MATCH, 0x2);
    assert_eq!(NECP_PACKET_TYPE_POLICY_ADD, 1);
    assert_eq!(NECP_PACKET_TYPE_POLICY_GET, 2);
    assert_eq!(NECP_PACKET_TYPE_POLICY_DELETE, 3);
    assert_eq!(NECP_PACKET_TYPE_POLICY_APPLY_ALL, 4);
    assert_eq!(NECP_PACKET_TYPE_POLICY_LIST_ALL, 5);
    assert_eq!(NECP_PACKET_TYPE_POLICY_DELETE_ALL, 6);
    assert_eq!(NECP_PACKET_TYPE_SET_SESSION_PRIORITY, 7);
    assert_eq!(NECP_PACKET_TYPE_LOCK_SESSION_TO_PROC, 8);
    assert_eq!(NECP_PACKET_TYPE_REGISTER_SERVICE, 9);
    assert_eq!(NECP_PACKET_TYPE_UNREGISTER_SERVICE, 10);
    assert_eq!(NECP_PACKET_TYPE_POLICY_DUMP_ALL, 11);
}

#[test]
fn necp_session_actions_and_priorities_match_darwin25() {
    assert_eq!(NECP_SESSION_ACTION_REGISTER_SERVICE, 9);
    assert_eq!(NECP_SESSION_ACTION_UNREGISTER_SERVICE, 10);
    assert_eq!(NECP_SESSION_ACTION_POLICY_DUMP_ALL, 11);
    assert_eq!(NECP_SESSION_ACTION_ADD_DOMAIN_FILTER, 12);
    assert_eq!(NECP_SESSION_ACTION_REMOVE_DOMAIN_FILTER, 13);
    assert_eq!(NECP_SESSION_ACTION_REMOVE_ALL_DOMAIN_FILTERS, 14);
    assert_eq!(NECP_SESSION_ACTION_ADD_DOMAIN_TRIE, 15);
    assert_eq!(NECP_SESSION_ACTION_REMOVE_DOMAIN_TRIE, 16);
    assert_eq!(NECP_SESSION_ACTION_REMOVE_ALL_DOMAIN_TRIES, 17);
    assert_eq!(NECP_SESSION_ACTION_TRIE_DUMP_ALL, 18);

    assert_eq!(NECP_SESSION_PRIORITY_UNKNOWN, 0);
    assert_eq!(NECP_SESSION_PRIORITY_CONTROL, 1);
    assert_eq!(NECP_SESSION_PRIORITY_CONTROL_1, 2);
    assert_eq!(NECP_DARWIN25_SESSION_PRIORITY_PRIVILEGED_TUNNEL, 3);
    assert_eq!(NECP_DARWIN25_SESSION_PRIORITY_HIGH, 4);
    assert_eq!(NECP_SESSION_PRIORITY_HIGH_1, 5);
    assert_eq!(NECP_SESSION_PRIORITY_HIGH_2, 6);
    assert_eq!(NECP_SESSION_PRIORITY_HIGH_3, 7);
    assert_eq!(NECP_SESSION_PRIORITY_HIGH_4, 8);
    assert_eq!(NECP_SESSION_PRIORITY_HIGH_RESTRICTED, 9);
    assert_eq!(NECP_DARWIN25_SESSION_PRIORITY_DEFAULT, 10);
    assert_eq!(NECP_DARWIN25_SESSION_PRIORITY_LOW, 11);
    assert_eq!(NECP_SESSION_NUM_PRIORITIES, 11);
}

#[test]
fn necp_conditions_results_and_client_tlvs_match_darwin25() {
    assert_eq!(NECP_POLICY_CONDITION_REAL_APPLICATION, 2);
    assert_eq!(NECP_POLICY_CONDITION_ENTITLEMENT, 5);
    assert_eq!(NECP_POLICY_CONDITION_FLOW_IS_LOOPBACK, 31);
    assert_eq!(NECP_POLICY_CONDITION_DOMAIN_FILTER, 38);
    assert_eq!(NECP_POLICY_CONDITION_BOUND_INTERFACE_FLAGS, 43);
    assert_eq!(NECP_POLICY_CONDITION_FLAGS_NEGATIVE, 0x01);
    assert_eq!(NECP_POLICY_CONDITION_FLAGS_EXACT, 0x02);

    assert_eq!(NECP_POLICY_RESULT_PASS, 1);
    assert_eq!(NECP_POLICY_RESULT_DROP, 3);
    assert_eq!(NECP_POLICY_RESULT_SOCKET_SCOPED, 12);
    assert_eq!(NECP_POLICY_RESULT_USE_NETAGENT, 14);
    assert_eq!(NECP_POLICY_RESULT_REMOVE_NETAGENT_TYPE, 19);
    assert_eq!(NECP_POLICY_RESULT_MAX, 19);

    assert_eq!(NECP_CLIENT_PARAMETER_PROHIBIT_INTERFACE, 100);
    assert_eq!(NECP_CLIENT_PARAMETER_REQUIRE_AGENT_TYPE, 113);
    assert_eq!(NECP_CLIENT_PARAMETER_FLAGS, 250);
    assert_eq!(NECP_CLIENT_PARAMETER_EXTENDED_FLAGS, 252);
    assert_eq!(NECP_CLIENT_PARAMETER_FLAG_PROHIBIT_COMPANION, 0x8000_0000);
    assert_eq!(NECP_CLIENT_RESULT_NETAGENT, 6);
    assert_eq!(NECP_CLIENT_RESULT_FLOW_ID, 16);
    assert_eq!(NECP_CLIENT_RESULT_FLAG_LINK_HEURISTICS, 0x0020_0000);
    assert_eq!(NECP_CLIENT_RESULT_REASON_ULTRA_CONSTRAINED_NOT_ALLOWED, 6);
}

#[test]
fn netagent_constants_and_flags_match_darwin25() {
    assert_eq!(NETAGENT_CONTROL_NAME, "com.apple.net.netagent");
    assert_eq!(NETAGENT_DOMAINSIZE, 32);
    assert_eq!(NETAGENT_TYPESIZE, 32);
    assert_eq!(NETAGENT_DESCSIZE, 128);
    assert_eq!(NETAGENT_MAX_DATA_SIZE, 4096);
    assert_eq!(NETAGENT_MAX_TOKEN_COUNT, 256);

    assert_eq!(NETAGENT_MESSAGE_TYPE_REGISTER, 1);
    assert_eq!(NETAGENT_MESSAGE_TYPE_UPDATE_NEXUS, 16);
    assert_eq!(NETAGENT_MESSAGE_TYPE_ABORT_NEXUS, 17);
    assert_eq!(NETAGENT_MESSAGE_TYPE_ASSIGN_GROUP_MEMBERS, 20);
    assert_eq!(NETAGENT_MESSAGE_TYPE_TOKENS_NEEDED, 25);
    assert_eq!(NETAGENT_MESSAGE_TYPE_CLIENT_ERROR, 26);

    assert_eq!(NETAGENT_OPTION_TYPE_USE_COUNT, 16);
    assert_eq!(NETAGENT_OPTION_TYPE_ADD_TOKEN, 21);
    assert_eq!(NETAGENT_OPTION_TYPE_ENABLE_SESSION_MODE, 28);
    assert_eq!(NETAGENT_OPTION_TYPE_UNREGISTER_ALL, 29);

    assert_eq!(NETAGENT_MESSAGE_FLAGS_RESPONSE, 0x01);
    assert_eq!(NETAGENT_MESSAGE_ERROR_NONE, 0);
    assert_eq!(NETAGENT_MESSAGE_ERROR_CANNOT_ASSIGN, 7);

    assert_eq!(NETAGENT_FLAG_REGISTERED, 0x0001);
    assert_eq!(NETAGENT_FLAG_ACTIVE, 0x0002);
    assert_eq!(NETAGENT_FLAG_KERNEL_ACTIVATED, 0x0004);
    assert_eq!(NETAGENT_FLAG_USER_ACTIVATED, 0x0008);
    assert_eq!(NETAGENT_FLAG_VOLUNTARY, 0x0010);
    assert_eq!(NETAGENT_FLAG_SPECIFIC_USE_ONLY, 0x0020);
    assert_eq!(NETAGENT_FLAG_NETWORK_PROVIDER, 0x0040);
    assert_eq!(NETAGENT_FLAG_NEXUS_PROVIDER, 0x0080);
    assert_eq!(NETAGENT_FLAG_SUPPORTS_BROWSE, 0x0100);
    assert_eq!(NETAGENT_FLAG_REQUIRES_ASSERT, 0x0200);
    assert_eq!(NETAGENT_FLAG_NEXUS_LISTENER, 0x0400);
    assert_eq!(NETAGENT_FLAG_UPDATE_IMMEDIATELY, 0x0800);
    assert_eq!(NETAGENT_FLAG_CUSTOM_ETHER_NEXUS, 0x2000);
    assert_eq!(NETAGENT_FLAG_CUSTOM_IP_NEXUS, 0x4000);
    assert_eq!(NETAGENT_FLAG_INTERPOSE_NEXUS, 0x8000);
    assert_eq!(NETAGENT_FLAG_SUPPORTS_RESOLVE, 0x0001_0000);
    assert_eq!(NETAGENT_FLAG_SUPPORTS_GROUPS, 0x0002_0000);
}

#[test]
fn netagent_message_header_16b_roundtrip_and_short_buffer() {
    assert_eq!(size_of::<NetAgentMessageHeader>(), NETAGENT_MESSAGE_HEADER_SIZE);
    assert_eq!(NETAGENT_MESSAGE_HEADER_SIZE, 16);

    let hdr = NetAgentMessageHeader {
        message_type: NETAGENT_MESSAGE_TYPE_REGISTER,
        message_flags: NETAGENT_MESSAGE_FLAGS_RESPONSE,
        message_id: 0x1122_3344,
        message_error: NETAGENT_MESSAGE_ERROR_NOT_REGISTERED,
        message_payload_length: 256,
    };
    let wire = encode_netagent_message_header(&hdr);
    assert_eq!(wire[0], 1);
    assert_eq!(wire[1], 1);
    assert_eq!(&wire[2..4], &[0, 0]);
    assert_eq!(decode_netagent_message_header(&wire), Some(hdr));
    assert_eq!(decode_netagent_message_header(&wire[..15]), None);
}

#[test]
fn content_filter_darwin25_constants_match_header() {
    assert_eq!(CONTENT_FILTER_CONTROL_NAME, "com.apple.content-filter");
    assert_eq!(CFIL_SOCK_ID_NONE, u64::MAX);
    assert_eq!(CFIL_OPT_NECP_CONTROL_UNIT, 1);
    assert_eq!(CFIL_OPT_GET_SOCKET_INFO, 2);
    assert_eq!(CFIL_OPT_PRESERVE_CONNECTIONS, 3);
    assert_eq!(CFIL_MAX_FILTER_COUNT, 8);
    assert_eq!(CFIL_CRYPTO, 1);
    assert_eq!(CFIL_CRYPTO_SIGNATURE_SIZE, 32);
    assert_eq!(CFIL_CRYPTO_DATA_EVENT, 1);
    assert_eq!(CFM_VERSION_CURRENT, 1);
    assert_eq!(CFM_TYPE_EVENT, 1);
    assert_eq!(CFM_TYPE_ACTION, 2);
    assert_eq!(CFM_MAX_OFFSET, u64::MAX);
    assert_eq!(CFS_MAX_DOMAIN_NAME_LENGTH, 256);
    assert_eq!(CFD_DATA_FLAG_IP_HEADER, 0x0000_0001);
}

#[test]
fn content_filter_cfm_op_validators() {
    for op in CFM_OP_SOCKET_ATTACHED..=CFM_OP_STATS {
        assert!(is_valid_cfm_event_op(op), "expected valid event op {op}");
        assert!(!is_valid_cfm_action_op(op), "unexpected action op {op}");
    }
    for op in CFM_OP_DATA_UPDATE..=CFM_OP_QUALIFY_FLOW {
        assert!(is_valid_cfm_action_op(op), "expected valid action op {op}");
        assert!(!is_valid_cfm_event_op(op), "unexpected event op {op}");
    }
    for bad in [0u32, 8, 15, 21, u32::MAX] {
        assert!(!is_valid_cfm_event_op(bad));
        assert!(!is_valid_cfm_action_op(bad));
    }
}
