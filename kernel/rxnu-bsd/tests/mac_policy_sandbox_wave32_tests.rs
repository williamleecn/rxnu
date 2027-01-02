#![forbid(unsafe_code)]

use rxnu_bsd::mac_policy_sandbox_darwin25::*;

#[test]
fn test_mac_policy_header_constants() {
    assert_eq!(MAC_MAX_SLOTS, 7);
    assert_eq!(MAC_POLICY_OPS_VERSION, 93);

    assert_eq!(MAC_MAX_POLICY_NAME, 32);
    assert_eq!(MAC_MAX_LABEL_ELEMENT_NAME, 32);
    assert_eq!(MAC_MAX_LABEL_ELEMENT_DATA, 4096);
    assert_eq!(MAC_MAX_LABEL_BUF_LEN, 8192);
    assert_eq!(MAC_MAX_MANAGED_NAMESPACES, 4);

    assert_eq!(MPC_LOADTIME_FLAG_NOTLATE, 0x0000_0001);
    assert_eq!(MPC_LOADTIME_FLAG_UNLOADOK, 0x0000_0002);
    assert_eq!(MPC_LOADTIME_FLAG_LABELMBUFS, 0x0000_0004);
    assert_eq!(MPC_LOADTIME_BASE_POLICY, 0x0000_0008);
    assert_eq!(MPC_RUNTIME_FLAG_REGISTERED, 0x0000_0001);

    assert_eq!(MAC_WAITOK, 0);
    assert_eq!(MAC_NOWAIT, 1);
    assert_eq!(MAC_FLAG_LABELIZED, 0x0000_0001);
    assert_eq!(MAC_DATA_TYPE_PRIMITIVE, 0);
    assert_eq!(MAC_DATA_TYPE_ARRAY, 1);
    assert_eq!(MAC_DATA_TYPE_DICT, 2);
}

#[test]
fn test_mac_enforcement_flags() {
    assert_eq!(MAC_PROCESS_ENFORCE, 0x0000_0001);
    assert_eq!(MAC_VNODE_ENFORCE, 0x0000_0002);
    assert_eq!(MAC_FILE_ENFORCE, 0x0000_0004);
    assert_eq!(MAC_SOCKET_ENFORCE, 0x0000_0008);
    assert_eq!(MAC_PIPE_ENFORCE, 0x0000_0010);
    assert_eq!(MAC_SYSTEM_ENFORCE, 0x0000_0020);
    assert_eq!(MAC_VM_ENFORCE, 0x0000_0040);
    assert_eq!(MAC_MACH_ENFORCE, 0x0000_0080);
    assert_eq!(MAC_ALL_ENFORCE, 0x0000_00FF);
}

#[test]
fn test_mac_user_label_wire_codec() {
    let wire = MacUserLabelWire::new(256, 0x0000_7FF7_BFFE_1000);
    assert!(wire.is_consistent());
    let encoded = wire.encode();
    assert_eq!(encoded.len(), MAC_USER_LABEL_WIRE_LEN);
    let decoded = MacUserLabelWire::decode(&encoded).expect("decode user64_mac");
    assert_eq!(decoded, wire);

    assert!(MacUserLabelWire::decode(&encoded[..15]).is_none());
    assert!(!MacUserLabelWire::new(0, 0x1000).is_consistent());
    assert!(!MacUserLabelWire::new((MAC_MAX_LABEL_BUF_LEN + 1) as u64, 0x1000).is_consistent());
}

#[test]
fn test_apple_mac_policy_registry_and_selectors() {
    assert_eq!(SYS_MAC_SYSCALL_NUM, 381);
    assert_eq!(
        APPLE_MAC_POLICIES,
        ["Sandbox", "AMFI", "Quarantine", "EndpointSecurity", "ASP"]
    );
    for name in APPLE_MAC_POLICIES {
        assert!(is_registered_mac_policy(name));
    }
    assert!(!is_registered_mac_policy("UnknownPolicy"));

    assert_eq!(SB_SYSCALL_POLICY_INIT, 0);
    assert_eq!(SB_SYSCALL_CHECK_SANDBOX, 2);
    assert_eq!(SB_SYSCALL_CONTAINER, 5);
    assert_eq!(SB_SYSCALL_EXTENSION_ISSUE, 6);
    assert_eq!(SB_SYSCALL_EXTENSION_CONSUME, 7);
    assert_eq!(SB_SYSCALL_EXTENSION_RELEASE, 8);
    assert_eq!(SB_SYSCALL_INSPECT, 10);
    assert_eq!(SB_SYSCALL_UNSANDBOX, 12);

    assert_eq!(QTN_FLAGS_DOWNLOAD, 0x0001);
    assert_eq!(QTN_FLAGS_SANDBOX, 0x0002);
    assert_eq!(QTN_FLAGS_HARD, 0x0004);
    assert_eq!(QTN_FLAGS_USER_APPROVED, 0x0040);
    assert_eq!(QTN_FLAGS_DO_TRANSLOCATE, 0x0100);
}

#[test]
fn test_sandbox_named_filters_and_check_flags() {
    assert_eq!(SANDBOX_NAMED, 0x0001);
    assert_eq!(SANDBOX_NAMED_BUILTIN, 0x0002);
    assert_eq!(SANDBOX_NAMED_STRICT, 0x0004);
    assert_eq!(SANDBOX_NAMED_EXTERNAL, 0x0008);

    assert_eq!(SANDBOX_CHECK_CANONICAL, 0x2000_0000);
    assert_eq!(SANDBOX_CHECK_NO_REPORT, 0x4000_0000);

    assert!(!is_valid_sandbox_filter(0));
    for f in SB_FILTER_PATH..=SB_FILTER_POSIX_NAME {
        assert!(is_valid_sandbox_filter(f));
    }
    assert!(!is_valid_sandbox_filter(15));
}

#[test]
fn test_mac_compose_errno_precedence() {
    assert_eq!(mac_compose_errno(&[]), MAC_ERR_OK);
    assert_eq!(mac_compose_errno(&[0, 0]), MAC_ERR_OK);
    assert_eq!(mac_compose_errno(&[0, MAC_ERR_EPERM]), MAC_ERR_EPERM);
    assert_eq!(mac_compose_errno(&[MAC_ERR_EPERM, MAC_ERR_EACCES]), MAC_ERR_EACCES);
    assert_eq!(mac_compose_errno(&[MAC_ERR_EACCES, MAC_ERR_ENOENT]), MAC_ERR_ENOENT);
    assert_eq!(mac_compose_errno(&[MAC_ERR_ENOENT, MAC_ERR_ESRCH]), MAC_ERR_ESRCH);
    assert_eq!(mac_compose_errno(&[MAC_ERR_ESRCH, MAC_ERR_EINVAL]), MAC_ERR_EINVAL);
    assert_eq!(mac_compose_errno(&[MAC_ERR_EINVAL, MAC_ERR_EDEADLK]), MAC_ERR_EDEADLK);
    assert_eq!(mac_compose_errno(&[0, 17, 0]), 17);
}

#[test]
fn test_sandbox_extension_class_and_token_codec() {
    for (cls, name) in [
        (SandboxExtensionClass::Read, "com.apple.app-sandbox.read"),
        (
            SandboxExtensionClass::ReadWrite,
            "com.apple.app-sandbox.read-write",
        ),
        (
            SandboxExtensionClass::MachLookup,
            "com.apple.app-sandbox.mach-lookup",
        ),
        (
            SandboxExtensionClass::IokitClient,
            "com.apple.app-sandbox.iokit-client",
        ),
    ] {
        assert_eq!(cls.as_str(), name);
        assert_eq!(SandboxExtensionClass::from_name(name), Some(cls));
    }
    assert_eq!(SandboxExtensionClass::from_name("com.apple.invalid"), None);

    let desc = SandboxExtensionTokenDesc::new(
        SandboxExtensionClass::ReadWrite,
        0x03,
        SB_FILTER_PATH,
        0x1122_3344_5566_7788,
        4242,
    );
    let raw = desc.encode();
    assert_eq!(raw.len(), SANDBOX_EXT_TOKEN_WIRE_LEN);
    let decoded = SandboxExtensionTokenDesc::decode(&raw).expect("decode token desc");
    assert_eq!(decoded, desc);

    // Reject unknown class tag and invalid filter type.
    let mut bad_class = raw;
    bad_class[0] = 99;
    assert!(SandboxExtensionTokenDesc::decode(&bad_class).is_none());

    let mut bad_filter = raw;
    bad_filter[4..8].copy_from_slice(&99u32.to_le_bytes());
    assert!(SandboxExtensionTokenDesc::decode(&bad_filter).is_none());
}
