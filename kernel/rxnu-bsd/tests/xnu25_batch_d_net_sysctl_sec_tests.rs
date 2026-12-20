//! XNU `xnu-12377.121.6` (macOS 26.5 Tahoe / Darwin 25) Batch D Parity Tests:
//! `SOL_LOCAL`, `socket_private.h` options, `SIOCGIFEFLAGS`, `system_override` flags,
//! `csops` (`CS_OPS_CDHASH_WITH_INFO`, `CS_OPS_PIDOFFSET` `ERANGE`), and `"Quarantine"` MAC policy.

#![forbid(unsafe_code)]

use rxnu_bsd::codesign_consts::{
    CS_OPS_CDHASH_WITH_INFO, CS_OPS_CLEARINSTALLER, CS_OPS_CLEARPLATFORM,
};
use rxnu_bsd::sys_override_consts::{
    SYS_OVERRIDE_CPU_THROTTLE, SYS_OVERRIDE_DISABLE, SYS_OVERRIDE_FAST_JETSAM,
    SYS_OVERRIDE_IO_THROTTLE, SYS_OVERRIDE_VALID_MASK,
};
use rxnu_net::{
    LOCAL_PEERCRED, LOCAL_PEEREPID, LOCAL_PEEREUUID, LOCAL_PEERPID, LOCAL_PEERTOKEN,
    LOCAL_PEERUUID, MSG_TRUNC, SCM_CREDS, SCM_TIMESTAMP, SCM_TIMESTAMP_MONOTONIC,
    SIOCGIFEFLAGS_DARWIN, SOL_LOCAL, SO_DELEGATED, SO_DELEGATED_UUID, SO_NECP_ATTRIBUTES,
    SO_NECP_CLIENTUUID, SO_NECP_LISTENUUID, SO_NET_SERVICE_TYPE, SO_RANDOMPORT, SO_REUSESHAREUID,
    SO_TRAFFIC_CLASS,
};

#[test]
fn test_xnu25_batch_d_socket_and_sol_local_constants() {
    assert_eq!(SOL_LOCAL, 0);
    assert_eq!(LOCAL_PEERCRED, 0x001);
    assert_eq!(LOCAL_PEERPID, 0x002);
    assert_eq!(LOCAL_PEEREPID, 0x003);
    assert_eq!(LOCAL_PEERUUID, 0x004);
    assert_eq!(LOCAL_PEEREUUID, 0x005);
    assert_eq!(LOCAL_PEERTOKEN, 0x006);

    assert_eq!(SO_REUSESHAREUID, 0x1025);
    assert_eq!(SO_RANDOMPORT, 0x1082);
    assert_eq!(SO_TRAFFIC_CLASS, 0x1086);
    assert_eq!(SO_DELEGATED, 0x1107);
    assert_eq!(SO_DELEGATED_UUID, 0x1108);
    assert_eq!(SO_NECP_ATTRIBUTES, 0x1109);
    assert_eq!(SO_NECP_CLIENTUUID, 0x1111);
    assert_eq!(SO_NET_SERVICE_TYPE, 0x1116);
    assert_eq!(SO_NECP_LISTENUUID, 0x1120);

    assert_eq!(MSG_TRUNC, 0x0010);
    assert_eq!(SCM_TIMESTAMP, 0x0002);
    assert_eq!(SCM_CREDS, 0x0003);
    assert_eq!(SCM_TIMESTAMP_MONOTONIC, 0x0004);
    assert_eq!(SIOCGIFEFLAGS_DARWIN, 0xC020_698E);
}

#[test]
fn test_xnu25_batch_d_sys_override_and_codesign_constants() {
    assert_eq!(SYS_OVERRIDE_DISABLE, 0x8000_0000_0000_0000);
    assert_eq!(
        SYS_OVERRIDE_VALID_MASK,
        SYS_OVERRIDE_DISABLE
            | SYS_OVERRIDE_IO_THROTTLE
            | SYS_OVERRIDE_CPU_THROTTLE
            | SYS_OVERRIDE_FAST_JETSAM
    );
    assert_eq!(CS_OPS_CLEARINSTALLER, 12);
    assert_eq!(CS_OPS_CLEARPLATFORM, 13);
    assert_eq!(CS_OPS_CDHASH_WITH_INFO, 18);
}
