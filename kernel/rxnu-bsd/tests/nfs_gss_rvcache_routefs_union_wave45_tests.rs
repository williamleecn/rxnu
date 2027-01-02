#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rxnu_bsd::nfs_gss_rvcache_routefs_union_darwin25::*;

#[test]
fn krpc_and_gss_constants_match_xnu() {
    assert_eq!(PMAPPORT, 111);
    assert_eq!(PMAPPROG, 100_000);
    assert_eq!(RPCBPROG, PMAPPROG);
    assert_eq!(RPCBPROC_BCAST, RPCBPROC_CALLIT);
    assert_eq!(BOOTPARAM_PROG, 100_026);
    assert_eq!(RPCSEC_GSS, 6);
    assert_eq!(RPCSEC_GSS_VERS_1, 1);
    assert_eq!(RpcsecGssProc::from_u32(0), Some(RpcsecGssProc::Data));
    assert_eq!(RpcsecGssProc::from_u32(1), Some(RpcsecGssProc::Init));
    assert_eq!(RpcsecGssProc::from_u32(2), Some(RpcsecGssProc::ContinueInit));
    assert_eq!(RpcsecGssProc::from_u32(3), Some(RpcsecGssProc::Destroy));
    assert_eq!(RpcsecGssService::from_u32(1), Some(RpcsecGssService::None));
    assert_eq!(RpcsecGssService::from_u32(2), Some(RpcsecGssService::Integrity));
    assert_eq!(RpcsecGssService::from_u32(3), Some(RpcsecGssService::Privacy));
    assert_eq!(GSS_SEQ_WINDOW, 256);
    assert_eq!(svc_ctx_hash(65), 1);
}

#[test]
fn gss_sliding_sequence_window_verifier() {
    let mut win = GssSeqWindow::new(GSS_SVC_SEQWINDOW);
    assert_eq!(win.check_and_update(0), GssSeqStatus::InvalidSeq);
    assert_eq!(win.check_and_update(GSS_MAXSEQ + 1), GssSeqStatus::InvalidSeq);
    assert_eq!(win.check_and_update(10), GssSeqStatus::Accepted);
    assert_eq!(win.check_and_update(10), GssSeqStatus::Duplicate);
    assert_eq!(win.check_and_update(5), GssSeqStatus::Accepted);
    assert_eq!(win.check_and_update(5), GssSeqStatus::Duplicate);
    assert_eq!(win.check_and_update(300), GssSeqStatus::Accepted);
    assert_eq!(win.seq_max(), 300);
    assert_eq!(win.check_and_update(44), GssSeqStatus::TooOld);
    assert_eq!(win.check_and_update(45), GssSeqStatus::Accepted);
    assert_eq!(win.check_and_update(45), GssSeqStatus::Duplicate);
}

#[test]
fn gss_svc_ctx_lifecycle_and_expiration() {
    let mut ctx = NfsGssSvcCtx::new(42, RpcsecGssService::Privacy, 501, 100);
    assert_eq!(ctx.transition(RpcsecGssProc::Init, 0, 128, 101), Ok(GssSeqStatus::Accepted));
    assert_eq!(ctx.transition(RpcsecGssProc::ContinueInit, 0, 64, 102), Ok(GssSeqStatus::Accepted));
    assert_eq!(ctx.transition(RpcsecGssProc::Data, 1, 16, 103), Ok(GssSeqStatus::Accepted));
    assert_eq!(ctx.transition(RpcsecGssProc::Data, 1, 16, 103), Ok(GssSeqStatus::Duplicate));
    assert_eq!(ctx.transition(RpcsecGssProc::Data, 2, GSS_MAX_TOKEN_LEN + 1, 104), Err(EMSGSIZE));
    assert_eq!(ctx.transition(RpcsecGssProc::Destroy, 0, 0, 105), Ok(GssSeqStatus::Accepted));
    assert_eq!(ctx.transition(RpcsecGssProc::Data, 3, 0, 106), Err(EINVAL));
}

#[test]
fn xdr_cursor_padding_roundtrip_and_bounds() {
    let mut w = XdrWriter::new();
    w.add_u32(0x1234_5678);
    w.add_u64(0xdead_beef_cafe_babe);
    w.add_string("hi!").unwrap();
    w.add_opaque(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
    w.add_word_array(&[10, 20, 30]).unwrap();
    assert_eq!(w.len() % XDRWORD, 0);

    let bytes = w.into_bytes();
    let mut r = XdrReader::new(&bytes);
    assert_eq!(r.get_u32().unwrap(), 0x1234_5678);
    assert_eq!(r.get_u64().unwrap(), 0xdead_beef_cafe_babe);
    assert_eq!(r.get_string(16).unwrap(), "hi!");
    assert_eq!(r.get_opaque(16).unwrap(), &[0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert_eq!(r.get_word_array(8).unwrap(), vec![10, 20, 30]);
    assert_eq!(r.remaining(), 0);
    assert_eq!(r.get_u32(), Err(XdrError::UnexpectedEof));

    let bad = [0, 0, 0, 1, b'a', 0, 0, 1];
    let mut rbad = XdrReader::new(&bad);
    assert_eq!(rbad.get_opaque(8), Err(XdrError::NonZeroPadding));
}

#[test]
fn nfsrvcache_prevents_double_unlink_mkdir_rename() {
    let mut cache = NfsRvCache::new(2);
    let client = RpcClientAddr::V4([10, 0, 0, 5]);
    let k_unlink = RpcCacheKey { xid: 77, prog: 100_003, vers: 3, proc: 12, client_addr: client, payload_cksum: 0xabc1 };
    assert!(NfsRvCache::is_non_idempotent_nfsv3_proc(12));
    assert!(NfsRvCache::is_non_idempotent_nfsv3_proc(9));
    assert!(NfsRvCache::is_non_idempotent_nfsv3_proc(14));
    assert!(!NfsRvCache::is_non_idempotent_nfsv3_proc(1));

    assert_eq!(cache.lookup_or_insert(k_unlink), RcOutcome::DoIt);
    assert_eq!(cache.lookup_or_insert(k_unlink), RcOutcome::DropIt);
    cache.complete(&k_unlink, 0, Some(vec![1, 2, 3, 4])).unwrap();
    assert_eq!(
        cache.lookup_or_insert(k_unlink),
        RcOutcome::Reply { status: 0, bytes: Some(vec![1, 2, 3, 4]) }
    );

    let k_mkdir = RpcCacheKey { xid: 78, prog: 100_003, vers: 3, proc: 9, client_addr: client, payload_cksum: 0xabc2 };
    assert_eq!(cache.lookup_or_insert(k_mkdir), RcOutcome::DoIt);
    cache.abort(&k_mkdir).unwrap();
    assert_eq!(cache.lookup_or_insert(k_mkdir), RcOutcome::DoIt);
}

#[test]
fn routefs_redirect_and_unionfs_whiteout_copyup() {
    let mut routes = RoutefsTable::new();
    routes
        .kernel_mount(RoutefsMount {
            mount_prefix: "/Users".to_string(),
            route_path: "/System/Volumes/Data/Users".to_string(),
            route_mount_id: 9,
            route_rvp: 0xfeed_0001,
            route_vpvid: 7,
        })
        .unwrap();
    let t = routes.resolve("/Users/alice/docs", Some(7)).unwrap();
    assert_eq!(t.target_vnode, 0xfeed_0001);
    assert_eq!(t.resolved_path, "/System/Volumes/Data/Users/alice/docs");
    assert_eq!(routes.resolve("/Users/alice", Some(8)), Err(ESTALE));
    assert_eq!(routes.resolve("/UsersExtra", None), Err(ENOENT));

    let mut lower = BTreeMap::new();
    lower.insert("/etc/hosts".to_string(), b"127.0.0.1".to_vec());
    lower.insert("/etc/motd".to_string(), b"darwin".to_vec());
    let mut ufs = UnionFs::new(lower);

    assert_eq!(ufs.lookup("/etc/hosts").unwrap().layer, UnionLayer::Lower);
    assert!(ufs.copy_up_write("/etc/hosts", 9, b" localhost").unwrap());
    assert_eq!(ufs.lookup("/etc/hosts").unwrap().layer, UnionLayer::Upper);
    assert_eq!(ufs.lookup("/etc/hosts").unwrap().data, b"127.0.0.1 localhost");
    assert_eq!(ufs.lower_data("/etc/hosts").unwrap(), b"127.0.0.1");

    ufs.unlink("/etc/motd").unwrap();
    assert!(ufs.is_whiteout("/etc/motd"));
    assert!(ufs.lookup("/etc/motd").is_none());
    assert_eq!(ufs.list_visible(), vec!["/etc/hosts".to_string()]);
}

#[test]
fn auditpipe_ioctl_state_machine_and_preselection() {
    let mut pipe = AuditPipe::new(1, 4, 2, 4);
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_QLIMIT, AuditIoctlArg::None), Ok(AuditIoctlReply::U32(2)));
    assert_eq!(pipe.ioctl(AUDITPIPE_SET_QLIMIT, AuditIoctlArg::U32(10)), Err(EINVAL));
    assert_eq!(pipe.ioctl(AUDITPIPE_SET_QLIMIT, AuditIoctlArg::U32(2)), Ok(AuditIoctlReply::Ok));

    pipe.set_trail_masks(AuMask { am_success: 0x01, am_failure: 0x02 }, AuMask { am_success: 0x04, am_failure: 0x00 });
    assert!(!pipe.submit(Some(501), 0x08, true, vec![1, 2]));
    assert!(pipe.submit(Some(501), 0x01, true, vec![1, 2, 3, 4, 5, 6]));
    assert!(pipe.submit(None, 0x04, true, vec![9, 9]));
    assert!(!pipe.submit(Some(501), 0x01, true, vec![7]));
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_QLEN, AuditIoctlArg::None), Ok(AuditIoctlReply::U32(2)));
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_TRUNCATES, AuditIoctlArg::None), Ok(AuditIoctlReply::U64(1)));
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_DROPS, AuditIoctlArg::None), Ok(AuditIoctlReply::U64(1)));

    assert_eq!(
        pipe.ioctl(AUDITPIPE_SET_PRESELECT_MODE, AuditIoctlArg::I32(AUDITPIPE_PRESELECT_MODE_LOCAL)),
        Ok(AuditIoctlReply::Ok)
    );
    assert_eq!(
        pipe.ioctl(AUDITPIPE_SET_PRESELECT_NAFLAGS, AuditIoctlArg::Mask(AuMask { am_success: 0x10, am_failure: 0x20 })),
        Ok(AuditIoctlReply::Ok)
    );
    assert_eq!(
        pipe.ioctl(
            AUDITPIPE_SET_PRESELECT_AUID,
            AuditIoctlArg::AuidMask(AuditpipeIoctlPreselect { aip_auid: 501, aip_mask: AuMask { am_success: 0x80, am_failure: 0 } }),
        ),
        Ok(AuditIoctlReply::Ok)
    );
    assert_eq!(pipe.ioctl(AUDITPIPE_FLUSH, AuditIoctlArg::None), Ok(AuditIoctlReply::Ok));
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_QLEN, AuditIoctlArg::None), Ok(AuditIoctlReply::U32(0)));
    assert!(pipe.should_select(Some(501), 0x80, true));
    assert!(!pipe.should_select(Some(501), 0x01, true));
    assert!(pipe.should_select(None, 0x10, true));
    assert_eq!(pipe.ioctl(AUDITPIPE_DELETE_PRESELECT_AUID, AuditIoctlArg::U32(501)), Ok(AuditIoctlReply::Ok));
    assert_eq!(pipe.ioctl(AUDITPIPE_GET_PRESELECT_AUID, AuditIoctlArg::U32(501)), Err(ENOENT));
}
