#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use drv_iographics::*;
use rio_kit::*;
use rxnu_mach::{IpcPort, KernReturn};

fn call_uc(
    uc: &dyn UserClient,
    selector: u32,
    scalars_in: &[u64],
    struct_in: &[u8],
) -> Result<(Vec<u64>, Vec<u8>), KernReturn> {
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in,
        struct_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    dispatch_sync_checked(uc, selector, &mut args)?;
    Ok((scalars_out, struct_out))
}

fn creds_for_pid(pid: u32, uid: u32) -> TaskCredentials {
    TaskCredentials {
        pid,
        uid,
        is_root: uid == 0,
    }
}

#[test]
fn test_iosurface_release_port_token_reclaims_multi_mb_backing_frames() {
    let io_reg = IoRegistry::new();
    let (surf_reg, _root_entry, _) = register_shared_iosurface_roots(&io_reg);
    let root_svc = IoSurfaceSharedRootService::new(Arc::clone(&surf_reg));

    // 1. Creator (PID 101) allocates an ~8 MiB 1920x1080 BGRA surface and exports a Mach port token.
    let uc_creator = root_svc
        .new_user_client(&creds_for_pid(101, 501), 0, None)
        .unwrap();
    let (create_out, _) = call_uc(
        uc_creator.as_ref(),
        K_IOSURFACE_SEL_CREATE,
        &[1920, 1080, 4, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
        &[],
    )
    .unwrap();
    let sid = create_out[0] as u32;
    let alloc_bytes = create_out[1] as usize;
    assert!(alloc_bytes >= 1920 * 1080 * 4);
    assert_eq!(surf_reg.active_surface_count(), 1);

    let weak_backing = {
        let backing = surf_reg.get_surface(sid).unwrap();
        assert!(backing.phys_frames().len() >= 2025);
        Arc::downgrade(&backing)
    };

    let (tok_out, _) = call_uc(
        uc_creator.as_ref(),
        K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT,
        &[sid as u64],
        &[],
    )
    .unwrap();
    let token = tok_out[0];
    assert_eq!(surf_reg.port_token_count(), 1);
    assert_eq!(surf_reg.get_surface(sid).unwrap().snapshot().mach_port_tokens, 1);

    // 2. Consumer (PID 202) imports via Mach port token (`consume_token = false`), then both tasks close.
    let uc_consumer = root_svc
        .new_user_client(&creds_for_pid(202, 88), 0, None)
        .unwrap();
    let (lookup_out, _) = call_uc(
        uc_consumer.as_ref(),
        K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT,
        &[token],
        &[],
    )
    .unwrap();
    assert_eq!(lookup_out[0] as u32, sid);
    assert_eq!(surf_reg.get_surface(sid).unwrap().snapshot().client_ref_total, 2);

    // Creator releases surface explicitly; consumer closes connection (`detach_process(202)`).
    let (rel_out, _) =
        call_uc(uc_creator.as_ref(), K_IOSURFACE_SEL_RELEASE, &[sid as u64], &[]).unwrap();
    assert_eq!(rel_out[0], 0); // Not yet dead: consumer + Mach port token still hold refs.
    uc_consumer.client_close();

    // All task refs are 0, but the exported Mach port token still pins the surface!
    assert_eq!(surf_reg.active_surface_count(), 1);
    assert_eq!(surf_reg.get_surface(sid).unwrap().snapshot().client_ref_total, 0);
    assert_eq!(surf_reg.get_surface(sid).unwrap().snapshot().mach_port_tokens, 1);
    assert!(weak_backing.upgrade().is_some());

    // 3. Mach port loses all senders -> `UserClient::release_mach_port_token(token)` fires.
    uc_creator.release_mach_port_token(token);
    // Idempotent duplicate/unknown token release must not panic or underflow.
    uc_creator.release_mach_port_token(token);
    surf_reg.release_port_token(0xDEAD_BEEF_0000_9999);

    assert_eq!(surf_reg.port_token_count(), 0);
    assert_eq!(surf_reg.active_surface_count(), 0);
    assert!(surf_reg.get_surface(sid).is_none());
    assert!(surf_reg.surface_phys_frames(sid).is_none());
    assert!(
        weak_backing.upgrade().is_none(),
        "SharedIoSurfaceBacking Arc must reach 0 strong refs so multi-MiB physical frames drop"
    );

    // 4. Reverse order: Mach port token closes FIRST while client still holds task ref, then client closes.
    let (c2_out, _) = call_uc(
        uc_creator.as_ref(),
        K_IOSURFACE_SEL_CREATE,
        &[1024, 1024, 4, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
        &[],
    )
    .unwrap();
    let sid2 = c2_out[0] as u32;
    let weak2 = Arc::downgrade(&surf_reg.get_surface(sid2).unwrap());
    let tok2 = surf_reg.create_mach_port_token(sid2).unwrap();
    assert_eq!(surf_reg.port_token_count(), 1);

    surf_reg.release_port_token(tok2);
    assert_eq!(surf_reg.port_token_count(), 0);
    assert_eq!(surf_reg.active_surface_count(), 1); // Creator task ref still live!
    assert!(weak2.upgrade().is_some());

    uc_creator.client_close();
    assert_eq!(surf_reg.active_surface_count(), 0);
    assert!(weak2.upgrade().is_none());
}

#[test]
fn test_iosurface_detach_process_clears_abrupt_exit_use_count_and_fires_zero_use_notify() {
    let io_reg = IoRegistry::new();
    let (surf_reg, _root_entry, _) = register_shared_iosurface_roots(&io_reg);
    let root_svc = IoSurfaceSharedRootService::new(Arc::clone(&surf_reg));

    // Case A: Single GUI/WebKit process increments use_count via sync & trap, then crashes abruptly.
    let uc_crashed = root_svc
        .new_user_client(&creds_for_pid(501, 501), 0, None)
        .unwrap();
    let (out, _) = call_uc(
        uc_crashed.as_ref(),
        K_IOSURFACE_SEL_CREATE,
        &[1280, 720, 4, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
        &[],
    )
    .unwrap();
    let sid_a = out[0] as u32;
    let weak_a = Arc::downgrade(&surf_reg.get_surface(sid_a).unwrap());

    let (u1, _) = call_uc(
        uc_crashed.as_ref(),
        K_IOSURFACE_SEL_INCREMENT_USE_COUNT,
        &[sid_a as u64],
        &[],
    )
    .unwrap();
    assert_eq!(u1[0], 1);
    uc_crashed.call_trap(0, sid_a as u64, 0, 0, 0, 0, 0).unwrap();
    uc_crashed.call_trap(0, sid_a as u64, 0, 0, 0, 0, 0).unwrap();
    assert_eq!(surf_reg.get_surface(sid_a).unwrap().use_count(), 3);

    // Abrupt process exit triggers `client_close` -> `detach_process(501)` without prior decrement/release.
    uc_crashed.client_close();
    assert_eq!(surf_reg.active_surface_count(), 0);
    assert!(weak_a.upgrade().is_none());

    // Case B: WindowServer (PID 88) + WebKit (PID 602) sharing a surface with zero-use notification.
    let uc_ws = root_svc
        .new_user_client(&creds_for_pid(88, 88), 0, None)
        .unwrap();
    let uc_wk = root_svc
        .new_user_client(&creds_for_pid(602, 501), 0, None)
        .unwrap();

    let (ws_out, _) = call_uc(
        uc_ws.as_ref(),
        K_IOSURFACE_SEL_CREATE,
        &[800, 600, 4, K_IOSURFACE_PIXEL_FORMAT_BGRA as u64],
        &[],
    )
    .unwrap();
    let sid_b = ws_out[0] as u32;
    let weak_b = Arc::downgrade(&surf_reg.get_surface(sid_b).unwrap());

    let notify_port = IpcPort::new_message_queue();
    uc_ws
        .register_notification_port_arc(0, Arc::clone(&notify_port), 0xCAFE_7777)
        .unwrap();
    call_uc(
        uc_ws.as_ref(),
        K_IOSURFACE_SEL_SET_SURFACE_NOTIFY,
        &[sid_b as u64],
        &[],
    )
    .unwrap();

    // WebKit looks up surface and increments use_count twice; WindowServer increments once & decrements once.
    call_uc(uc_wk.as_ref(), K_IOSURFACE_SEL_LOOKUP, &[sid_b as u64], &[]).unwrap();
    call_uc(
        uc_wk.as_ref(),
        K_IOSURFACE_SEL_INCREMENT_USE_COUNT,
        &[sid_b as u64],
        &[],
    )
    .unwrap();
    call_uc(
        uc_wk.as_ref(),
        K_IOSURFACE_SEL_INCREMENT_USE_COUNT,
        &[sid_b as u64],
        &[],
    )
    .unwrap();
    call_uc(
        uc_ws.as_ref(),
        K_IOSURFACE_SEL_INCREMENT_USE_COUNT,
        &[sid_b as u64],
        &[],
    )
    .unwrap();
    assert_eq!(surf_reg.get_surface(sid_b).unwrap().use_count(), 3);

    let (dec_ws, _) = call_uc(
        uc_ws.as_ref(),
        K_IOSURFACE_SEL_DECREMENT_USE_COUNT,
        &[sid_b as u64],
        &[],
    )
    .unwrap();
    assert_eq!(dec_ws[0], 2);
    assert_eq!(notify_port.pending_messages(), 0);

    // WebKit exits abruptly while holding use_count == 2!
    uc_wk.client_close();
    assert_eq!(surf_reg.get_surface(sid_b).unwrap().use_count(), 0);
    assert_eq!(surf_reg.active_surface_count(), 1); // WindowServer still holds task ref.

    let msg = notify_port
        .dequeue_message()
        .expect("expected zero-use notification on abrupt WebKit exit");
    assert_eq!(msg.msgh_id, K_IOSURFACE_USE_ZERO_NOTIFY_MSG_ID);
    assert_eq!(
        u64::from_le_bytes(msg.payload[0..8].try_into().unwrap()),
        0xCAFE_7777
    );
    assert_eq!(
        u64::from_le_bytes(msg.payload[8..16].try_into().unwrap()),
        sid_b as u64
    );

    // WindowServer releases its last task ref -> surface immediately reaped!
    let (rel_ws, _) = call_uc(uc_ws.as_ref(), K_IOSURFACE_SEL_RELEASE, &[sid_b as u64], &[]).unwrap();
    assert_eq!(rel_ws[0], 1);
    assert_eq!(surf_reg.active_surface_count(), 0);
    assert!(weak_b.upgrade().is_none());
}
