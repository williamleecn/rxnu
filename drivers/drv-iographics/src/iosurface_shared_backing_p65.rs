#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `iosurface_shared_backing.rs`.

use super::*;

impl IoSurfaceSharedRegistry {
    pub fn detach_process(&self, pid: u32) -> usize {
        let (count, notifies) = {
            let mut g = self.inner.lock();
            let (mut reaped, mut notifies) = (Vec::new(), Vec::new());
            for (&sid, surf) in g.surfaces.iter() {
                let mut m = surf.meta.write();
                m.per_task_refs.remove(&pid);
                if let Some(leaked) = m.per_task_use.remove(&pid).filter(|&n| n > 0) {
                    let prev = surf
                        .atomic_use_count
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                            Some(u.saturating_sub(leaked))
                        })
                        .unwrap_or(0);
                    let rem = prev.saturating_sub(leaked);
                    surf.state_page.write().write_u64(0x18, rem as u64);
                    if rem == 0 {
                        if let Some((p, rc)) = m.zero_use_notify.clone() {
                            notifies.push((p, rc, sid));
                        }
                    }
                }
                if m.zero_use_notify.as_ref().is_some_and(|(p, _)| !p.is_active()) {
                    m.zero_use_notify = None;
                }
                if m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0 {
                    surf.alive.store(false, Ordering::Release);
                    reaped.push(sid);
                }
            }
            let count = reaped.len();
            for sid in reaped {
                g.surfaces.remove(&sid);
            }
            (count, notifies)
        };
        for (port, refcon, sid) in notifies {
            Self::send_zero_use_notify(&port, refcon, sid);
        }
        count
    }

    pub fn lock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .lock_fast(options))
    }

    pub fn unlock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .unlock_fast(options))
    }

    pub fn increment_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .increment_use_fast())
    }

    pub fn increment_use_count_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .increment_use_for_task(caller_pid))
    }

    pub fn decrement_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        self.decrement_use_count_for_task(0, surface_id)
    }

    pub fn decrement_use_count_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<u32, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g
            .surfaces
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let (rem_use, notify_opt, destroy_now) = {
            let mut m = surf.meta.write();
            let key = [caller_pid, surf.creator_pid]
                .into_iter()
                .find(|k| m.per_task_use.contains_key(k))
                .or_else(|| m.per_task_use.keys().next().copied());
            if let Some(k) = key {
                if let Some(c) = m.per_task_use.get_mut(&k) {
                    if *c > 1 {
                        *c -= 1;
                    } else {
                        m.per_task_use.remove(&k);
                    }
                }
            }
            let rem = surf
                .atomic_use_count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                    Some(u.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1);
            surf.state_page.write().write_u64(0x18, rem as u64);
            let notify = if rem == 0 {
                m.zero_use_notify.clone()
            } else {
                None
            };
            (
                rem,
                notify,
                rem == 0 && m.per_task_refs.is_empty() && m.mach_port_refs == 0,
            )
        };
        if destroy_now {
            surf.alive.store(false, Ordering::Release);
            g.surfaces.remove(&surface_id);
        }
        drop(g);
        if let Some((port, refcon)) = notify_opt {
            Self::send_zero_use_notify(&port, refcon, surface_id);
        }
        Ok(rem_use)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn composite_surface_rect_to_target(
        &self,
        surface_id: u32,
        src_x: u32,
        src_y: u32,
        width: u32,
        height: u32,
        dst_buf: &mut SharedPageBuffer,
        dst_stride_bytes: usize,
        dst_x: u32,
        dst_y: u32,
    ) -> Result<usize, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        if src_x >= surf.spec.width || src_y >= surf.spec.height || width == 0 || height == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let (copy_w, copy_h) = (
            width.min(surf.spec.width - src_x) as usize,
            height.min(surf.spec.height - src_y) as usize,
        );
        let (row_bytes, src_stride) = (copy_w.saturating_mul(4), surf.spec.bytes_per_row as usize);
        let src_guard = surf.pixel_backing.read();
        let mut row_buf = vec![0u8; row_bytes];
        let mut copied = 0usize;
        for row in 0..copy_h {
            let s_off = ((src_y as usize) + row)
                .saturating_mul(src_stride)
                .saturating_add((src_x as usize) * 4);
            let d_off = ((dst_y as usize) + row)
                .saturating_mul(dst_stride_bytes)
                .saturating_add((dst_x as usize) * 4);
            if src_guard.read_bytes_into(s_off, &mut row_buf) {
                dst_buf.write_bytes(d_off, &row_buf);
                copied += row_bytes;
            }
        }
        Ok(copied)
    }
}
