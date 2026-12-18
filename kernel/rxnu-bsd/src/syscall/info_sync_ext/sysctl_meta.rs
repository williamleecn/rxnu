//! Phase LV Darwin 25 `CTL_SYSCTL` Meta-OIDs & `vfs.generic.*` `lsvfs` Introspection.

use super::super::super::sysctl_tree::{
    SysctlOidMeta, CTLFLAG_RD, CTLTYPE_INT, CTLTYPE_NODE, CTLTYPE_OPAQUE, CTLTYPE_QUAD,
    CTLTYPE_STRING, CTLTYPE_STRUCT, SORTED_SYSCTL_LEAF_OIDS,
};
use super::super::super::*;

/// Supplemental lexicographically sorted leaf OIDs complementing `SORTED_SYSCTL_LEAF_OIDS`
/// so Darwin 25 `/usr/sbin/sysctl` (`-a`, `OID_NAME` `[0, 1]`, `OID_NEXT` `[0, 2]`, `OID_OIDFMT` `[0, 4]`)
/// and `/usr/bin/lsvfs` (`vfs.generic.maxtypenum` `[3, 0, 1]`) resolve every exported MIB cleanly.
static PHASE55_EXTRA_SORTED_LEAF_OIDS: &[SysctlOidMeta] = &[
    SysctlOidMeta { mib: &[1, 100], name: "kern.wakereason", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 104], name: "kern.secure_kernel", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 107], name: "hw.osenvironment", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 109], name: "kern.minimalboot", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 110], name: "kern.initproc_spawned", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 111], name: "kern.bootobjectspath", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 113], name: "kern.iossupportversion", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 121], name: "kern.sleeptime", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,timeval" },
    SysctlOidMeta { mib: &[1, 122], name: "kern.userspacereboottime", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 295], name: "sysctl.proc_cputype", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 296], name: "kern.memorystatus_vm_pressure_level", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 297], name: "kern.tty_nin", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 298], name: "kern.tty_nout", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[3, 0, 1], name: "vfs.generic.maxtypenum", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 109], name: "hw.optional.bmi2", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 110], name: "hw.cpubrand", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[6, 113], name: "hw.use_kernelmanagerd", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 114], name: "hw.mempath", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
];

const fn mib_less(a: &[i32], b: &[i32]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        i += 1;
    }
    a.len() < b.len()
}

const _: () = {
    let mut idx = 1;
    while idx < PHASE55_EXTRA_SORTED_LEAF_OIDS.len() {
        assert!(
            mib_less(
                PHASE55_EXTRA_SORTED_LEAF_OIDS[idx - 1].mib,
                PHASE55_EXTRA_SORTED_LEAF_OIDS[idx].mib
            ),
            "PHASE55_EXTRA_SORTED_LEAF_OIDS must remain strictly sorted"
        );
        idx += 1;
    }
};

pub(crate) fn resolve_phase55_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "vfs.generic.maxtypenum" => Some(&[3, 0, 1]),
        "vfs.generic.conf" => Some(&[3, 0, 2]),
        "vfs.generic" => Some(&[3, 0]),
        "hw.cpubrand" => Some(&[6, 110]),
        "sysctl" => Some(&[0]),
        "kern" => Some(&[1]),
        "vm" => Some(&[2]),
        "vfs" => Some(&[3]),
        "net" => Some(&[4]),
        "debug" => Some(&[5]),
        "hw" => Some(&[6]),
        "machdep" => Some(&[7]),
        "machdep.cpu" => Some(&[7, 1]),
        "security" => Some(&[9]),
        "security.mac" => Some(&[9, 1]),
        _ => map_sysctl_name_to_mib(name),
    }
}

fn find_next_in_slice<'a>(slice: &'a [SysctlOidMeta], target: &[i32]) -> Option<&'a SysctlOidMeta> {
    if target.is_empty() {
        slice.first()
    } else if target.len() == 1 {
        slice.iter().find(|e| e.mib[0] >= target[0])
    } else {
        slice.iter().find(|e| e.mib > target)
    }
}

fn encode_oidfmt_payload(kind: u32, fmt: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + fmt.len() + 1);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(fmt.as_bytes());
    out.push(0);
    out
}

/// Handles Darwin 25 `CTL_SYSCTL` (`mib[0] == 0`) meta-queries (`[0, 1]` `OID_NAME`,
/// `[0, 2]` `OID_NEXT`, `[0, 4]` `OID_OIDFMT`, `[0, 5]` `OID_OIDDESCR`).
pub(crate) fn try_handle_phase55_ctl_sysctl_meta(
    proc: &BsdProcess,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
) -> Option<BsdResult<i64>> {
    if mib.len() < 2 || mib[0] != 0 {
        return None;
    }
    let sub = mib[1];
    let target = &mib[2..];
    match sub {
        1 => {
            if let Some(Ok(rc)) =
                super::super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp)
            {
                return Some(Ok(rc));
            }
            if let Some(ent) = PHASE55_EXTRA_SORTED_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut b = ent.name.as_bytes().to_vec();
                b.push(0);
                return Some(write_sysctl_output(proc, oldp, oldlenp, &b, false));
            }
            let interior_name = match target {
                [3, 0] => Some("vfs.generic\0"),
                [3, 0, 2] => Some("vfs.generic.conf\0"),
                [7, 1] => Some("machdep.cpu\0"),
                [9, 1] => Some("security.mac\0"),
                _ => None,
            };
            if let Some(s) = interior_name {
                return Some(write_sysctl_output(proc, oldp, oldlenp, s.as_bytes(), false));
            }
            Some(Err(Errno::Enoent))
        }
        2 => {
            let next_a = find_next_in_slice(SORTED_SYSCTL_LEAF_OIDS, target);
            let next_b = find_next_in_slice(PHASE55_EXTRA_SORTED_LEAF_OIDS, target);
            let chosen = match (next_a, next_b) {
                (Some(a), Some(b)) => {
                    if a.mib <= b.mib {
                        Some(a)
                    } else {
                        Some(b)
                    }
                }
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let Some(next_ent) = chosen else {
                return Some(Err(Errno::Enoent));
            };
            let mut oid_bytes = Vec::with_capacity(next_ent.mib.len() * 4);
            for &v in next_ent.mib {
                oid_bytes.extend_from_slice(&v.to_le_bytes());
            }
            Some(write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false))
        }
        4 => {
            if let Some(Ok(rc)) =
                super::super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp)
            {
                return Some(Ok(rc));
            }
            if let Some(ent) = PHASE55_EXTRA_SORTED_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let out = encode_oidfmt_payload(ent.kind, ent.fmt);
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            if target.len() == 4 && target[0..3] == [3, 0, 2] {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_STRUCT, "S,vfsconf");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            if target.len() >= 2 && target[0] == 1 && matches!(target[1], 14 | 38 | 49) {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_OPAQUE, "S,proc");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            let is_extra_node = !target.is_empty()
                && (target == [3, 0, 2]
                    || PHASE55_EXTRA_SORTED_LEAF_OIDS
                        .iter()
                        .any(|e| e.mib.len() > target.len() && e.mib.starts_with(target)));
            if is_extra_node {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_NODE, "N");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            Some(Err(Errno::Enoent))
        }
        5 => super::super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp),
        _ => None,
    }
}

fn encode_darwin_vfsconf_40b(name: &[u8], typenum: i32, refcount: i32, flags: i32) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    let n = name.len().min(15);
    b[4..4 + n].copy_from_slice(&name[..n]);
    b[20..24].copy_from_slice(&typenum.to_le_bytes());
    b[24..28].copy_from_slice(&refcount.to_le_bytes());
    b[28..32].copy_from_slice(&flags.to_le_bytes());
    b
}

/// Evaluates `CTL_VFS` `VFS_GENERIC` (`[3, 0, ...]`) OIDs for Darwin 25 `/usr/bin/lsvfs`:
/// - `[3, 0, 1]` (`vfs.generic.maxtypenum`): `5i32`
/// - `[3, 0, 2, idx]` (`vfs.generic.conf.<idx>`): `40`-byte `struct vfsconf` for `1..=4`
///   (`apfs`, `hfs`, `devfs`, `autofs`), `Errno::Enotsup` (`45`) for empty slot `0`
///   (required by `lsvfs` `@ 0x100000711`), and `Errno::Einval` for `< 0` or `>= 5`.
pub(crate) fn try_evaluate_phase55_vfs_sysctl(mib: &[i32]) -> Option<BsdResult<(Vec<u8>, bool)>> {
    if mib.len() < 3 || mib[0] != 3 || mib[1] != 0 {
        return None;
    }
    match mib[2] {
        1 if mib.len() == 3 => Some(Ok((5i32.to_le_bytes().to_vec(), true))),
        2 if mib.len() == 4 => {
            let idx = mib[3];
            let res = match idx {
                0 => Err(Errno::Enotsup),
                1 => Ok((encode_darwin_vfsconf_40b(b"apfs", 1, 1, 0x0000_9000), false)),
                2 => Ok((encode_darwin_vfsconf_40b(b"hfs", 2, 0, 0x0000_9000), false)),
                3 => Ok((encode_darwin_vfsconf_40b(b"devfs", 3, 1, 0x0000_8000), false)),
                4 => Ok((encode_darwin_vfsconf_40b(b"autofs", 4, 0, 0), false)),
                _ => Err(Errno::Einval),
            };
            Some(res)
        }
        _ => Some(Err(Errno::Enoent)),
    }
}
