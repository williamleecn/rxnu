//! Exact Darwin / XNU BSD `errno` constants (`xnu/bsd/sys/errno.h`).

use rxnu_mach::KernReturn;
use rxnu_net::NetError;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    Eperm = 1,
    Enoent = 2,
    Esrch = 3,
    Eintr = 4,
    Eio = 5,
    Enxio = 6,
    E2big = 7,
    Enoexec = 8,
    Ebadf = 9,
    Echild = 10,
    Edeadlk = 11,
    Enomem = 12,
    Eacces = 13,
    Efault = 14,
    Ebusy = 16,
    Eexist = 17,
    Exdev = 18,
    Enodev = 19,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Emfile = 24,
    Enotty = 25,
    Efbig = 27,
    Enospc = 28,
    Espipe = 29,
    Erofs = 30,
    Epipe = 32,
    Erange = 34,
    Eagain = 35,
    Einprogress = 36,
    Ealready = 37,
    Enotsock = 38,
    Emsgsize = 40,
    Enoprotoopt = 42,
    Enotsup = 45,
    Eafnosupport = 47,
    Eaddrinuse = 48,
    Eaddrnotavail = 49,
    Enetunreach = 51,
    Econnreset = 54,
    Eisconn = 56,
    Enotconn = 57,
    Etimedout = 60,
    Econnrefused = 61,
    Eloop = 62,
    Enametoolong = 63,
    Ehostunreach = 65,
    Enotempty = 66,
    Estale = 70,
    Enosys = 78,
    Eoverflow = 84,
    Ebadexec = 85,
    Ebadarch = 86,
    Enomsg = 91,
    Enoattr = 93,
}

impl Errno {
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    pub const fn from_net_error(e: NetError) -> Self {
        match e {
            NetError::BadFamily => Self::Eafnosupport,
            NetError::BadSockType
            | NetError::BadPacket
            | NetError::NotBound
            | NetError::NotListening => Self::Einval,
            NetError::BadDescriptor => Self::Enotsock,
            NetError::AddrInUse => Self::Eaddrinuse,
            NetError::AddrNotAvail => Self::Eaddrnotavail,
            NetError::NotConnected => Self::Enotconn,
            NetError::WouldBlock => Self::Eagain,
            NetError::ConnRefused => Self::Econnrefused,
            NetError::AlreadyConnecting => Self::Ealready,
            NetError::AlreadyConnected => Self::Eisconn,
            NetError::ConnReset => Self::Econnreset,
            NetError::PacketFiltered => Self::Eperm,
        }
    }

    pub const fn from_kern_return(kr: KernReturn) -> Self {
        match kr {
            KernReturn::InvalidAddress => Self::Efault,
            KernReturn::ProtectionFailure => Self::Eacces,
            KernReturn::NoSpace | KernReturn::ResourceShortage => Self::Enomem,
            KernReturn::InvalidArgument | KernReturn::InvalidValue => Self::Einval,
            KernReturn::NameExists => Self::Eexist,
            KernReturn::InvalidName | KernReturn::InvalidRight => Self::Ebadf,
            KernReturn::NotSupported => Self::Enosys,
            _ => Self::Eio,
        }
    }
}

pub type BsdResult<T> = Result<T, Errno>;
