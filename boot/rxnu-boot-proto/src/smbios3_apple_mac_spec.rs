#![forbid(unsafe_code)]

//! DMTF `SMBIOS 3.0` (`_SM3_`) 64-bit Entry Point and Apple Mac hardware
//! structure table parser/builder (zero-allocation `#![no_std]`).

pub const SMBIOS3_ANCHOR: [u8; 5] = *b"_SM3_";
pub const SMBIOS3_ENTRY_POINT_LEN: usize = 24;
pub const SMBIOS3_MAJOR_VERSION: u8 = 3;
pub const SMBIOS3_ENTRY_POINT_REV: u8 = 1;

pub const SMBIOS_TYPE_BIOS_INFO: u8 = 0;
pub const SMBIOS_TYPE_SYSTEM_INFO: u8 = 1;
pub const SMBIOS_TYPE_BASEBOARD_INFO: u8 = 2;
pub const SMBIOS_TYPE_PROCESSOR_INFO: u8 = 4;
pub const SMBIOS_TYPE_MEMORY_DEVICE: u8 = 17;
pub const SMBIOS_TYPE_END_OF_TABLE: u8 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbiosError {
    BufferTooSmall,
    InvalidAnchor,
    InvalidLength,
    InvalidMajorVersion,
    InvalidChecksum,
    MalformedStructure,
    MissingEndOfTable,
    StringTooLong,
}

/// DMTF `SMBIOS 3.0` 64-bit Entry Point Structure (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Smbios3EntryPoint {
    pub checksum: u8,
    pub length: u8,
    pub major_version: u8,
    pub minor_version: u8,
    pub docrev: u8,
    pub entry_point_rev: u8,
    pub reserved: u8,
    pub table_max_size: u32,
    pub table_address: u64,
}

impl Smbios3EntryPoint {
    pub const fn new(table_max_size: u32, table_address: u64, minor_version: u8) -> Self {
        Self {
            checksum: 0,
            length: SMBIOS3_ENTRY_POINT_LEN as u8,
            major_version: SMBIOS3_MAJOR_VERSION,
            minor_version,
            docrev: 0,
            entry_point_rev: SMBIOS3_ENTRY_POINT_REV,
            reserved: 0,
            table_max_size,
            table_address,
        }
    }

    pub fn checksum_valid(bytes: &[u8]) -> bool {
        if bytes.len() < SMBIOS3_ENTRY_POINT_LEN {
            return false;
        }
        let sum = bytes[..SMBIOS3_ENTRY_POINT_LEN]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        sum == 0
    }

    pub fn encode(&self) -> [u8; SMBIOS3_ENTRY_POINT_LEN] {
        let mut out = [0u8; SMBIOS3_ENTRY_POINT_LEN];
        out[0..5].copy_from_slice(&SMBIOS3_ANCHOR);
        out[5] = 0; // checksum filled below
        out[6] = SMBIOS3_ENTRY_POINT_LEN as u8;
        out[7] = self.major_version;
        out[8] = self.minor_version;
        out[9] = self.docrev;
        out[10] = self.entry_point_rev;
        out[11] = self.reserved;
        out[12..16].copy_from_slice(&self.table_max_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.table_address.to_le_bytes());
        let sum = out.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        out[5] = 0u8.wrapping_sub(sum);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SmbiosError> {
        if bytes.len() < SMBIOS3_ENTRY_POINT_LEN {
            return Err(SmbiosError::BufferTooSmall);
        }
        if bytes[0..5] != SMBIOS3_ANCHOR {
            return Err(SmbiosError::InvalidAnchor);
        }
        if bytes[6] != SMBIOS3_ENTRY_POINT_LEN as u8 {
            return Err(SmbiosError::InvalidLength);
        }
        if bytes[7] != SMBIOS3_MAJOR_VERSION {
            return Err(SmbiosError::InvalidMajorVersion);
        }
        if !Self::checksum_valid(bytes) {
            return Err(SmbiosError::InvalidChecksum);
        }
        Ok(Self {
            checksum: bytes[5],
            length: bytes[6],
            major_version: bytes[7],
            minor_version: bytes[8],
            docrev: bytes[9],
            entry_point_rev: bytes[10],
            reserved: bytes[11],
            table_max_size: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            table_address: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        })
    }
}

/// Raw parsed SMBIOS structure with formatted section and double-NUL string table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosRawStruct<'a> {
    pub struct_type: u8,
    pub handle: u16,
    pub formatted: &'a [u8],
    pub strings_raw: &'a [u8],
}

impl<'a> SmbiosRawStruct<'a> {
    /// Returns the 1-indexed string from the trailing double-NUL string section.
    pub fn str_at(&self, index: u8) -> Option<&'a str> {
        if index == 0 {
            return None;
        }
        let mut cur = 1u8;
        let mut start = 0usize;
        for i in 0..self.strings_raw.len() {
            if self.strings_raw[i] == 0 {
                if cur == index {
                    return core::str::from_utf8(&self.strings_raw[start..i]).ok();
                }
                cur = cur.checked_add(1)?;
                start = i + 1;
            }
        }
        None
    }
}

/// Zero-allocation iterator over an SMBIOS structure table buffer.
pub struct SmbiosTableCursor<'a> {
    data: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> SmbiosTableCursor<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            done: false,
        }
    }

    pub fn next_struct(&mut self) -> Result<Option<SmbiosRawStruct<'a>>, SmbiosError> {
        if self.done || self.pos >= self.data.len() {
            return Ok(None);
        }
        if self.pos + 4 > self.data.len() {
            return Err(SmbiosError::MalformedStructure);
        }
        let struct_type = self.data[self.pos];
        let fmt_len = self.data[self.pos + 1] as usize;
        let handle = u16::from_le_bytes([self.data[self.pos + 2], self.data[self.pos + 3]]);
        if fmt_len < 4 || self.pos + fmt_len > self.data.len() {
            return Err(SmbiosError::MalformedStructure);
        }
        let formatted = &self.data[self.pos..self.pos + fmt_len];
        let str_start = self.pos + fmt_len;
        let mut end = None;
        if str_start + 1 < self.data.len() {
            for i in str_start..(self.data.len() - 1) {
                if self.data[i] == 0 && self.data[i + 1] == 0 {
                    end = Some(i + 2);
                    break;
                }
            }
        }
        let str_end = end.ok_or(SmbiosError::MalformedStructure)?;
        let strings_raw = &self.data[str_start..str_end];
        self.pos = str_end;
        if struct_type == SMBIOS_TYPE_END_OF_TABLE {
            self.done = true;
        }
        Ok(Some(SmbiosRawStruct {
            struct_type,
            handle,
            formatted,
            strings_raw,
        }))
    }
}

/// Typed SMBIOS Type 0 (BIOS Information).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosBiosInfo<'a> {
    pub vendor: &'a str,
    pub version: &'a str,
    pub release_date: &'a str,
    pub major_release: u8,
    pub minor_release: u8,
}

/// Typed SMBIOS Type 1 (System Information).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosSystemInfo<'a> {
    pub manufacturer: &'a str,
    pub product_name: &'a str,
    pub version: &'a str,
    pub serial_number: &'a str,
    pub uuid: [u8; 16],
    pub wake_up_type: u8,
    pub sku_number: &'a str,
    pub family: &'a str,
}

/// Typed SMBIOS Type 2 (Baseboard Information).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosBaseboardInfo<'a> {
    pub manufacturer: &'a str,
    pub product: &'a str,
    pub version: &'a str,
    pub serial_number: &'a str,
}

/// Typed SMBIOS Type 4 (Processor Information).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosProcessorInfo<'a> {
    pub socket: &'a str,
    pub manufacturer: &'a str,
    pub version: &'a str,
    pub max_speed_mhz: u16,
    pub current_speed_mhz: u16,
    pub core_count: u8,
    pub thread_count: u8,
}

/// Typed SMBIOS Type 17 (Memory Device).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosMemoryDevice<'a> {
    pub size_mb: u16,
    pub speed_mts: u16,
    pub device_locator: &'a str,
    pub bank_locator: &'a str,
    pub manufacturer: &'a str,
    pub serial_number: &'a str,
    pub part_number: &'a str,
}

pub fn decode_system_info<'a>(raw: &SmbiosRawStruct<'a>) -> Result<SmbiosSystemInfo<'a>, SmbiosError> {
    if raw.struct_type != SMBIOS_TYPE_SYSTEM_INFO || raw.formatted.len() < 27 {
        return Err(SmbiosError::MalformedStructure);
    }
    let f = raw.formatted;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&f[8..24]);
    Ok(SmbiosSystemInfo {
        manufacturer: raw.str_at(f[4]).unwrap_or(""),
        product_name: raw.str_at(f[5]).unwrap_or(""),
        version: raw.str_at(f[6]).unwrap_or(""),
        serial_number: raw.str_at(f[7]).unwrap_or(""),
        uuid,
        wake_up_type: f[24],
        sku_number: raw.str_at(f[25]).unwrap_or(""),
        family: raw.str_at(f[26]).unwrap_or(""),
    })
}

pub fn decode_bios_info<'a>(raw: &SmbiosRawStruct<'a>) -> Result<SmbiosBiosInfo<'a>, SmbiosError> {
    if raw.struct_type != SMBIOS_TYPE_BIOS_INFO || raw.formatted.len() < 24 {
        return Err(SmbiosError::MalformedStructure);
    }
    let f = raw.formatted;
    Ok(SmbiosBiosInfo {
        vendor: raw.str_at(f[4]).unwrap_or(""),
        version: raw.str_at(f[5]).unwrap_or(""),
        release_date: raw.str_at(f[8]).unwrap_or(""),
        major_release: f[20],
        minor_release: f[21],
    })
}

pub fn decode_baseboard_info<'a>(
    raw: &SmbiosRawStruct<'a>,
) -> Result<SmbiosBaseboardInfo<'a>, SmbiosError> {
    if raw.struct_type != SMBIOS_TYPE_BASEBOARD_INFO || raw.formatted.len() < 15 {
        return Err(SmbiosError::MalformedStructure);
    }
    let f = raw.formatted;
    Ok(SmbiosBaseboardInfo {
        manufacturer: raw.str_at(f[4]).unwrap_or(""),
        product: raw.str_at(f[5]).unwrap_or(""),
        version: raw.str_at(f[6]).unwrap_or(""),
        serial_number: raw.str_at(f[7]).unwrap_or(""),
    })
}

pub fn decode_processor_info<'a>(
    raw: &SmbiosRawStruct<'a>,
) -> Result<SmbiosProcessorInfo<'a>, SmbiosError> {
    if raw.struct_type != SMBIOS_TYPE_PROCESSOR_INFO || raw.formatted.len() < 42 {
        return Err(SmbiosError::MalformedStructure);
    }
    let f = raw.formatted;
    Ok(SmbiosProcessorInfo {
        socket: raw.str_at(f[4]).unwrap_or(""),
        manufacturer: raw.str_at(f[7]).unwrap_or(""),
        version: raw.str_at(f[16]).unwrap_or(""),
        max_speed_mhz: u16::from_le_bytes([f[20], f[21]]),
        current_speed_mhz: u16::from_le_bytes([f[22], f[23]]),
        core_count: f[35],
        thread_count: f[37],
    })
}

pub fn decode_memory_device<'a>(
    raw: &SmbiosRawStruct<'a>,
) -> Result<SmbiosMemoryDevice<'a>, SmbiosError> {
    if raw.struct_type != SMBIOS_TYPE_MEMORY_DEVICE || raw.formatted.len() < 34 {
        return Err(SmbiosError::MalformedStructure);
    }
    let f = raw.formatted;
    Ok(SmbiosMemoryDevice {
        size_mb: u16::from_le_bytes([f[12], f[13]]),
        device_locator: raw.str_at(f[16]).unwrap_or(""),
        bank_locator: raw.str_at(f[17]).unwrap_or(""),
        speed_mts: u16::from_le_bytes([f[21], f[22]]),
        manufacturer: raw.str_at(f[23]).unwrap_or(""),
        serial_number: raw.str_at(f[24]).unwrap_or(""),
        part_number: raw.str_at(f[26]).unwrap_or(""),
    })
}

fn write_struct(
    out: &mut [u8],
    pos: &mut usize,
    formatted: &[u8],
    strings: &[&str],
) -> Result<(), SmbiosError> {
    let mut need = formatted.len();
    if strings.is_empty() {
        need += 2;
    } else {
        for s in strings {
            need += s.len() + 1;
        }
        need += 1;
    }
    if *pos + need > out.len() {
        return Err(SmbiosError::BufferTooSmall);
    }
    out[*pos..*pos + formatted.len()].copy_from_slice(formatted);
    *pos += formatted.len();
    if strings.is_empty() {
        out[*pos] = 0;
        out[*pos + 1] = 0;
        *pos += 2;
    } else {
        for s in strings {
            if s.as_bytes().contains(&0) {
                return Err(SmbiosError::StringTooLong);
            }
            out[*pos..*pos + s.len()].copy_from_slice(s.as_bytes());
            *pos += s.len();
            out[*pos] = 0;
            *pos += 1;
        }
        out[*pos] = 0;
        *pos += 1;
    }
    Ok(())
}

/// Builds a self-consistent Apple Mac SMBIOS 3.0 structure table (Types 0, 1, 2, 4, 17, 127)
/// into `out` and returns `(entry_point, bytes_written)`.
pub fn build_apple_mac_smbios3_bundle(
    out: &mut [u8],
    table_phys_addr: u64,
    product_name: &str,
    serial: &str,
    uuid: [u8; 16],
) -> Result<(Smbios3EntryPoint, usize), SmbiosError> {
    let mut pos = 0usize;

    // Type 0: BIOS Information (24B formatted)
    let mut t0 = [0u8; 24];
    t0[0] = SMBIOS_TYPE_BIOS_INFO;
    t0[1] = 24;
    t0[2..4].copy_from_slice(&0u16.to_le_bytes());
    t0[4] = 1; // Vendor
    t0[5] = 2; // Version
    t0[8] = 3; // Release Date
    t0[20] = 20;
    t0[21] = 20;
    write_struct(out, &mut pos, &t0, &["Apple Inc.", "2020.41.1.0.0", "01/01/2026"])?;

    // Type 1: System Information (27B formatted)
    let mut t1 = [0u8; 27];
    t1[0] = SMBIOS_TYPE_SYSTEM_INFO;
    t1[1] = 27;
    t1[2..4].copy_from_slice(&1u16.to_le_bytes());
    t1[4] = 1; // Manufacturer
    t1[5] = 2; // Product Name
    t1[6] = 3; // Version
    t1[7] = 4; // Serial
    t1[8..24].copy_from_slice(&uuid);
    t1[24] = 0x06; // Power Switch
    t1[25] = 5; // SKU
    t1[26] = 6; // Family
    write_struct(
        out,
        &mut pos,
        &t1,
        &["Apple Inc.", product_name, "1.0", serial, "RXNU-MAC", "Mac"],
    )?;

    // Type 2: Baseboard Information (15B formatted)
    let mut t2 = [0u8; 15];
    t2[0] = SMBIOS_TYPE_BASEBOARD_INFO;
    t2[1] = 15;
    t2[2..4].copy_from_slice(&2u16.to_le_bytes());
    t2[4] = 1;
    t2[5] = 2;
    t2[6] = 3;
    t2[7] = 4;
    write_struct(
        out,
        &mut pos,
        &t2,
        &["Apple Inc.", "Mac-27AD2F918AE68F61", product_name, serial],
    )?;

    // Type 4: Processor Information (42B formatted)
    let mut t4 = [0u8; 42];
    t4[0] = SMBIOS_TYPE_PROCESSOR_INFO;
    t4[1] = 42;
    t4[2..4].copy_from_slice(&4u16.to_le_bytes());
    t4[4] = 1; // Socket
    t4[7] = 2; // Manufacturer
    t4[16] = 3; // Version
    t4[20..22].copy_from_slice(&3500u16.to_le_bytes());
    t4[22..24].copy_from_slice(&3500u16.to_le_bytes());
    t4[35] = 8; // Core count
    t4[37] = 16; // Thread count
    write_struct(
        out,
        &mut pos,
        &t4,
        &["LGA3647", "Intel(R) Corporation", "Intel Xeon W-3223"],
    )?;

    // Type 17: Memory Device (34B formatted)
    let mut t17 = [0u8; 34];
    t17[0] = SMBIOS_TYPE_MEMORY_DEVICE;
    t17[1] = 34;
    t17[2..4].copy_from_slice(&17u16.to_le_bytes());
    t17[12..14].copy_from_slice(&16384u16.to_le_bytes()); // 16 GiB
    t17[16] = 1; // Device locator
    t17[17] = 2; // Bank locator
    t17[21..23].copy_from_slice(&2933u16.to_le_bytes());
    t17[23] = 3; // Manufacturer
    t17[24] = 4; // Serial
    t17[26] = 5; // Part number
    write_struct(
        out,
        &mut pos,
        &t17,
        &["DIMM0", "BANK 0", "Samsung", "00001234", "M393A2K40DB3"],
    )?;

    // Type 127: End-of-Table (4B formatted + \0\0)
    let mut t127 = [0u8; 4];
    t127[0] = SMBIOS_TYPE_END_OF_TABLE;
    t127[1] = 4;
    t127[2..4].copy_from_slice(&127u16.to_le_bytes());
    write_struct(out, &mut pos, &t127, &[])?;

    let ep = Smbios3EntryPoint::new(pos as u32, table_phys_addr, 3);
    Ok((ep, pos))
}
