//! The whole disk laid out in sector order: every partition (with its type name) and every stretch of the disk that
//! no partition covers ("Unallocated": the space before the first partition, between partitions, and after the last,
//! which includes the backup GPT).

/// One line of the disk map.
#[derive(Debug, PartialEq, Eq)]
pub enum MapRow {
    /// Sectors no partition covers: first sector, number of sectors.
    Gap(u64, u64),
    /// The partition with this key (as given to `layout`); `nested` when it lies inside the one before (a logical
    /// partition inside an MBR extended partition).
    Part(usize, bool),
}

/// Put partitions, as (key, first sector, sectors), in disk order and fill in the gaps up to `total` sectors.
pub fn layout(parts: &[(usize, u64, u64)], total: u64) -> Vec<MapRow> {
    let mut sorted = parts.to_vec();
    sorted.sort_by_key(|p| (p.1, std::cmp::Reverse(p.2)));
    let mut rows = Vec::new();
    let mut cursor = 0u64; // the first sector after everything listed so far
    for (key, start, len) in sorted {
        if start > cursor {
            rows.push(MapRow::Gap(cursor, start - cursor));
        }
        let nested = start < cursor;
        rows.push(MapRow::Part(key, nested));
        cursor = cursor.max(start + len);
    }
    if total > cursor {
        rows.push(MapRow::Gap(cursor, total - cursor));
    }
    rows
}

/// A readable name for a partition type: a GPT type GUID or an MBR type byte ("0x07").
pub fn type_name(kind: &str) -> String {
    let k = match kind.get(..2) {
        Some("0x" | "0X") => format!("0x{}", kind[2..].to_ascii_uppercase()),
        _ => kind.to_ascii_uppercase(),
    };
    let name = match k.as_str() {
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Basic data partition",
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI system partition",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft reserved partition",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows recovery environment",
        "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D" => "Windows Storage Spaces",
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" => "Windows LDM metadata",
        "AF9B60A0-1431-4F62-BC68-3311714A69AD" => "Windows LDM data",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux filesystem",
        "0657FD6E-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "A19D880F-05FC-4D3B-A006-743F0F84911E" => "Linux RAID",
        "21686148-6449-6E6F-744E-656564454649" => "BIOS boot partition",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        "0x01" => "FAT12",
        "0x04" | "0x06" | "0x0E" => "FAT16",
        "0x07" => "NTFS / exFAT / HPFS",
        "0x0B" | "0x0C" => "FAT32",
        "0x05" | "0x0F" | "0x85" => "Extended partition",
        "0x27" => "Windows recovery environment",
        "0x42" => "Windows dynamic disk",
        "0x82" => "Linux swap",
        "0x83" => "Linux",
        "0x8E" => "Linux LVM",
        "0xA5" => "FreeBSD",
        "0xAF" => "Apple HFS / HFS+",
        "0xEE" => "GPT protective",
        "0xEF" => "EFI system partition",
        "0xFD" => "Linux RAID",
        "WHOLE-DISK" => "Whole disk (no partition table)",
        _ => return if kind.is_empty() { String::new() } else { format!("Type {kind}") },
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_are_found_before_between_and_after_partitions() {
        // The layout of the sample disk: 0-2047 free, 2048-1085439, 1085440-1288191, 1288192-1320959, 1320960-83884031, tail free.
        let parts = [(4, 2048, 1_083_392), (5, 1_085_440, 202_752), (6, 1_288_192, 32_768), (7, 1_320_960, 82_563_072)];
        let rows = layout(&parts, 83_886_080);
        assert_eq!(rows.first(), Some(&MapRow::Gap(0, 2048)));
        assert_eq!(rows.last(), Some(&MapRow::Gap(83_884_032, 2048)));
        assert_eq!(rows.len(), 6, "two gaps and four partitions, none between the partitions");
    }

    #[test]
    fn a_logical_partition_inside_an_extended_one_is_nested_and_makes_no_gap() {
        let rows = layout(&[(0, 63, 1000), (1, 1063, 5000), (4, 1126, 2000), (5, 3189, 2000)], 6063);
        assert_eq!(rows, vec![MapRow::Gap(0, 63), MapRow::Part(0, false), MapRow::Part(1, false), MapRow::Part(4, true), MapRow::Part(5, true)]);
    }

    #[test]
    fn a_whole_disk_with_no_partitions_is_one_gap_and_names_are_readable() {
        assert_eq!(layout(&[], 100), vec![MapRow::Gap(0, 100)]);
        assert_eq!(type_name("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"), "EFI system partition");
        assert_eq!(type_name("0x07"), "NTFS / exFAT / HPFS");
        assert_eq!(type_name(""), "");
    }
}
