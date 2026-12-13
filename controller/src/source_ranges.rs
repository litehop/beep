//! `spec.loadBalancerSourceRanges` as `SOURCE_RANGES` rows: pure parsing and
//! row derivation, no I/O.
//!
//! A front is restricted whenever the Service lists at least one entry. An
//! entry that is not a CIDR makes the whole list invalid, and an invalid list
//! produces no rows: the front is still published (flag set) but admits no
//! client, never an open front.

use beep_common::{parse_source_cidr, LbFrontKey, SourceCidr, SourceRangeData};

/// A v6 range inside `::ffff:0:0/96` spells v4 client addresses in v6 form;
/// only the plain v4 notation may express those.
fn is_v4_mapped_cidr(cidr: &SourceCidr) -> bool {
    !cidr.v4 && cidr.bits >= 96 && cidr.addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
}

/// The parsed `spec.loadBalancerSourceRanges` of one Service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceRanges {
    ranges: Vec<SourceCidr>,
    invalid: Vec<String>,
}

impl SourceRanges {
    pub fn parse<'a>(entries: impl IntoIterator<Item = &'a str>) -> Self {
        let mut out = Self::default();
        for entry in entries {
            match parse_source_cidr(entry) {
                Some(cidr) if !is_v4_mapped_cidr(&cidr) => out.ranges.push(cidr),
                _ => out.invalid.push(entry.to_owned()),
            }
        }
        out
    }

    /// Whether the Service asked for any restriction. Empty or unset allows all.
    pub fn restricted(&self) -> bool {
        !self.ranges.is_empty() || !self.invalid.is_empty()
    }

    /// The entries that are not valid CIDRs.
    pub fn invalid(&self) -> &[String] {
        &self.invalid
    }

    /// The trie rows (`SourceRangeData`, `prefix_len`) admitting clients to
    /// `front`: only ranges of the front's own address family, none at all
    /// while any entry is invalid. A v4 front with only v6 ranges has no rows
    /// and so admits nobody, which is what the Service asked for.
    pub fn rows(&self, front: LbFrontKey) -> Vec<(SourceRangeData, u32)> {
        if !self.invalid.is_empty() {
            return Vec::new();
        }
        let mut rows: Vec<_> = self.ranges.iter().filter_map(|c| c.row(front)).collect();
        rows.sort_by_key(|(data, len)| (data.client, *len));
        rows.dedup();
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn front(v4: bool) -> LbFrontKey {
        let front_ip = if v4 {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 10]
        } else {
            [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]
        };
        LbFrontKey {
            front_ip,
            front_port: 80u16.to_be(),
            proto: 6,
            _pad: 0,
        }
    }

    fn parse(entries: &[&str]) -> SourceRanges {
        SourceRanges::parse(entries.iter().copied())
    }

    #[test]
    fn unset_or_empty_list_leaves_the_front_open_as_before() {
        let ranges = parse(&[]);
        assert!(
            !ranges.restricted(),
            "an unrestricted Service must not get the restriction flag"
        );
        assert!(ranges.rows(front(true)).is_empty());
    }

    #[test]
    fn v4_cidr_becomes_a_mapped_prefix_under_the_fronts_160_bit_head() {
        let ranges = parse(&["10.1.2.3/8"]);
        assert!(ranges.restricted());
        let rows = ranges.rows(front(true));
        assert_eq!(rows.len(), 1);
        let (data, len) = rows[0];
        assert_eq!(len, 160 + 96 + 8, "v4 /8 is a /104 in the mapped space");
        assert_eq!(
            data.client,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 0],
            "host bits are cleared so equivalent CIDRs are one row"
        );
        assert_eq!(data.front, front(true));
    }

    #[test]
    fn v6_cidr_is_only_programmed_on_v6_fronts_and_v4_only_on_v4_fronts() {
        let ranges = parse(&["10.0.0.0/8", "2001:db8::/32"]);
        let v4 = ranges.rows(front(true));
        let v6 = ranges.rows(front(false));
        assert_eq!(v4.len(), 1, "a v6 range must not widen a v4 front");
        assert_eq!(v6.len(), 1, "a v4 range must not widen a v6 front");
        assert_eq!(v6[0].1, 160 + 32);
        assert_eq!(v6[0].0.client[..4], [0x20, 1, 0xd, 0xb8]);
    }

    #[test]
    fn v6_only_ranges_leave_a_v4_front_admitting_nobody_not_everybody() {
        let ranges = parse(&["::/0"]);
        assert!(ranges.restricted());
        assert!(
            ranges.rows(front(true)).is_empty(),
            "::/0 must not match v4 clients through the v4-mapped space"
        );
    }

    #[test]
    fn v4_mapped_v6_cidr_is_invalid_so_it_cannot_alias_a_v4_source_range() {
        for bad in [
            "::ffff:10.0.0.0/104",
            "::ffff:0:0/96",
            "::ffff:192.0.2.1/128",
        ] {
            let ranges = parse(&[bad]);
            assert_eq!(ranges.invalid(), [bad], "{bad} must be reported as invalid");
            assert!(
                ranges.rows(front(true)).is_empty() && ranges.rows(front(false)).is_empty(),
                "{bad} must program no rows, or it matches v4 clients under a v6 spelling"
            );
        }
        assert!(
            parse(&["::/0", "::ffff:0:0/80"]).invalid().is_empty(),
            "ranges that merely cover the mapped block are ordinary v6 ranges"
        );
    }

    #[test]
    fn duplicate_cidrs_collapse_to_one_row() {
        let ranges = parse(&["10.0.0.0/8", "10.9.9.9/8"]);
        assert_eq!(ranges.rows(front(true)).len(), 1);
    }

    #[test]
    fn invalid_entry_fails_closed_with_no_rows_even_beside_valid_ones() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "2001:db8::/129",
            "nope/8",
            "10.0.0.0/x",
            "",
        ] {
            let ranges = parse(&["10.0.0.0/8", bad]);
            assert!(ranges.restricted(), "{bad:?}: the flag must stay set");
            assert_eq!(ranges.invalid(), [bad], "{bad:?} must be reported");
            assert!(
                ranges.rows(front(true)).is_empty(),
                "{bad:?}: a half-valid list must not admit anyone"
            );
        }
    }

    #[test]
    fn zero_length_prefix_admits_every_client_of_the_family() {
        let rows = parse(&["0.0.0.0/0"]).rows(front(true));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, 160 + 96, "/0 keeps only the v4-mapped /96 head");
    }
}
