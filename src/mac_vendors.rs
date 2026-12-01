use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

pub(crate) struct VendorDb {
    prefixes: BTreeMap<u8, BTreeMap<u64, String>>,
}

impl VendorDb {
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let file = File::open(path)
            .map_err(|error| format!("cannot open MAC vendor table {path:?}: {error}"))?;
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut prefixes = BTreeMap::<_, BTreeMap<_, _>>::new();
        for number in 1.. {
            line.clear();
            if reader
                .read_line(&mut line)
                .map_err(|error| format!("MAC vendor table {path:?}, line {number}: {error}"))?
                == 0
            {
                break;
            }
            let row = line.trim();
            if row.is_empty() || row.starts_with('#') {
                continue;
            }
            let (bits, prefix, name) = parse_row(row)
                .ok_or_else(|| format!("MAC vendor table {path:?}, line {number}: expected PREFIX SHORT-NAME [LONG-NAME] in Wireshark manuf format"))?;
            prefixes
                .entry(bits)
                .or_default()
                .insert(prefix, name.to_owned());
        }
        Ok(Self { prefixes })
    }

    pub(crate) fn lookup(&self, mac: &str) -> Option<&str> {
        let (value, bits) = parse_hex_octets(mac)?;
        // Reject group addresses, locally administered addresses, and all-zero.
        if bits != 48 || value == 0 || value >> 40 & 0b11 != 0 {
            return None;
        }
        self.prefixes
            .iter()
            .rev()
            .find_map(|(&width, table)| table.get(&(value >> (48 - width))).map(String::as_str))
    }
}

fn parse_row(row: &str) -> Option<(u8, u64, &str)> {
    let whitespace = |c: char| c.is_ascii_whitespace();
    let (prefix, names) = row.split_once(whitespace)?;
    let names = names.trim_start();
    let (short, long) = names.split_once(whitespace).unwrap_or((names, ""));
    let long = long.trim();
    let name = if long.is_empty() { short } else { long };
    let (digits, mask) = prefix
        .split_once('/')
        .map_or((prefix, None), |(digits, mask)| (digits, Some(mask)));
    let (value, bits) = parse_hex_octets(digits)?;
    let width = match mask {
        Some(mask) => mask.parse::<u8>().ok()?,
        None => bits,
    };
    (width != 0 && width <= bits && !name.is_empty())
        .then(|| (width, value >> (bits - width), name))
}

fn parse_hex_octets(input: &str) -> Option<(u64, u8)> {
    let mut value = 0;
    let mut bits = 0;
    for octet in input.split([':', '-']) {
        if bits == 48 || octet.len() != 2 || !octet.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        value = value << 8 | u64::from(u8::from_str_radix(octet, 16).ok()?);
        bits += 8;
    }
    Some((value, bits))
}
