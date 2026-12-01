use std::{
    error::Error,
    io::{self, Write},
};

use crate::inventory::Inventory;

use super::{Device, GroupedReport};

pub(super) fn write(
    inventory: &Inventory,
    devices: Option<&[Device<'_>]>,
    mut out: impl Write,
) -> Result<(), Box<dyn Error>> {
    let (head, body) = include_str!("html/map.html")
        .split_once("</head>")
        .expect("HTML map template has a head");
    out.write_all(head.as_bytes())?;
    writeln!(
        out,
        "<style>{}</style>\n</head>",
        include_str!("html/map.css")
    )?;
    out.write_all(body.as_bytes())?;
    writeln!(
        out,
        r#"<script type="application/json" id="inventory-data">"#
    )?;
    let script = JsonScript(&mut out);
    if let Some(devices) = devices {
        serde_json::to_writer(script, &GroupedReport { inventory, devices })?;
    } else {
        serde_json::to_writer(script, inventory)?;
    }
    writeln!(
        out,
        "\n</script>\n<script>{}</script>\n</body>\n</html>",
        include_str!("html/map.js")
    )?;
    Ok(())
}

// A script element is raw text even when its MIME type is JSON. No user data
// may start a closing tag or HTML comment; decode the escape only in JSON.parse.
struct JsonScript<W>(W);

impl<W: Write> Write for JsonScript<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut chunks = bytes.split(|&byte| byte == b'<');
        self.0.write_all(chunks.next().unwrap_or_default())?;
        for chunk in chunks {
            self.0.write_all(br"\u003c")?;
            self.0.write_all(chunk)?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
