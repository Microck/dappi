//! Minimal strict RFC 8259 JSON parser and serializer.
//!
//! Avoids pulling `serde` + `serde_json` (~100-150 KiB) into tiny binaries that do not
//! otherwise depend on serde (such as Clept or standalone CLIs).

use std::collections::BTreeMap;
#[cfg(any(feature = "tray-ipc", test))]
use std::fmt::Write as _;

const MAX_DEPTH: usize = 32;

/// Subset of JSON values needed for release manifests and tray IPC messages.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    /// Grammar-validated JSON floating-point literal (stored raw to avoid pulling core's dec2flt tables).
    Float(String),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            Self::I64(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }

    #[cfg(any(feature = "tray-ipc", test))]
    pub(crate) fn encode(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    #[cfg(any(feature = "tray-ipc", test))]
    fn write_to(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::U64(n) => {
                let _ = write!(out, "{n}");
            }
            Self::I64(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(raw) => out.push_str(raw),
            Self::Str(s) => write_escaped_str(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

#[cfg(any(feature = "tray-ipc", test))]
pub(crate) fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\x08' => out.push_str(r#"\b"#),
            '\x0C' => out.push_str(r#"\f"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn parse(input: &str) -> Result<Value, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(format!("expected '{}' at offset {}", expected as char, self.pos)),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(Value::Str),
            Some(b't') => self.expect_literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|()| Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(format!("unexpected token at offset {}", self.pos)),
            None => Err("unexpected end of JSON".to_owned()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    out.push_str(
                        std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                            .map_err(|_| "invalid UTF-8 in string".to_owned())?,
                    );
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(
                        std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                            .map_err(|_| "invalid UTF-8 in string".to_owned())?,
                    );
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control char at offset {}", self.pos));
                }
                _ => self.pos += 1,
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let esc = self
            .peek()
            .ok_or_else(|| "unterminated escape sequence".to_owned())?;
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0C'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&first) {
                    if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return Err("unpaired high surrogate".to_owned());
                    }
                    self.pos += 2;
                    let second = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&second) {
                        return Err("invalid low surrogate".to_owned());
                    }
                    let cp = 0x10000
                        + (((first as u32 - 0xD800) << 10) | (second as u32 - 0xDC00));
                    let ch = char::from_u32(cp).ok_or_else(|| "invalid unicode scalar".to_owned())?;
                    out.push(ch);
                } else if (0xDC00..=0xDFFF).contains(&first) {
                    return Err("unexpected low surrogate".to_owned());
                } else {
                    let ch = char::from_u32(first as u32)
                        .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                    out.push(ch);
                }
            }
            _ => return Err(format!("invalid escape at offset {}", self.pos)),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_owned())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid hex escape".to_owned())?;
        self.pos += 4;
        u16::from_str_radix(text, 16).map_err(|_| "invalid hex escape".to_owned())
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("invalid fraction at offset {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent at offset {start}"));
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number UTF-8".to_owned())?;
        if is_float {
            Ok(Value::Float(raw.to_owned()))
        } else if negative {
            raw.parse::<i64>()
                .map(Value::I64)
                .map_err(|_| format!("integer out of range: {raw}"))
        } else {
            raw.parse::<u64>()
                .map(Value::U64)
                .map_err(|_| format!("integer out of range: {raw}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_manifest_shape_and_escapes() {
        let raw = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https:\/\/github.com\/Microck\/enquadre\/releases\/tag\/v0.2.0",
            "draft": false,
            "body": "line1\n\"quoted\"\t\uD83D\uDE80",
            "assets": {
                "enquadre.zip": { "url": "https://github.com/a/b", "size": 1234567 }
            }
        }"#;
        let parsed = parse(raw).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj["tag_name"].as_str(), Some("v0.2.0"));
        assert_eq!(
            obj["html_url"].as_str(),
            Some("https://github.com/Microck/enquadre/releases/tag/v0.2.0")
        );
        assert_eq!(obj["body"].as_str(), Some("line1\n\"quoted\"\t🚀"));
        assert_eq!(
            obj["assets"].as_object().unwrap()["enquadre.zip"].as_object().unwrap()["size"].as_u64(),
            Some(1_234_567)
        );
        let re_encoded = parsed.encode();
        assert_eq!(parse(&re_encoded).unwrap(), parsed);
    }

    #[test]
    fn rejects_excessive_depth_and_trailing_garbage() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert!(parse(&deep).is_err());
        assert!(parse(r#"{"a":1} extra"#).is_err());
        assert!(parse(r#"{"a":01}"#).is_err());
    }
}
