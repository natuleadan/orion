//! DDL tokenizer.

use crate::GenError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Tok {
    Word(String),
    Quoted(String),
    StrLit(String),
    Sym(u8),
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

pub(super) fn validate_identifier(name: &str) -> Result<(), GenError> {
    let valid = name.bytes().next().is_some_and(is_ident_start)
        && name.bytes().all(is_ident_continue)
        && name.len() <= 128;
    if !valid {
        return Err(GenError::InvalidManifestValue(format!("identifier '{name}'")));
    }
    Ok(())
}

pub(super) fn tokenize(input: &str) -> Result<Vec<Tok>, GenError> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let byte = bytes[pos];
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => pos += 1,
            b'-' if bytes.get(pos + 1) == Some(&b'-') => {
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
            }
            b'/' if bytes.get(pos + 1) == Some(&b'*') => {
                pos += 2;
                let mut closed = false;
                while pos + 1 < bytes.len() {
                    if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        pos += 2;
                        closed = true;
                        break;
                    }
                    pos += 1;
                }
                if !closed {
                    return Err(GenError::InvalidManifestValue(String::from("unterminated comment")));
                }
            }
            b'(' | b')' | b',' | b';' | b'.' => {
                tokens.push(Tok::Sym(byte));
                pos += 1;
            }
            b'"' | b'`' => tokens.push(Tok::Quoted(scan_quoted(bytes, &mut pos, byte, byte)?)),
            b'\'' => tokens.push(Tok::StrLit(scan_string_literal(bytes, &mut pos)?)),
            b'[' => tokens.push(Tok::Quoted(scan_quoted(bytes, &mut pos, b'[', b']')?)),
            _ if is_ident_start(byte) || byte.is_ascii_digit() => {
                let start = pos;
                while pos < bytes.len() && is_ident_continue(bytes[pos]) {
                    pos += 1;
                }
                let word = std::str::from_utf8(&bytes[start..pos])
                    .map_err(|_err| GenError::InvalidManifestValue(String::from("word is not UTF-8")))?;
                if !word.is_empty() {
                    tokens.push(Tok::Word(String::from(word)));
                }
            }
            _ => {
                tokens.push(Tok::Sym(byte));
                pos += 1;
            }
        }
    }
    Ok(tokens)
}

fn scan_quoted(bytes: &[u8], pos: &mut usize, open: u8, close: u8) -> Result<String, GenError> {
    *pos += 1;
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos] != close {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return Err(GenError::InvalidManifestValue(String::from("unterminated quoted identifier")));
    }
    let _ = open;
    let name = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_err| GenError::InvalidManifestValue(String::from("identifier is not UTF-8")))?;
    *pos += 1;
    Ok(String::from(name))
}

fn scan_string_literal(bytes: &[u8], pos: &mut usize) -> Result<String, GenError> {
    *pos += 1;
    let mut literal = String::new();
    let mut closed = false;
    while *pos < bytes.len() {
        if bytes[*pos] == b'\'' {
            if bytes.get(*pos + 1) == Some(&b'\'') {
                literal.push('\'');
                *pos += 2;
                continue;
            }
            *pos += 1;
            closed = true;
            break;
        }
        let start = *pos;
        while *pos < bytes.len() && bytes[*pos] != b'\'' {
            *pos += 1;
        }
        literal.push_str(
            std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_err| GenError::InvalidManifestValue(String::from("string literal is not UTF-8")))?,
        );
    }
    if !closed {
        return Err(GenError::InvalidManifestValue(String::from("unterminated string literal")));
    }
    Ok(literal)
}
