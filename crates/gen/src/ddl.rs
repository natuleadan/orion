//! Bounded DDL subset parser for `gen model` scaffolding.
//!
//! Accepts `CREATE TABLE` statements with column definitions, inline and
//! table-level primary keys, and common constraints. Anything outside the
//! subset (unknown types, malformed identifiers, oversized input) fails
//! closed with [`GenError::InvalidManifestValue`].

use crate::GenError;

/// Maximum DDL input size in bytes.
pub const MAX_DDL_BYTES: usize = 256 * 1024;

/// Maximum number of tables in one DDL input.
pub const MAX_DDL_TABLES: usize = 64;

/// Maximum number of columns per table.
pub const MAX_DDL_COLUMNS: usize = 128;

/// One column of a parsed table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdlColumn {
    /// Column name (unquoted identifier).
    pub name: String,
    /// Normalized SQL type (upper case, size suffix removed).
    pub sql_type: String,
    /// Mapped Rust type expression for generated code.
    pub rust_type: &'static str,
    /// Whether the column accepts nulls.
    pub nullable: bool,
    /// Whether the column belongs to the primary key.
    pub primary_key: bool,
}

/// One parsed `CREATE TABLE` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdlTable {
    /// Table name (unquoted, schema prefix removed).
    pub name: String,
    /// Columns in declaration order.
    pub columns: Vec<DdlColumn>,
}

#[path = "ddl_token.rs"]
mod token_impl;

use token_impl::{Tok, tokenize, validate_identifier};

fn map_sql_type(sql_type: &str) -> Result<&'static str, GenError> {
    Ok(match sql_type {
        "INT" | "INTEGER" | "SERIAL" | "MEDIUMINT" => "i32",
        "BIGINT" | "BIGSERIAL" => "i64",
        "SMALLINT" | "SMALLSERIAL" => "i16",
        "TINYINT" => "i8",
        "VARCHAR" | "CHAR" | "TEXT" | "JSON" | "JSONB" | "UUID" | "DATE" | "TIME" | "TIMESTAMP"
        | "DATETIME" | "DECIMAL" | "NUMERIC" => "String",
        "BOOLEAN" | "BOOL" => "bool",
        "DOUBLE" | "FLOAT" | "REAL" => "f64",
        "BLOB" | "BYTEA" | "BINARY" | "VARBINARY" => "Vec<u8>",
        _ => return Err(GenError::InvalidManifestValue(format!("unsupported column type '{sql_type}'"))),
    })
}

/// Parses bounded `CREATE TABLE` DDL into table/column descriptors.
///
/// # Errors
///
/// Returns [`GenError::InvalidManifestValue`] when the input exceeds a cap,
/// names a column type outside the supported map, or is malformed.
pub fn parse_ddl(input: &str) -> Result<Vec<DdlTable>, GenError> {
    if input.len() > MAX_DDL_BYTES {
        return Err(GenError::InvalidManifestValue(String::from("DDL input exceeds size cap")));
    }
    let tokens = tokenize(input)?;
    let mut tables: Vec<DdlTable> = Vec::new();
    let mut pos = 0_usize;
    while pos < tokens.len() {
        match &tokens[pos] {
            Tok::Sym(b';') => pos += 1,
            Tok::Word(word) if word.eq_ignore_ascii_case("CREATE") => {
                let table = parse_create_table(&tokens, &mut pos)?;
                if tables.iter().any(|existing: &DdlTable| existing.name == table.name) {
                    return Err(GenError::InvalidManifestValue(format!("duplicate table '{}'", table.name)));
                }
                tables.push(table);
                if tables.len() > MAX_DDL_TABLES {
                    return Err(GenError::InvalidManifestValue(String::from("too many tables")));
                }
            }
            _ => {
                return Err(GenError::InvalidManifestValue(String::from(
                    "unexpected input outside CREATE TABLE statement",
                )));
            }
        }
    }
    if tables.is_empty() {
        return Err(GenError::InvalidManifestValue(String::from("no CREATE TABLE statement found")));
    }
    Ok(tables)
}

fn word_at(tokens: &[Tok], pos: usize) -> Option<&str> {
    match tokens.get(pos) {
        Some(Tok::Word(word)) => Some(word),
        _ => None,
    }
}

fn name_at(tokens: &[Tok], pos: usize) -> Option<&str> {
    match tokens.get(pos) {
        Some(Tok::Word(word) | Tok::Quoted(word)) => Some(word),
        _ => None,
    }
}

fn parse_create_table(tokens: &[Tok], pos: &mut usize) -> Result<DdlTable, GenError> {
    *pos += 1; // CREATE
    if !word_at(tokens, *pos).is_some_and(|word| word.eq_ignore_ascii_case("TABLE")) {
        return Err(GenError::InvalidManifestValue(String::from("expected TABLE after CREATE")));
    }
    *pos += 1;
    if word_at(tokens, *pos).is_some_and(|word| word.eq_ignore_ascii_case("IF")) {
        *pos += 1;
        if !word_at(tokens, *pos).is_some_and(|word| word.eq_ignore_ascii_case("NOT")) {
            return Err(GenError::InvalidManifestValue(String::from("expected NOT EXISTS")));
        }
        *pos += 1;
        if !word_at(tokens, *pos).is_some_and(|word| word.eq_ignore_ascii_case("EXISTS")) {
            return Err(GenError::InvalidManifestValue(String::from("expected NOT EXISTS")));
        }
        *pos += 1;
    }
    let mut name = name_at(tokens, *pos)
        .ok_or_else(|| GenError::InvalidManifestValue(String::from("expected table name")))?
        .to_owned();
    *pos += 1;
    while tokens.get(*pos) == Some(&Tok::Sym(b'.')) {
        *pos += 1;
        let segment = name_at(tokens, *pos)
            .ok_or_else(|| GenError::InvalidManifestValue(String::from("expected name after '.'")))?;
        name.clear();
        name.push_str(segment);
        *pos += 1;
    }
    validate_identifier(&name)?;
    if tokens.get(*pos) != Some(&Tok::Sym(b'(')) {
        return Err(GenError::InvalidManifestValue(String::from("expected '(' after table name")));
    }
    *pos += 1;
    if tokens.get(*pos) == Some(&Tok::Sym(b')')) {
        return Err(GenError::InvalidManifestValue(String::from("empty column list")));
    }
    let mut table = DdlTable { name, columns: Vec::new() };
    let mut table_primary_keys: Vec<String> = Vec::new();
    loop {
        match tokens.get(*pos) {
            Some(Tok::Sym(b')')) => {
                *pos += 1;
                break;
            }
            None => return Err(GenError::InvalidManifestValue(String::from("unterminated column list"))),
            _ => {}
        }
        let mut depth = 0_usize;
        let item_start = *pos;
        while let Some(token) = tokens.get(*pos) {
            match token {
                Tok::Sym(b'(') => depth += 1,
                Tok::Sym(b')' | b',') if depth == 0 => break,
                Tok::Sym(b')') => depth -= 1,
                _ => {}
            }
            *pos += 1;
        }
        let item = &tokens[item_start..*pos];
        parse_column_item(item, &mut table, &mut table_primary_keys)?;
        if table.columns.len() > MAX_DDL_COLUMNS {
            return Err(GenError::InvalidManifestValue(String::from("too many columns")));
        }
        match tokens.get(*pos) {
            Some(Tok::Sym(b',')) => *pos += 1,
            Some(Tok::Sym(b')')) => {
                *pos += 1;
                break;
            }
            _ => return Err(GenError::InvalidManifestValue(String::from("expected ',' or ')' in column list"))),
        }
    }
    for key in &table_primary_keys {
        let Some(column) = table.columns.iter_mut().find(|column| &column.name == key) else {
            return Err(GenError::InvalidManifestValue(format!("primary key names unknown column '{key}'")));
        };
        column.primary_key = true;
        column.nullable = false;
    }
    // Skip trailing table options up to ';' or EOF; a new CREATE first is an error.
    while let Some(token) = tokens.get(*pos) {
        if *token == Tok::Sym(b';') {
            *pos += 1;
            break;
        }
        if matches!(token, Tok::Word(word) if word.eq_ignore_ascii_case("CREATE")) {
            return Err(GenError::InvalidManifestValue(String::from("missing ';' after table definition")));
        }
        *pos += 1;
    }
    Ok(table)
}

fn parse_column_item(
    item: &[Tok],
    table: &mut DdlTable,
    table_primary_keys: &mut Vec<String>,
) -> Result<(), GenError> {
    let Some(first) = item.first() else {
        return Err(GenError::InvalidManifestValue(String::from("empty column definition")));
    };
    let (head, quoted) = match first {
        Tok::Word(word) => (word, false),
        Tok::Quoted(word) => (word, true),
        _ => return Err(GenError::InvalidManifestValue(String::from("expected column name"))),
    };
    let upper_head = if quoted { String::from("COLUMN") } else { head.to_ascii_uppercase() };
    match upper_head.as_str() {
        "PRIMARY" => {
            let open = item.iter().position(|token| *token == Tok::Sym(b'('));
            if let Some(open) = open {
                for token in &item[open + 1..] {
                    if let Tok::Word(word) | Tok::Quoted(word) = token {
                        table_primary_keys.push(word.clone());
                    }
                }
            }
            Ok(())
        }
        "FOREIGN" | "CONSTRAINT" | "UNIQUE" | "CHECK" | "KEY" | "INDEX" | "FULLTEXT" | "SPATIAL" => Ok(()),
        _ => {
            validate_identifier(head)?;
            let type_word = match item.get(1) {
                Some(Tok::Word(word)) => word.clone(),
                _ => return Err(GenError::InvalidManifestValue(format!("column '{head}' has no type"))),
            };
            let sql_type = type_word.to_ascii_uppercase();
            let rust_type = map_sql_type(&sql_type)?;
            let mut nullable = true;
            let mut primary_key = false;
            let mut index = 2_usize;
            while index < item.len() {
                if let Tok::Word(word) = &item[index] {
                    let upper = word.to_ascii_uppercase();
                    if upper == "NOT" {
                        if matches!(&item[index + 1], Tok::Word(next) if next.eq_ignore_ascii_case("NULL")) {
                            nullable = false;
                        }
                    } else if upper == "PRIMARY" {
                        primary_key = true;
                        nullable = false;
                    }
                }
                index += 1;
            }
            if table.columns.iter().any(|column: &DdlColumn| column.name == *head) {
                return Err(GenError::InvalidManifestValue(format!("duplicate column '{head}'")));
            }
            table.columns.push(DdlColumn {
                name: head.clone(),
                sql_type,
                rust_type,
                nullable,
                primary_key,
            });
            Ok(())
        }
    }
}

/// Renders one entity struct snippet for a parsed table.
///
/// # Errors
///
/// Returns [`GenError::InvalidManifestValue`] when the resulting field name
/// is not a valid identifier.
pub fn render_ddl_entity(table: &DdlTable) -> Result<String, GenError> {
    let pascal = crate::render::to_pascal_case(&table.name);
    let mut out = format!("/// Entity `{}` derived from DDL.\n#[derive(Debug, Clone, PartialEq)]\npub struct {pascal} {{\n", table.name);
    for column in &table.columns {
        validate_identifier(&column.name)?;
        let field_type = if column.nullable && !column.primary_key {
            format!("Option<{}>", column.rust_type)
        } else {
            String::from(column.rust_type)
        };
        let pk_suffix = if column.primary_key { ", primary key" } else { "" };
        {
            use std::fmt::Write as _;
            let _ignored = write!(out, "    /// `{}` (`{}`{pk_suffix}).\n    pub {}: {field_type},\n", column.name, column.sql_type, column.name);
        }
    }
    out.push_str("}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{parse_ddl, render_ddl_entity};

    #[test]
    fn parses_columns_types_keys_and_table_constraints() {
        let ddl = r"
            -- orders schema
            CREATE TABLE IF NOT EXISTS shop.orders (
                id BIGINT PRIMARY KEY,
                customer_name VARCHAR(128) NOT NULL,
                total DECIMAL(10, 2),
                paid BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP,
                note TEXT,
                UNIQUE (customer_name)
            );
            CREATE TABLE payments (
                payment_id INT NOT NULL,
                order_id BIGINT NOT NULL,
                PRIMARY KEY (payment_id, order_id)
            );
        ";
        let tables = parse_ddl(ddl).expect("ddl parses");
        assert_eq!(tables.len(), 2);
        let orders = &tables[0];
        assert_eq!(orders.name, "orders", "schema prefix stripped");
        let id = &orders.columns[0];
        assert_eq!((id.rust_type, id.primary_key, id.nullable), ("i64", true, false));
        let customer = &orders.columns[1];
        assert_eq!((customer.rust_type, customer.nullable), ("String", false));
        assert_eq!(orders.columns[2].rust_type, "String", "decimal maps to String");
        assert_eq!(orders.columns[3].rust_type, "bool");
        assert!(orders.columns[4].nullable, "timestamp nullable by default");

        let payments = &tables[1];
        assert!(payments.columns.iter().all(|column| column.primary_key), "composite pk marks both");
        assert!(payments.columns.iter().all(|column| !column.nullable), "pk columns not nullable");

        let entity = render_ddl_entity(orders).expect("entity renders");
        assert!(entity.contains("pub struct Orders {"), "entity struct: {entity}");
        assert!(entity.contains("pub id: i64,"), "pk field: {entity}");
        assert!(entity.contains("pub note: Option<String>,"), "nullable field: {entity}");
    }

    #[test]
    fn rejects_unknown_types_duplicates_and_truncation() {
        assert!(parse_ddl("CREATE TABLE t (x GEOMETRY);").is_err(), "unknown type");
        assert!(parse_ddl("CREATE TABLE t (x INT, x TEXT);").is_err(), "duplicate column");
        assert!(parse_ddl("CREATE TABLE t (x INT); CREATE TABLE t (y INT);").is_err(), "duplicate table");
        assert!(parse_ddl("CREATE TABLE t (x INT").is_err(), "unterminated list");
        assert!(parse_ddl("SELECT 1;").is_err(), "no create table");
        assert!(parse_ddl("ALTER TABLE t ADD COLUMN y INT;").is_err(), "alter rejected typed");
        assert!(parse_ddl("CREATE TABLE t (1bad INT);").is_err(), "numeric identifier");
        assert!(parse_ddl("CREATE TABLE t (x INT, PRIMARY KEY (missing));").is_err(), "pk on unknown column");
        assert!(parse_ddl("CREATE TABLE t ();").is_err(), "empty column list");
        assert!(parse_ddl("CREATE TABLE t (x INT); DROP TABLE t;").is_err(), "non-create statement");
        assert!(parse_ddl("THIS IS NOT SQL AT ALL ;;;").is_err(), "garbage input");
        assert!(
            parse_ddl("CREATE TABLE t (x INT) CREATE TABLE u (y INT);").is_err(),
            "missing semicolon must not swallow the next table"
        );
        let literal_pk = parse_ddl("CREATE TABLE t (note TEXT DEFAULT 'PRIMARY KEY (note)');")
            .expect("literal default parses as data");
        assert!(!literal_pk[0].columns[0].primary_key, "string literal must not become keywords");
        let quoted = parse_ddl("CREATE TABLE t (\"primary\" INT, \"select\" TEXT);")
            .expect("quoted keyword names are columns");
        assert_eq!(quoted[0].columns[0].name, "primary", "quoted keyword kept as column");
        assert_eq!(quoted[0].columns[1].name, "select", "quoted keyword kept as column");
    }
}
