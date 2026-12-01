//! Graphviz DOT renderers for CLI inspection commands.

use std::io::{self, Write};

use crate::redact::redact_secret_literals;
use crate::render::{RouteEntry, escape_json_str};

/// Renders routes as a DOT digraph with redacted route labels.
pub(crate) fn render_routes_dot<W: Write>(
    routes: &[RouteEntry],
    writer: &mut W,
) -> io::Result<()> {
    writeln!(writer, "digraph routes {{")?;
    for route in routes {
        let method = redact_secret_literals(&route.method);
        let path = redact_secret_literals(&route.path);
        writeln!(
            writer,
            "  \"{}\" -> \"{}\";",
            escape_json_str(&method),
            escape_json_str(&path)
        )?;
    }
    writeln!(writer, "}}")
}

/// Renders an `OpenAPI` route inventory as a DOT digraph with redacted labels.
pub(crate) fn render_openapi_dot<W: Write>(
    routes: &[RouteEntry],
    writer: &mut W,
) -> io::Result<()> {
    writeln!(writer, "digraph openapi {{")?;
    for route in routes {
        let method = redact_secret_literals(&route.method);
        let path = redact_secret_literals(&route.path);
        writeln!(
            writer,
            "  \"{}\" -> \"{}\" [label=\"{}\"];",
            escape_json_str(&method),
            escape_json_str(&path),
            escape_json_str(&method)
        )?;
    }
    writeln!(writer, "}}")
}
