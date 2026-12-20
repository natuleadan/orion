//! Deterministic template rendering for the compilable hexagonal domain module files.

use crate::{
    CUSTOM_FILE_NAME, DomainSpec, GenError, GENERATED_FILE_MARKER, GeneratedFile,
    MAX_GENERATED_LINES, TemplateSet, validate_domain_name, validate_route_prefix,
};

/// Renders the canonical module tree with bounded file size.
///
/// # Errors
/// Returns [`GenError`] if the spec is invalid or a rendered file exceeds `max_lines`.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_gen::{DomainSpec, MAX_GENERATED_LINES, render_domain_with_limit};
///
/// let files = render_domain_with_limit(&DomainSpec::new("orders"), MAX_GENERATED_LINES)?;
/// assert_eq!(files.len(), 8);
/// # Ok(())
/// # }
/// ```
pub fn render_domain_with_limit(
    spec: &DomainSpec,
    max_lines: usize,
) -> Result<Vec<GeneratedFile>, GenError> {
    validate_domain_name(&spec.name)?;
    let pascal = to_pascal_case(&spec.name);
    let prefix = spec
        .route_prefix
        .as_deref()
        .map_or_else(|| format!("/{}", spec.name), ToOwned::to_owned);
    validate_route_prefix(&prefix)?;

    let files = vec![
        GeneratedFile {
            file_name: "mod.rs",
            content: render_mod_root(&spec.name),
        },
        GeneratedFile {
            file_name: "entity.rs",
            content: render_entity(&spec.name, &pascal),
        },
        GeneratedFile {
            file_name: "dto.rs",
            content: render_dto(&spec.name, &pascal),
        },
        GeneratedFile {
            file_name: "repository.rs",
            content: render_repository(&spec.name, &pascal),
        },
        GeneratedFile {
            file_name: "service.rs",
            content: render_service(&spec.name, &pascal),
        },
        GeneratedFile {
            file_name: "controller.rs",
            content: render_controller(&spec.name, &pascal, &prefix),
        },
        GeneratedFile {
            file_name: "module.rs",
            content: render_module(&spec.name, &pascal),
        },
        GeneratedFile {
            file_name: CUSTOM_FILE_NAME,
            content: render_custom(&spec.name, &pascal, &prefix),
        },
    ];
    let files: Vec<GeneratedFile> = files
        .into_iter()
        .map(|file| {
            if file.file_name == CUSTOM_FILE_NAME {
                file
            } else {
                GeneratedFile {
                    file_name: file.file_name,
                    content: format!("{GENERATED_FILE_MARKER}\n{}", file.content),
                }
            }
        })
        .collect();
    for f in &files {
        let lines = f.content.lines().count();
        if lines > max_lines {
            return Err(GenError::LineLimitExceeded {
                file: f.file_name,
                lines,
                max: max_lines,
            });
        }
    }
    Ok(files)
}

/// Renders the canonical module tree using [`MAX_GENERATED_LINES`].
///
/// # Errors
/// Returns [`GenError`] if the spec is invalid or a file exceeds the global ceiling.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_gen::{DomainSpec, render_domain};
///
/// let files = render_domain(&DomainSpec::new("orders"))?;
/// assert_eq!(files.len(), 8);
/// # Ok(())
/// # }
/// ```
pub fn render_domain(spec: &DomainSpec) -> Result<Vec<GeneratedFile>, GenError> {
    render_domain_with_limit(spec, MAX_GENERATED_LINES)
}

/// Renders the canonical module tree applying local [`TemplateSet`] overrides.
///
/// An override registered for a generated file name replaces that file body
/// (with `__PASCAL__`/`__SNAKE__`/`__PREFIX__` substituted) while keeping the
/// generated-file marker and bounded file size.
///
/// # Errors
/// Returns [`GenError`] if the spec is invalid or an overridden file exceeds
/// [`MAX_GENERATED_LINES`].
pub fn render_domain_with_templates(
    spec: &DomainSpec,
    templates: &TemplateSet,
) -> Result<Vec<GeneratedFile>, GenError> {
    let mut files = render_domain_with_limit(spec, MAX_GENERATED_LINES)?;
    if templates.is_empty() {
        return Ok(files);
    }
    let pascal = to_pascal_case(&spec.name);
    let prefix = spec
        .route_prefix
        .as_deref()
        .map_or_else(|| format!("/{}", spec.name), ToOwned::to_owned);
    for file in &mut files {
        let Some(content) = templates.get(file.file_name) else {
            continue;
        };
        let substituted = TemplateSet::substitute(content, &pascal, &spec.name, &prefix);
        file.content = if file.file_name == CUSTOM_FILE_NAME {
            substituted
        } else {
            format!("{GENERATED_FILE_MARKER}\n{substituted}")
        };
        let lines = file.content.lines().count();
        if lines > MAX_GENERATED_LINES {
            return Err(GenError::LineLimitExceeded {
                file: file.file_name,
                lines,
                max: MAX_GENERATED_LINES,
            });
        }
    }
    Ok(files)
}

pub(super) fn to_pascal_case(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    for part in snake.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn render_mod_root(snake: &str) -> String {
    format!(
        "//! Hexagonal module root for `{snake}`.\n\n\
         pub mod controller;\n\
         pub mod custom;\n\
         pub mod dto;\n\
         pub mod entity;\n\
         pub mod module;\n\
         pub mod repository;\n\
         pub mod service;\n"
    )
}

fn render_entity(snake: &str, pascal: &str) -> String {
    format!(
        "//! Domain entity for `{snake}`.\n\n\
         /// Core `{pascal}` entity.\n\
         #[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub struct {pascal}Entity {{\n\
             /// Unique entity identifier.\n\
             pub id: u64,\n\
             /// Human-readable label.\n\
             pub label: String,\n\
         }}\n"
    )
}

fn render_dto(snake: &str, pascal: &str) -> String {
    let upper = pascal.to_ascii_uppercase();
    format!(
        "//! Data transfer objects for `{snake}`.\n\n\
         /// Input payload to create a `{pascal}`.\n\
         #[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub struct Create{pascal}Dto {{\n\
             /// Human-readable label.\n\
             pub label: String,\n\
         }}\n\n\
         /// Output view for `{pascal}`.\n\
         #[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub struct {pascal}View {{\n\
             /// Unique entity identifier.\n\
             pub id: u64,\n\
             /// Human-readable label.\n\
             pub label: String,\n\
         }}\n\n\
         /// Static schema descriptor for `Create{pascal}Dto` (OpenAPI derivation input).\n\
         pub const CREATE_{upper}_SCHEMA: orion_contracts::SchemaDescriptor = orion_contracts::SchemaDescriptor {{\n\
             name: \"Create{pascal}Dto\",\n\
             unknown_fields: orion_contracts::UnknownFieldsPolicy::Reject,\n\
             fields: &[orion_contracts::FieldDescriptor {{\n\
                 name: \"label\",\n\
                 alias: None,\n\
                 schema: &orion_contracts::SchemaNode::Primitive(orion_contracts::PrimitiveKind::Str),\n\
                 presence: orion_contracts::Presence::Required,\n\
                 sensitivity: orion_contracts::Sensitivity::Normal,\n\
                 constraints: &[],\n\
                 default_value: None,\n\
                 min_role: orion_contracts::ProjectionRole::Public,\n\
             }}],\n\
         }};\n\n\
         /// Static schema descriptor for `{pascal}View` (OpenAPI derivation input).\n\
         pub const {upper}_VIEW_SCHEMA: orion_contracts::SchemaDescriptor = orion_contracts::SchemaDescriptor {{\n\
             name: \"{pascal}View\",\n\
             unknown_fields: orion_contracts::UnknownFieldsPolicy::Reject,\n\
             fields: &[\n\
                 orion_contracts::FieldDescriptor {{\n\
                     name: \"id\",\n\
                     alias: None,\n\
                     schema: &orion_contracts::SchemaNode::Primitive(orion_contracts::PrimitiveKind::U64),\n\
                     presence: orion_contracts::Presence::Required,\n\
                     sensitivity: orion_contracts::Sensitivity::Normal,\n\
                     constraints: &[],\n\
                     default_value: None,\n\
                     min_role: orion_contracts::ProjectionRole::Public,\n\
                 }},\n\
                 orion_contracts::FieldDescriptor {{\n\
                     name: \"label\",\n\
                     alias: None,\n\
                     schema: &orion_contracts::SchemaNode::Primitive(orion_contracts::PrimitiveKind::Str),\n\
                     presence: orion_contracts::Presence::Required,\n\
                     sensitivity: orion_contracts::Sensitivity::Normal,\n\
                     constraints: &[],\n\
                     default_value: None,\n\
                     min_role: orion_contracts::ProjectionRole::Public,\n\
                 }},\n\
             ],\n\
         }};\n"
    )
}

fn render_repository(snake: &str, pascal: &str) -> String {
    format!(
        "//! Repository port for `{snake}`.\n\n\
         use super::entity::{pascal}Entity;\n\n\
         /// Persistence port for `{pascal}` entities.\n\
         pub trait {pascal}Repository: Send + Sync {{\n\
             /// Finds an entity by identifier.\n\
             fn find_by_id(&self, id: u64) -> Option<{pascal}Entity>;\n\
             /// Persists an entity.\n\
             fn save(&self, entity: {pascal}Entity);\n\
         }}\n"
    )
}

fn render_service(snake: &str, pascal: &str) -> String {
    format!(
        "//! Application service for `{snake}`.\n\n\
         use super::dto::{{Create{pascal}Dto, {pascal}View}};\n\
         use super::entity::{pascal}Entity;\n\
         use super::repository::{pascal}Repository;\n\n\
         /// Coordinates `{pascal}` use cases.\n\
         #[derive(Debug)]\n\
         pub struct {pascal}Service<R> {{\n\
             repo: R,\n\
         }}\n\n\
         impl<R: {pascal}Repository> {pascal}Service<R> {{\n\
             /// Creates a new service instance.\n\
             pub const fn new(repo: R) -> Self {{\n\
                 Self {{ repo }}\n\
             }}\n\n\
             /// Creates and stores a new `{pascal}`.\n\
             pub fn create(&self, id: u64, input: Create{pascal}Dto) -> {pascal}View {{\n\
                 let entity = {pascal}Entity {{ id, label: input.label }};\n\
                 self.repo.save(entity.clone());\n\
                 {pascal}View {{ id: entity.id, label: entity.label }}\n\
             }}\n\
         }}\n"
    )
}

fn render_controller(snake: &str, pascal: &str, prefix: &str) -> String {
    format!(
        "//! Transport controller adapter for `{snake}`.\n\n\
         /// Canonical base route for `{pascal}`.\n\
         pub const ROUTE_PREFIX: &str = \"{prefix}\";\n\n\
         /// Returns the registered route prefix.\n\
         #[must_use]\n\
         pub const fn route_prefix() -> &'static str {{\n\
             ROUTE_PREFIX\n\
         }}\n"
    )
}

fn render_module(snake: &str, pascal: &str) -> String {
    format!(
        "//! Module wiring for `{snake}`.\n\n\
         /// Module descriptor name for `{pascal}`.\n\
         pub const MODULE_NAME: &str = \"{snake}\";\n\n\
         /// Returns `(module_name, route_prefix)` wiring metadata.\n\
         #[must_use]\n\
         pub const fn module_summary() -> (&'static str, &'static str) {{\n\
             (MODULE_NAME, super::controller::ROUTE_PREFIX)\n\
         }}\n"
    )
}

fn render_custom(snake: &str, pascal: &str, prefix: &str) -> String {
    format!(
        "// @custom by orion-gen - preserved across regenerations; edit freely.\n\n\
         //! Hand-written extension point for `{snake}`.\n\
         //! Regeneration overwrites every `@generated` file but never this one;\n\
         //! the defaults embedded below are the starting point for hand edits.\n\n\
         /// Domain identifier (default).\n\
         pub const DOMAIN_NAME: &str = \"{snake}\";\n\n\
         /// Default route prefix (default).\n\
         pub const DEFAULT_ROUTE_PREFIX: &str = \"{prefix}\";\n\n\
         /// Returns the embedded defaults for `{pascal}`.\n\
         #[must_use]\n\
         pub const fn defaults() -> (&'static str, &'static str) {{\n\
             (DOMAIN_NAME, DEFAULT_ROUTE_PREFIX)\n\
         }}\n"
    )
}
