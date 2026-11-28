//! Golden and non-overwrite tests for `orion-gen`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_gen::{DomainSpec, GenError, MAX_GENERATED_LINES, generate_to_dir, render_domain};

fn temp_out_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("orion_gen_{label}_{nanos}"))
}

#[test]
fn generates_six_deterministic_files_under_line_limit() {
    let spec = DomainSpec::new("work_order").with_route_prefix("/api/v1/work-orders");
    let first = render_domain(&spec).expect("render work_order");
    let second = render_domain(&spec).expect("re-render work_order");
    assert_eq!(first, second, "generator output must be deterministic");

    let names: Vec<&str> = first.iter().map(|f| f.file_name).collect();
    assert_eq!(
        names,
        vec![
            "entity.rs",
            "dto.rs",
            "repository.rs",
            "service.rs",
            "controller.rs",
            "module.rs",
        ]
    );

    for file in &first {
        let lines = file.content.lines().count();
        assert!(
            lines < MAX_GENERATED_LINES,
            "{} exceeded {MAX_GENERATED_LINES} lines ({lines})",
            file.file_name
        );
    }

    assert!(first[0].content.contains("pub struct WorkOrderEntity"));
    assert!(first[1].content.contains("pub struct CreateWorkOrderDto"));
    assert!(first[2].content.contains("pub trait WorkOrderRepository"));
    assert!(first[3].content.contains("pub struct WorkOrderService<R>"));
    assert!(first[4].content.contains("\"/api/v1/work-orders\""));
    assert!(first[5].content.contains("pub const MODULE_NAME: &str = \"work_order\";"));
}

#[test]
fn refuses_to_overwrite_existing_files_and_rejects_bad_names() {
    assert!(matches!(
        render_domain(&DomainSpec::new("../escape")),
        Err(GenError::InvalidDomainName(_))
    ));
    assert!(matches!(
        render_domain(&DomainSpec::new("")),
        Err(GenError::InvalidDomainName(_))
    ));

    let root = temp_out_dir("no_overwrite");
    let spec = DomainSpec::new("billing");
    let written = generate_to_dir(&spec, &root).expect("initial generation");
    assert_eq!(written.len(), 6);

    let err = generate_to_dir(&spec, &root).expect_err("must refuse overwrite");
    assert!(matches!(err, GenError::AlreadyExists(_)));

    let _ = fs::remove_dir_all(&root);
}
