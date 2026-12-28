//! Isolated async overrides and missing-provider diagnostics in harness modules.

use std::sync::Arc;

use orion_contracts::BoxFuture;
use orion_harness::HarnessModulePlan;
use orion_runtime::RuntimeError;

#[derive(Debug, PartialEq, Eq)]
struct Token(String);

#[tokio::test]
async fn async_and_concurrent_override_isolation_and_missing_provider() {
    let (first, second) = tokio::join!(
        async {
            let plan = HarnessModulePlan::new()
                .register_singleton::<Token, _>(Vec::new(), || Token(String::from("base")))
                .override_async_factory::<Token, _>(Vec::new(), || {
                    Box::pin(async { Ok(Token(String::from("first"))) })
                });
            let mut built = plan.assemble().expect("first module compiles");
            built.resolve_async::<Token>().await
        },
        async {
            let plan = HarnessModulePlan::new()
                .register_singleton::<Token, _>(Vec::new(), || Token(String::from("base")))
                .override_async_factory::<Token, _>(Vec::new(), || {
                    Box::pin(async { Ok(Token(String::from("second"))) })
                });
            let mut built = plan.assemble().expect("second module compiles");
            built.resolve_async::<Token>().await
        }
    );
    assert_eq!(first, Some(Arc::new(Token(String::from("first")))));
    assert_eq!(second, Some(Arc::new(Token(String::from("second")))));

    let mut sync_only = HarnessModulePlan::new()
        .register_singleton::<Token, _>(Vec::new(), || Token(String::from("sync")))
        .assemble()
        .expect("sync module compiles");
    assert_eq!(sync_only.resolve_async::<Token>().await, Some(Arc::new(Token(String::from("sync")))));

    let mut eager_async = HarnessModulePlan::new()
        .register_eager::<Token, _>(Vec::new(), || Token(String::from("eager")))
        .override_async_factory::<Token, _>(Vec::new(), || {
            Box::pin(async { Ok(Token(String::from("async-eager"))) })
        })
        .assemble()
        .expect("eager async override compiles");
    assert_eq!(eager_async.eager_built(), 0, "async overrides resolve lazily");
    assert_eq!(
        eager_async.resolve_async::<Token>().await,
        Some(Arc::new(Token(String::from("async-eager"))))
    );

    let missing = HarnessModulePlan::new()
        .override_async_factory::<Token, _>(Vec::new(), || -> BoxFuture<'static, Result<Token, RuntimeError>> {
            Box::pin(async { Ok(Token(String::from("missing"))) })
        })
        .assemble()
        .expect_err("override on unregistered provider fails");
    assert_eq!(missing.code(), "TEST_MODULE_COMPILE_ERROR");
}
