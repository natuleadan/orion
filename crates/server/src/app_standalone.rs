//! Live listener-free [`StandaloneApp`] handle for CLI tasks, workers, and tests.

use std::sync::Arc;

use orion_contracts::{CallContext, DomainError, OperationCall, OperationOutput};

use crate::app::App;
use crate::state::AppState;

/// Running listener-free application handle with booted managed services.
///
/// Created by [`App::boot_standalone`]; call [`Self::shutdown`] to deactivate
/// managed services cleanly without ever binding a network socket.
#[derive(Debug)]
pub struct StandaloneApp {
    app: App,
    shut_down: bool,
}

impl App {
    /// Boots managed services and returns a live listener-free [`StandaloneApp`].
    ///
    /// Unlike `StartMode::Embedded` in [`Self::run`], services remain active until
    /// [`StandaloneApp::shutdown`] is called.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if managed service activation fails.
    pub async fn boot_standalone(self) -> Result<StandaloneApp, DomainError> {
        self.boot_services().await?;
        Ok(StandaloneApp {
            app: self,
            shut_down: false,
        })
    }
}

impl StandaloneApp {
    /// Returns the shared [`AppState`] bag when configured.
    #[must_use]
    pub fn app_state(&self) -> Option<&Arc<AppState>> {
        self.app.state_bag.as_ref()
    }

    /// Returns the booted [`orion_runtime::ComponentRegistry`] when configured.
    #[must_use]
    pub fn services(&self) -> Option<&Arc<orion_runtime::ComponentRegistry>> {
        self.app.services()
    }

    /// Returns the eagerly validated [`orion_runtime::ProviderCatalog`] when configured.
    #[must_use]
    pub fn service_container(
        &self,
    ) -> Option<&Arc<std::sync::Mutex<orion_runtime::ProviderCatalog>>> {
        self.app.service_container()
    }

    /// Invokes the app's configured [`orion_contracts::OperationInvoker`] directly.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when no invoker is configured or the operation fails.
    pub async fn invoke(
        &self,
        ctx: &CallContext,
        call: OperationCall,
    ) -> Result<OperationOutput, DomainError> {
        let Some(invoker) = self.app.invoker.as_ref() else {
            return Err(DomainError::new(
                orion_contracts::ErrorKind::InvalidInput,
                "STANDALONE_NO_INVOKER",
                "standalone app has no operation invoker configured",
            ));
        };
        invoker.invoke(ctx, call).await
    }

    /// Deactivates managed services cleanly and consumes the standalone handle.
    pub async fn shutdown(mut self) {
        if !self.shut_down {
            self.shut_down = true;
            self.app.deactivate_services().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::builder::AppBuilder;
    use crate::server_config::StartMode;

    #[test]
    fn standalone_app_boots_and_shuts_down_without_binding_sockets() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let app = AppBuilder::new()
                .with_mode(StartMode::Embedded)
                .build()
                .expect("app");
            let standalone = app.boot_standalone().await.expect("boot standalone");
            assert!(standalone.services().is_none());
            standalone.shutdown().await;
        });
    }
}
