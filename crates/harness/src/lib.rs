#![doc = include_str!("../README.md")]

pub mod harness;
pub mod harness_fault_kv;
mod harness_redirect;
mod harness_response;
pub mod test_client;
pub mod harness_stub;
pub mod harness_request;
pub mod harness_module;
pub mod harness_log;

pub use harness::{
    EventRecorder, FaultAction, FaultSchedule, HarnessRedirectPolicy, HarnessResponse,
    ManualTimerPort, PolicyMatrix, TestHarness, TestMesh, TokenForger,
};
pub use harness_fault_kv::FaultKvPort;
pub use harness_log::{CapturedLogEntry, CapturingLogSink};
pub use test_client::TestClient;
pub use harness_stub::{RecordedCall, StubInvoker};
pub use harness_response::FromJsonValue;
pub use harness_request::{HarnessRequest, ToJsonValue};
pub use harness_module::{BuiltHarnessModule, HarnessModulePlan, ModuleAssemblyPreview};
