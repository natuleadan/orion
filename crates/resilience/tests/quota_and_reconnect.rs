//! Integration tests for `ReconnectStateMachine` event sequence cursor tracking.

use orion_resilience::ReconnectStateMachine;

#[test]
fn reconnect_state_machine_tracks_and_clears_event_seq() {
    let mut machine = ReconnectStateMachine::new(50, 1_000, 3);
    assert_eq!(machine.last_event_seq(), None, "initially unset");
    machine.note_event_seq(42);
    assert_eq!(machine.last_event_seq(), Some(42), "cursor recorded");
    let copy = machine;
    assert_eq!(copy.last_event_seq(), Some(42), "Copy semantics preserved");
    machine.clear_event_seq();
    assert_eq!(machine.last_event_seq(), None, "cursor cleared");
}
