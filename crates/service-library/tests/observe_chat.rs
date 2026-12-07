//! `Observe` and `Chat`. nodo c2a61f6f moved them out of `celaut.Gateway` to the extension
//! services `celaut.observe.Observe` and `celaut.chat.Chat` (`contract/extensions/`), which
//! this library does not generate yet: both calls give an error and send nothing.
//!
//! TODO(phase3): the tests of the stream of events and of the `ChatAck` (git history of this
//! file, release 0.10.1) come back when the extension protos are vendored
//! (questions_phase2.md, Q2).

use service_library::gateway::Gateway;
use service_library::observe::ObserveOptions;

#[tokio::test]
async fn observe_is_not_available_until_the_extension_is_vendored() {
    // A gateway that connects at the first call: no call is made.
    let g = Gateway::new("127.0.0.1:9").unwrap();
    let e = g
        .observe("tok", ObserveOptions::default())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("celaut.observe.Observe"), "{e}");
}

#[tokio::test]
async fn chat_is_not_available_until_the_extension_is_vendored() {
    let g = Gateway::new("127.0.0.1:9").unwrap();
    let e = g.chat("c1", "hello", Some("conv")).await.unwrap_err();
    assert!(e.to_string().contains("celaut.chat.Chat"), "{e}");
}
