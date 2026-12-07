//! `Observe`: the live events of an instance that this service started (metrics, traffic,
//! notices), as a stream.

use tokio::sync::mpsc;

use crate::gateway::Gateway;
use crate::Error;

/// What to ask the node to send, besides the session, the metrics and the notices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserveOptions {
    /// One event for each packet. It can be a lot of events.
    pub packets: bool,
    /// The checkpoints of the execution receipt, as events of kind `receipt`.
    pub receipts: bool,
}

/// An observation that is open. Drop it to end it.
#[derive(Debug)]
pub struct Observation {
    /// The events, in order, each the bytes of one `celaut.observe.ObserveEvent`. An error
    /// is the last item. The channel closes when the instance stops.
    pub events: mpsc::Receiver<Result<Vec<u8>, Error>>,
}

impl Gateway {
    /// Observe the instance `token`, a local instance of the node.
    ///
    /// Not available: nodo moved `Observe` out of `celaut.Gateway` to the extension service
    /// `celaut.observe.Observe` (`contract/extensions/observe.proto`), which this library
    /// does not generate yet. It always gives an error.
    // TODO(phase3): call `celaut.observe.Observe/Watch` once the extension protos are
    // vendored (questions_phase2.md, Q2).
    pub async fn observe(
        &self,
        _token: &str,
        _options: ObserveOptions,
    ) -> Result<Observation, Error> {
        Err(Error::Protocol(
            "observe moved to the extension service celaut.observe.Observe, which this library does not speak yet"
                .to_string(),
        ))
    }
}
