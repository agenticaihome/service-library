//! The price offer that a node signs: `EstimatedCost` with `valid_until`, in a `Signed`
//! (nodo#657, `nodo:src/utils/cost_functions/signed_offer.py` and `offer_honor.py`).
//!
//! The offer is a commitment of the node. A caller that sends it back in
//! `Configuration.offer` before `valid_until` gets the price of the offer, even if the load
//! of the node moved. The node keeps no state: the offer proves itself, so a node checks that
//! it signed it, that its time is not past and that its figures are the ones that it
//! computes for the service and the resources at the load of the offer. A caller cannot
//! replay the last check (it needs the service and the pricing of the node), but it can
//! check the signature and the time, and decide not to send an offer that the node would
//! ignore ([`check`]).
//!
//! The offer travels in a `Signed` (`src/identity/signed.py`): the node signs the exact
//! bytes of its body, and a reader verifies those bytes as they came.

use celaut_proto::celaut::{Configuration, EstimatedCost, Signed};
use prost::Message;

use crate::schema::Schema;
use crate::signing;

/// Parts per million: the resolution of the load in an offer (`SCARCITY_SCALE`).
pub const SCARCITY_SCALE: u64 = 1_000_000;

/// The resources that the load of a valid offer names (`execution_cost.RESOURCES`): the
/// node ignores an offer that has no load for each of them.
pub const RESOURCES: [&str; 3] = ["cpu", "mem", "disk"];

/// The `EstimatedCost` of `offer` when `peer_id` signed it, else `None`
/// (`signed_offer.verify`).
pub fn verify(offer: &Signed, peer_id: &str) -> Option<EstimatedCost> {
    let (opened, cost) = signing::open_content::<EstimatedCost>(offer)?;
    (crate::receipt::normalize_key(peer_id).as_deref() == Some(opened.signer.as_str()))
        .then_some(cost)
}

/// The `EstimatedCost` of `offer`, with no check (`signed_offer.content`).
pub fn content(offer: &Signed) -> Option<EstimatedCost> {
    signing::content(offer)
}

/// The time until which `peer_id` keeps the price of `offer`, or 0
/// (`signed_offer.committed_until`): 0 when the offer promises nothing, and also when it
/// names a time with no valid signature.
pub fn committed_until(offer: &Signed, peer_id: &str) -> u64 {
    verify(offer, peer_id).map_or(0, |cost| cost.valid_until)
}

/// Whether the time of `offer` is not past at `now` (unix seconds): `signed_offer.is_current`.
pub fn is_current(offer: &EstimatedCost, now: i64) -> bool {
    offer.valid_until > 0 && i128::from(now) <= i128::from(offer.valid_until)
}

/// Why a node would ignore an offer, and so price the start at its price of now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferFault {
    /// `valid_until` is 0: the node made no promise.
    #[error("the offer makes no promise (valid_until is 0)")]
    NoPromise,
    /// The offer is not in a `Signed` of this node that verifies.
    #[error("the offer is not signed by this node")]
    NotSigned,
    /// The time of the offer is past.
    #[error("the offer is past its valid_until ({valid_until}, now {now})")]
    Expired { valid_until: u64, now: i64 },
    /// The load has no entry for one of `cpu`, `mem` and `disk`.
    #[error("the offer has no load for {0}")]
    NoLoad(&'static str),
}

/// What the node checks of an offer before it keeps its price, as far as a caller can
/// (`offer_honor.honored`): `peer_id` signed it, it has a time, and the time is not past.
/// The last check of the node, that the figures are those of the service, needs the
/// pricing of the node and is not done here. It gives the `EstimatedCost` of the offer.
// TODO(phase3): `honored` also refuses an offer with no load for each of `RESOURCES`
// (the promise `launch-load`, `terms.read_launch_load`); that read needs the formals of
// `terms/promises/launch-load.descriptor` and of the resources (questions_phase2.md, Q3).
// Until then `OfferFault::NoLoad` is never given.
pub fn check(offer: &Signed, peer_id: &str, now: i64) -> Result<EstimatedCost, OfferFault> {
    let cost = verify(offer, peer_id).ok_or(OfferFault::NotSigned)?;
    if cost.valid_until == 0 {
        return Err(OfferFault::NoPromise);
    }
    if !is_current(&cost, now) {
        return Err(OfferFault::Expired {
            valid_until: cost.valid_until,
            now,
        });
    }
    Ok(cost)
}

/// `configuration` with `offer` as the offer that the caller accepts
/// (`Configuration.offer`). The node uses it only if it is valid for the start.
pub fn with_offer(mut configuration: Configuration, offer: Signed) -> Configuration {
    configuration.offer = Some(offer);
    configuration
}

/// `offer`, valid until `valid_until`, in a `Signed` by the Ed25519 key of `seed`, as a node
/// does (`signed_offer.seal`), and the peer id. A service never signs an offer: this is for
/// tests and tools.
// TODO(phase3): `seal` keeps `valid_until` only when the offer has a load, and else drops
// the promise `launch-load` and writes 0 (questions_phase2.md, Q3). This writes it as given.
pub fn seal_with_seed(
    offer: &EstimatedCost,
    valid_until: u64,
    seed: &[u8; 32],
) -> Result<(String, Signed), String> {
    let mut content = offer.clone();
    content.valid_until = valid_until;
    let peer_id = signing::sign(seed, "")?.0;
    Ok((
        peer_id,
        signing::seal(seed, EstimatedCost::TYPE, content.encode_to_vec())?,
    ))
}

/// An offer of a node and what a caller can say of it: see
/// [`crate::gateway::Gateway::checked_offer`].
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedOffer {
    /// The `Signed` offer as the node sent it.
    pub offer: Signed,
    /// The `EstimatedCost` of the offer, read with no check.
    pub cost: EstimatedCost,
    /// The identity that must have signed it. Empty when the offer makes no promise.
    pub peer_id: String,
    /// `Ok` when the node would keep the price of the offer for a start now, as far as a
    /// caller can check ([`check`]).
    pub verdict: Result<(), OfferFault>,
}

impl CheckedOffer {
    /// Whether the offer is worth sending in `Configuration.offer`.
    pub fn is_usable(&self) -> bool {
        self.verdict.is_ok()
    }

    /// `base` with the offer in `Configuration.offer` when the offer is usable, else `base`
    /// unchanged: the node ignores an offer that it would not keep, so sending it gains
    /// nothing.
    pub fn configuration(&self, base: Configuration) -> Configuration {
        if self.is_usable() {
            with_offer(base, self.offer.clone())
        } else {
            base
        }
    }
}
