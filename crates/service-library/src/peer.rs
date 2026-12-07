//! The signature of a `Peer` (`GetPeerInfo`), as nodo makes and checks it
//! (`nodo:src/manager/manager.py`, `open_peer`, and `src/gateway/utils.py`, `_sign_peer`).
//!
//! A node gives its `Peer` in a `Signed`: it signs the exact bytes of the `Signed.Body`, and
//! the signer of the body is the identity of the node, its `peer_id`. The `Peer` holds no
//! key and no signature of its own, and there is no canonical digest of a `Peer` in the
//! contract: a reader verifies the bytes as they came (`src/identity/signed.py`).
//!
//! [`verify`] is the check that a node does before it registers a peer. A service that
//! reads `GetPeerInfo` ([`crate::gateway::Gateway::peer_info`]) calls it to know that the
//! rates and the identity are what the node signed.

use celaut_proto::celaut::{Peer, Signed};
use prost::Message;

use crate::signing;

/// Why a `Peer` is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerFault {
    #[error("the peer is not a Signed Peer whose signature verifies")]
    Unsigned,
    #[error("the content of the Signed is not a Peer")]
    NotAPeer,
}

/// What a node checks before it registers a peer (nodo `manager.open_peer`): the `Signed`
/// verifies with a scheme that this library speaks, and its content is a `Peer`. It gives
/// the signer, which is the `peer_id`, and the `Peer`.
///
/// The bibliography is not read: it never makes a reader refuse a message (REASON 2.9), so a
/// `Peer` that names its documents by id and one that holds them both pass.
///
/// It does not judge the `ts` or the expiry of the addresses: a node keeps the last `ts`
/// that it accepted and refuses one that is not newer, and that state is the caller's.
pub fn verify(signed: &Signed) -> Result<(String, Peer), PeerFault> {
    // TODO(phase3): `open_peer` also checks the context (see `signing::open_content`).
    let opened = signing::open(signed).ok_or(PeerFault::Unsigned)?;
    let peer = Peer::decode(opened.body.content.as_slice()).map_err(|_| PeerFault::NotAPeer)?;
    Ok((opened.signer, peer))
}

/// `peer` in a `Signed` by the Ed25519 key of `seed`, as a node does (`_sign_peer`). A
/// service never signs a peer: this is for tests and tools.
pub fn sign_with_seed(peer: &Peer, seed: &[u8; 32]) -> Result<Signed, String> {
    signing::seal(seed, peer.encode_to_vec())
}
