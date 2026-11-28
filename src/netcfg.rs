//! String-facing network settings shared by all binaries: seed parsing, relay
//! selection and address-lookup (discovery) selection.

use std::str::FromStr;

use iroh::EndpointAddr;
use iroh_tickets::endpoint::EndpointTicket;

use crate::identity::NodeId;

/// Parse a seed string as either a full node ticket or a bare NodeId.
pub fn parse_seed(s: &str) -> Option<EndpointTicket> {
    if let Ok(ticket) = EndpointTicket::from_str(s) {
        return Some(ticket);
    }
    NodeId::from_str(s)
        .ok()
        .map(|id| EndpointTicket::new(EndpointAddr::new(id.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some_id() -> NodeId {
        NodeId(iroh::SecretKey::from_bytes(&[7u8; 32]).public())
    }

    #[test]
    fn parse_seed_accepts_ticket() {
        let id = some_id();
        let ticket = EndpointTicket::new(EndpointAddr::new(id.0));
        let parsed = parse_seed(&ticket.to_string()).expect("ticket should parse");
        assert_eq!(parsed.endpoint_addr().id, id.0);
    }

    #[test]
    fn parse_seed_accepts_bare_node_id() {
        let id = some_id();
        let parsed = parse_seed(&id.0.to_string()).expect("bare id should parse");
        assert_eq!(parsed.endpoint_addr().id, id.0);
    }

    #[test]
    fn parse_seed_rejects_garbage() {
        assert!(parse_seed("not a ticket").is_none());
        assert!(parse_seed("").is_none());
    }
}
