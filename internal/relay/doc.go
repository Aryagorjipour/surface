// Package relay is the operator-run TURN relay.
//
// Credentials are short-lived TURN REST tokens bound to an identity public
// key. Allocation checks a live entitlement so a revoke blocks new
// allocations even when a previously issued credential has not expired.
// Relayed payload bytes are counted per identity. Message content is not
// stored. CreatePermission and ChannelBind refuse loopback, private,
// link-local, CGNAT, multicast, broadcast, reserved, and the relay's
// own addresses unless AllowPrivatePeers lifts the private and self
// rules. Reserved and multicast peers stay refused.
//
// This is a pre-release internal API.
package relay
