// Package relay is the operator-run TURN relay.
//
// Credentials are short-lived TURN REST tokens bound to an identity public
// key. Allocation checks a live entitlement so a revoke blocks new
// allocations even when a previously issued credential has not expired.
// Relayed payload bytes are counted per identity. Message content is not
// stored.
//
// This is a pre-release internal API.
package relay
