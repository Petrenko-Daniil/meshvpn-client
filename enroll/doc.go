// Package enroll implements device key generation, enrollment, authority
// bundle fetching with failover, and verified atomic bundle installation for
// the MeshVPN native client (ADR-0027, ADR-0030, ADR-0031).
//
// Gap note: spec/ does not yet define a wire schema for device enrollment
// invitations (ADR-0027 and spec/proto/authority/README.md §1 defer
// Invite/DeviceEnroll/UserToken post-MVP). Invite in invite.go defines the
// minimal client-side format needed for MVP bootstrap (network_id, device_id,
// bundle_token, and pinned authority endpoints).
package enroll
