# Time-limited, approved access to a service, in TLA+ (2026-11-25)

Designed in nfltr `docs/decisions/service-access-2026-11-25.md` (lane
SERVICEACCESS), built in lane SA4 (code map below). A principal (a person's device or a machine) asks
for one service for a duration; an approver signs the request; the
organisation's issuer checks the approver's authority (the root-signed
policy) and that the approver is not the requester, and signs one grant
per request. The client presents the grant inside the session's
end-to-end TLS; the serving agent admits only the grant's principal and
service, before its `until`, while the grant is not on the issuer's
revocation list and that list is fresh (younger than `CrlLife`). The
agent's timer ends a session at `until`; a newer list naming the grant
ends it on arrival; a list grown stale ends every grant session. An
approver may instead deny a request: its final answer, after which no
approval the relay replays grants it (`Deny`, `DenyFinal`; lead decision
2026-11-26).

The attacker owns the relay: it replays every approval, withholds or
delays every list and offers the agent any grant. Who can forge or widen
a grant or an app's identity is `spec/proverif/svc_access.pv`; the
principals' certificates (revoke, offboard) are `spec/enrol/` and the
people lane's; a session needs those valid too, which only narrows it.

`make spec-grant-ci` (`scripts/spec-grant.sh ci`): check, the liveness
config, every mutant, every witness, `-coverage 1` and the rejected trace
fixtures. `scripts/spec-grant.sh traces` (in `make spec-traces`): the
tests' traces.

## The issuer as the member log's sequencer (lane RH3, 2026-11-30)

nfltr `docs/decisions/root-held-membership-2026-11-28.md` section 3: the
issuer signs nothing that admits. `Grant.tla` now models the approval as
the grant: the approver's machine signs the request (who, service,
`until`), the serving agent checks it against the service's approvers in
its own copy of the member log (the root's `approvers` entry), and the
issuer only lists a revoked or denied request on its CRL (deny only).
`IssuerSigns` is a hosted issuer taken over, signing grants of its own:
the agent must take nothing of them (`ApprovedOnly`, mutant
`issuer-grants`). The issuer's replay set (`ApprovalOnce`,
`issuer-no-replay-set`), its authority check (`GrantMatchesApproval`,
`issuer-any-approver`, `dur-from-request`) and `DenyFinal`
(`issuer-signs-denied`: a denial is now a listing, `RevokeBound`) are
gone with the issuer's grant signature: the approval names its own
`until`, so a replay neither doubles nor extends access. The Go issuer
path (`orgpki` `grantAnswer`) and its trace (`TraceGrant.tla`, which
still checks the issuer-signed grant) are deleted in a later step (lane
RH3's report names what is left).

## Invariants and properties

| property | means | mutants that break it |
|---|---|---|
| GrantedOnly | every open session is its approval's principal and service | `agent-any-principal`, `agent-any-service` |
| ApprovedOnly | every session stands on an approval by one of the service's approvers in the log or by one who approves any (`AnyApprovers`: an admin key the root delegated, the owner's own machine among them; lane ADMINANY2), not the requester: the issuer admits no one | `issuer-grants`, `agent-any-approver`, `self-approve` |
| ExpiryBound | no session is open at or past its approval's `until` | `agent-no-expiry-check`, `expiry-refuses-only` (the timer refuses new sessions, keeps open ones) |
| RevokeBound | a revoked or denied request's sessions end within `CrlLife` of the revoke, whatever the relay withholds | `agent-no-rev-check`, `revoke-refuses-only`, `stale-list-admits`, `stale-list-keeps` |
| SessionsEnd (liveness, `GrantLive.cfg`, fair clock) | every grant session ends by the agent's timer, not the client | `expiry-refuses-only` |

Witnesses (each must be violated): `WitnessOpened`,
`WitnessExpiredClosed`, `WitnessRevokedClosed`, `WitnessStaleClosed`,
`WitnessIssuerSigned` (the issuer's own grant exists, and is refused),
`WitnessAnyApproverOpened` (a session on an approval by one who approves any).
`Grant.cfg` (three principals, one an admin; two services; one request): 68,346 distinct
states, two seconds; all 12 mutants caught; every witness reached;
`-coverage 1` every action. (Two requests, 3,845,674 states, added 250 s
to `make ci` and no mutant: the extension-is-a-new-request witness it
reached is the request id's, which `RevokeBound` and the approval's own
`until` already cover.)

## Environment assumptions

| assumption | source |
|---|---|
| the agent's clock is the issuer's within the skew the organisation certificates already assume; the model has one clock, so a real bound is `until + skew` | RFC 5280 4.1.2.5 (validity), `spec/enrol/Enrol.tla` |
| the issuer's journal of granted request ids survives its restart (it is the issuer's log, `org audit`) | `org/orgissuer` journal; nfltr `docs/decisions/org-enrolment-2026-11-09.md` |
| the revocation list is the issuer's signed CRL, numbered; the agent takes only a newer one | RFC 5280 5.2.3 (CRL number), `spec/enrol/CrlCarriers.tla` |
| the relay may withhold, delay or replay any message; it cannot forge a signature | `spec/proverif/svc_access.pv` |

## Traces

The issuer (`org/orgpki/grant.go`, `issuer.go`: `grantLine`) and the
serving agent's check (`client/orgid/grant.go`: `grantTrace`) write one
JSON line per step with `-tags enroltrace` and `GRANTTRACE=<dir>`, into
one file per test process: `req`, `sign`, `deny`, `revoke` (an approver's
or the holder's, and every grant a removal of its person or machine
revoked), `crl` (the grant serials it lists) and `admit` (the agent's
check: the grant, the client's principal and services, the CRL it holds,
the admission's end, which is the session's timer). Each writer writes
under its lock, one write a line, so the file is in the order the steps
happened in the test. `TraceGrant.tla` reads them in order, keyed by
organisation, and checks each against Grant.tla's rules given the lines
before it; a step a model mutant names is reported by that mutant's
property (`GrantedOnly`, `ExpiryBound`, `RevokeBound`, `ApprovalOnce`,
`GrantMatchesApproval`, `DenyFinal`), any other by `Conforms`.
`scripts/spec-grant.sh traces` runs every test of `org/orgpki` and
`org/orgenrol` so (77 traces, 2026-11-26: events 24 admit, 143 crl, 2
deny, 12 req, 2 revoke, 10 sign; every kind taken) and then the fixtures:
`traces/<Invariant>-*.ndjson`, one wrong step each, rejected by that
invariant (13 fixtures, every invariant and `Conforms`).

## Code map

| spec | code |
|---|---|
| Request, Revoke (and a denial), Publish; IssuerSigns: the issuer's grant certificate, now only the approval's carrier | org/orgpki/grant.go, org/orgpki/issuer.go (`CRL`, the removal's `revokeOf`), org/orgpki/status.go |
| Open, Tick, Deliver (the agent: the approval against the log's approvers, the carrier under the root so the CRL denies it: `checkApproval`; no log, no grant) | client/orgid/grant.go (`CheckGrant`, `checkApproval`, `AdmitClient`, `ClientCertificate`), client/orgid/identity.go (`Hold`), client/agent/org.go (`holdAdmission`), org/orgmachine/orgmachine.go (`CheckClient`) |
| the acts over the relay | org/orgenrol/order.go (`SendGrant`), org/orgenrol/issuer.go (`decide`) |
| TraceGrant.tla | org/orgpki/trace_on.go, client/orgid/trace_on.go |

Go mutants (`org/orgpki/testdata/mutants.txt`, the Grant.tla mutant each
is named after where it has one): `issuer-no-replay-set`,
`issuer-any-approver`, `self-approve`, `dur-from-request`,
`approval-any-body`, `revoke-not-listed`, `removal-keeps-grants`,
`revoke-by-anyone`, `grant-any-signer`, `grant-any-holder`,
`grant-any-service`, `grant-no-expiry-check`, `grant-no-rev-check`,
`grant-stale-list-admits`, `grant-until-uncapped`, `grant-as-machine`;
`client/orgid/testdata/mutants.txt`: `client-no-grant`.
