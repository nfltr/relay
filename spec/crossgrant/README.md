# A vendor's engineer on a customer's grant, in TLA+ (design)

No code
yet (phase 2). The vendor's engineer stays in the vendor's organisation.
The customer's root, or a person the customer's member log names as an
approver of the service, signs a cross-organisation grant: the vendor's
organisation id (the genesis id of the vendor's member log, which pins its
root), the vendor's person or group, the customer's service, a start and
an end, when it was signed, and that every session is recorded. The
customer's serving machine (the agent) admits the engineer's key when the
grant's signer has that authority in its own log, the grant names the
service and the key's organisation and person or group (as the vendor's
log says), the vendor's log admits the key, the window holds by its clock
and the grant is at most `MaxLife` (7 days) from its signing, the
customer's CRL (grant ids) and the vendor's CRL (keys) it holds are fresh
and list neither, and the vendor's checkpoint it holds is fresh and none
of the vendor's removals it holds ends the key. The session's open record
is durable before its first byte; a record that cannot be written refuses
the session.

The attacker owns both relays and both issuers: it signs grants with the
customer's issuer key (`ciss`) and with the vendor's root (`vroot`, an
organisation's root that is not the customer's), the vendor's issuer
mints a leaf for a key the vendor's log never added (`mv`), a second
organisation `x` has a member `x1` with the engineer `e1`'s person name
and group, and it delivers, withholds or delays every CRL and checkpoint.
An issuer the model marks hostile (`chonest`, `vhonest` false) publishes
CRLs that omit any revocation or removal. Who can forge or widen a grant
is `spec/proverif/crossgrant.pv`.

`make spec-crossgrant-ci` (`scripts/spec-crossgrant.sh ci`): check, the
liveness config, every mutant, every witness, `-coverage 1`.

## Invariants and properties

| property | means | mutants that break it |
|---|---|---|
| InWindow | no session before the grant's start or at or after its end | `no-start-check`, `no-end-check`, `expiry-refuses-only` (the timer refuses new sessions, keeps open ones) |
| CustomerOnly | every session stands on a grant the customer's root or an approver of that service signed | `issuer-grants`, `vendor-grants`, `approver-any-service` |
| NamedOnly | the grant names the session's service, the key's organisation, and its person or one of its groups | `any-service`, `vorg-unpinned` (x1, same person, other organisation), `who-unchecked` |
| LogOnly | the vendor's issuer admits no one: every key is in its organisation's log | `issuer-leaf-admits` |
| VRemoveBound | a key the vendor removed has no session `CpLife` (7 days) on, whatever the relays and the vendor's issuer withhold | `vremove-ignored`, `vcp-no-lapse` |
| VRemoveCrlBound | ... `CrlLife` (24 h) on when the vendor's issuer lists it, whatever the relays withhold | `vcrl-no-lapse` |
| CRevokeCrlBound | a grant the customer revoked has no session `CrlLife` on when its issuer lists it | - (as Grant.tla's RevokeBound; `revoke-refuses-only` is HeldCuts's) |
| CRevokeBound | ... `MaxLife` (7 days) on whatever both the relays and the customer's issuer do | `no-life-cap` |
| HeldCuts | seconds when delivered: no open session is one that a CRL, removal or checkpoint the agent holds refuses | `revoke-refuses-only` |
| Recorded | no byte before the session's open record is durable | `flow-before-record`, `record-fail-open` |
| DirectKeyOnly | a direct grant (one naming the engineer's key; no issuer in the path) admits only that key, not another machine of the same person | `direct-any-key` |
| CapOnly | a direct grant's window is within the root's cap for its service (the approvers rule's `max`) | `direct-no-cap` |
| HeldCuts, CRevokeCrlBound (direct) | a revoke of a direct grant by the root or its approver, carried machine to machine (`DeliverD`), cuts it when held; the customer's CRL listing its request (the hosted list) when not | `direct-revoke-ignored`, `direct-crl-ignored` |
| DirectRevokeBound | a direct grant's revoke, once published (`nfltr access revoke` names the grant's request; the honest issuer's CRL lists every grant of it), leaves no session of it `CrlLife` on: no new one opens and every live one ends | `revoke-undelivered` (the code before: the revoke named the issuer-signed carrier's serial, which the CRL listed and the engineer's own carrier of the direct grant does not present; only a session from the revoking machine carried the revoke) |
| DirectExpiredNone | no session of a direct grant is admitted at or after its end | `open-no-expiry` (the open does not check the end; the timer still does) |
| HeldCuts (direct) | a live session of a direct grant ends at the revoke the agent takes, not only new ones refused | `direct-live-kept` |
| RevokeTold | an end record says how the session ended: none written within the settle bound says `closed` of a session a revocation or removal the agent holds refuses, also when a relay cut the transport before the agent took the change (a session from another relay account) | `close-at-cut` (the code before: `closed` written at the relay's cut) |
| MailRevokeBound | with the issuer off or hostile (its CRL omits the revoke), a direct grant's revoke, once `nfltr access revoke` put it in its approver's revoke mailbox, leaves no session of it past the tick it was published in while the relay carries the mailbox (`mbup`; `DeliverM`: the serving machine follows the mailbox of each approver whose grant it checked, B = the push, at most the 10-minute backstop read) | `mailbox-unread` (the code before: only a session from the revoking machine or the CRL carried it) |
| RevokeSigned | the agent takes a direct revoke only of a grant the customer revoked: one signed by the grant's own approver (whose key the member log binds under the root) or the root, whatever the relay or another member puts in the mailbox | `revoke-sig-unchecked` |
| RevokeKept | a direct revoke the agent took refuses its grant after the agent restarts (`revokes.jsonl`, read at start) | `revoke-lost-on-restart` |
| SessionsEnd (liveness, `CrossGrantLive.cfg`, fair clock) | every session ends by the agent's timer, not the client | `expiry-refuses-only` |

Witnesses (each must be violated): `WitnessFlowed`, `WitnessGroup` (a
session on a group grant), `WitnessScheduled` (a grant that starts after
its signing), `WitnessRemovedCut`, `WitnessRevokedCut`,
`WitnessHostileVendor` (a removed key's session past `CrlLife` under a
hostile vendor issuer: the 7-day bound is the one that holds),
`WitnessRefusedRecord`, `WitnessDirect` (a session on a direct grant),
`WitnessDirectCut` (one cut by a direct revoke the CRL does not list),
`WitnessCutRevoked` and `WitnessCutClosed` (a cut session recorded
`revoked`, and one recorded `closed`), `WitnessMailboxCut` (a session
cut by a mailbox revoke the hostile issuer's CRL omits) and
`WitnessRestartKept` (a revoked grant's session ended by a restart).

`CrossGrant.cfg` (one grant from eleven kinds, each a mutant's target;
the vendor removes one key; `CrlLife` 1, `CpLife` 2, `MaxLife` 2, `Cap`
1 for s1 and 2 for s2, 3 ticks): 2,150,219 distinct states, about 2 min
with four workers; all 29 mutant lines caught; every witness reached;
`-coverage 1` every action. `CrossGrantLive.cfg` uses the two honest
grants and the honest direct one (993,326 states; the agent's mailbox
read is fair as well as the clock).

Why the customer's revocation needs no log entry: a grant lasts at most 7
days from its signing (`MaxLife`, the agent's check), the checkpoint's
life, so a hostile customer issuer that never lists the revocation keeps
it no longer than the checkpoint bound would (`CRevokeBound`). A longer
grant would need a `grant-revoke` log entry under the customer's
checkpoint; the design defers it until a buyer asks.

Not modelled: the logs' own rules (delegation, forks, rotation and the
checkpoint's signer: `spec/rootheld/MemberLog.tla`); the customer removing
the approver (its grants then fail the signer check at the next session,
as single-organisation grants: `spec/grant/`); a client's own close (it
only removes a session); clocks (one clock; a real bound is plus the
skew, as `spec/grant/`).

## Environment assumptions

| assumption | source |
|---|---|
| one clock; the agent's clock is the signers' within the skew the organisation certificates already assume | RFC 5280 4.1.2.5, `spec/grant/README.md` |
| a CRL is signed and numbered; the agent takes only a newer one, and refuses all once it lapses | RFC 5280 5.2.3, `spec/enrol/CrlCarriers.tla` |
| a checkpoint is taken only with the log entries up to its head, so a removal it covers is held | `spec/rootheld/MemberLog.tla` `CpTakes` |
| the open record is on disk once its write and fsync return | POSIX fsync(2); relay `client/orgaudit` `Log.Audit` |
| a relay that ends a session on an organisation's new status (another account's session) pushes that status to the organisation's machines as it takes it; they learn it within 30 s (`cutSettle`), well inside a tick | the relay server's cut of another account's sessions on a status put; the bound `nfltr access approvers` prints |
| a relay may withhold, delay or replay any message; it cannot forge a signature | `spec/proverif/crossgrant.pv` |
| a relay that carries the revoke mailboxes (`mbup`) stores an appended message and answers a pull with it (a broadcast its approver's machine holds, read by every machine of the account); one that does not leaves the CRL and the machine-to-machine path, as before | the relay server's mailbox service (spec/Reach.tla `SharedReadableByMembers`) |

## Code map

The files phase 2 changes for this model (the agent's admission, the
grant check, the audit record); the drift check holds them to this spec.

| model | files |
|---|---|
| CrossGrant.tla | `client/orgid/crossgrant.go`, `client/orgid/direct.go`, `client/orgid/grant.go`, `org/orgpki/grant.go`, `client/agent/org.go`, `client/orgaudit/log.go`, `client/orggossip/orggossip.go` |
| TraceCrossGrant.tla | `client/orgid/crossgrant.go` (`CheckCrossGrant`, `xgFacts`), `client/orgid/trace_on.go`, `client/orgid/trace.go` (`xgTrace`) |

| action | code |
|---|---|
| `Open` | `client/orgid/crossgrant.go` `CheckCrossGrant` (from `AdmitClient`: four certificates); a direct grant's key, cap and revokes: `client/orgid/direct.go` `checkDirect` |
| `DeliverD` | `client/orgid/direct.go` `TakeGrantRevoke`, `Identity.TakeRevokes` (the head exchange's revokes: `client/orggossip/orggossip.go`) |
| `DeliverM` | `client/orgid/direct.go` `followRevokes` (each `HeldApprovers` key's `RevokeMailbox`, from `client/orgid/follow.go` `Follow`), `TakeRevokes`; the approver's side: `org/orgenrol/direct.go` `PublishRevokes` (`nfltr access revoke`) |
| `Restart` | `client/orgid/identity.go` (`RevokesFile`, read at load) |
| `Flow`, `RecordFails` | `client/agent/org.go` `orgServerConfig` (the open record in the handshake, refused when not written: `spec/AuditLog.tla` `FailOpen`) |
| `DeliverC`, `DeliverV`, `DeliverVCp` | the customer's issuer lists a revoked direct grant's request (`org/orgpki/grant.go` `grantSerials`; a revoke of a carrier's serial revokes its request too, `apply`); `client/orgid/verify.go` `TakeCRL`, `TakeCheckpoint`, `TakeLog`. The vendor's go to its `Vendor` verifier, carried by every cross-organisation session's head exchange: `client/orggossip/orggossip.go` (`crossOrg`, `ServeVendor`), `client/orgid/crossgrant.go` (`TakeVendor`, only for an organisation a customer-signed grant named). The vendor's CRL mailbox is phase 2 step 3. |
| `Tick` | `client/agent/org.go` `holdAdmission` (the session's end: `CheckCrossGrant`'s until); a cut session's `closed` record once `cutSettle` passed (`serveE2EETCP`) |
| `RelayCut`, `EndCuts` | `client/agent/org.go` `serveE2EETCP` (a session ended without the client's close_notify, `tlsend` `Conn.Notified`, waits up to `cutSettle` for `holdAdmission` to take the change and record `revoked`) |
| `Sign`, `CRevoke`, `VRemove` | the CLI and issuers (phase 2 steps 3 and 4) |

## Traces

Built with `-tags enroltrace` and `XGTRACE=<dir>`,
`CheckCrossGrant` writes each admission check as one line (`open`: the
grant's fields, the facts it saw about the key, both CRLs and the
vendor's checkpoint, the verdict and the session's end).
`TraceCrossGrant.tla` checks that each admitted line is one
`CrossGrant.tla`'s `Open` allows on those facts. It names the model
property whose mutant would admit it: `CustomerOnly`, `NamedOnly`,
`InWindow`, `CRevokeBound`, `CRevokeCrlBound`, `VRemoveBound`,
`VRemoveCrlBound`, `HeldCuts`. A line of any other kind is `Conforms`.
`scripts/spec-crossgrant.sh traces` (`make spec-traces`) runs every
`TestCrossGrant*` test of `client/orgid` in its own process and checks
each trace. It fails when no admission was recorded. The fixtures in
`traces/` run in `make spec-crossgrant-ci` (about 10 s):
`accept-honest` is accepted, and each `<Property>-<mutant>` (one per
model mutant the check could let through) is rejected by its property.

Not traced: the clock and the deliveries (`Tick`, `Deliver*`) as steps,
and the relay's cut and the end records (`RelayCut`, `EndCuts`: the test
`TestOrgRelayCutThenRevokeAuditedRevoked` in `client/agent`).
Each line carries what the verifier held at its check instead, so a
line is checked alone, as `spec/grant/TraceGrant.tla` checks its
`admit` lines.
