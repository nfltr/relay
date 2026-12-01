# The root-held member log (lane ROOTHELD, 2026-11-28, design)

nfltr `docs/decisions/root-held-membership-2026-11-28.md`. Every fact that
admits a machine key (which key is which machine of which person, in which
groups) is an entry of an append-only, hash-chained log signed by the root
or by an admin key the root delegated in the log; the issuer only orders
and carries the log and attests freshness (CRL, status) for keys already
in it. `MemberLog.tla` checks that the attacker, owning the relay AND the
issuer, can withhold and deny but never admit. Its message-level half
(signatures, the grant's approval, secrecy) is `spec/proverif/rootheld.pv`.

Lane RH1 (2026-11-30) extended the model, ahead of its code `client/orglog`,
with the root's rotation by a recovery key, invites and add codes (one kind
of one-shot signer: `inv` authorises the key, `use` is its one machine
add), the sequencer's refusal of a use past its key's expiry, and an
attacker key `X` an admin might delegate.

## Actions (`MemberLog.tla`)

| Action | who | design (the code lane names the Go) |
|---|---|---|
| `Delegate(a)`, `Undelegate(a)` | the root | `delegate`, `undelegate` entries |
| `Rotate` | the recovery key (honest; either of genesis's two stands for both) names the new root `r1`; the genesis root `r0` becomes a revoked signer, by the position rule of an undelegated admin | `rotate` |
| `Invite(s, j)` | the root or an admin authorises one-shot key `j` | `invite`, `code` (an admin's `code` signed on whichever machine of theirs runs `nfltr machines add`, posted to the issuer over the relay: nfltr `orgcli` `remoteCode`, lane ADMINANY) |
| `Join(j, k)` | the device holding `j` adds its own key `k`, once on a chain | `join`, `redeem` |
| `Expire(j)` | time passes `j`'s expiry: the honest sequencer takes no use of `j` after it | `orglog.Log.Append`'s `now` |
| `Append1(i)` | an honest signer's entry the honest issuer sequenced on its head (the step `Delegate` .. `Remove` take) | the compare-and-set append |
| `Add(s, k)`, `Remove(s, k)` | the root or a delegated admin, on the head it holds | `machine-add`, `machine-remove` (an admin's removal from any machine of theirs: nfltr `orgcli` `remoteRemove`, lane ADMINANY; where the issuer runs is no part of the model: it is the sequencer `Append1` reaches through the relay) |
| `StaleSign(s, k, n)` | an honest signer whose copy is stale (the R85PREP stale-head case) signs on an old prefix; the honest issuer's compare-and-set refuses it, the entry exists | the issuer's refusal and the signer's re-sign |
| `Steal(a)` | the attacker takes an admin key, a one-shot key, or (with `Rotation`) the old root | - |
| `Forge(p, o, k, b)` | the attacker signs an op of `ForgeOps` with the issuer key, its own key `X` or a stolen key on any prefix (a fork or a later entry) | - |
| `Deliver(v, e)` | the relay hands a verifier any entry, any order, or none | the log mailbox, the status copy |
| `Sync(v)` | an honest carrier (a session with a member holding the log: head exchange) gives a verifier the whole log | `orggossip.ExchangeHeads` (lane RH2: at most 256 entries a session, the rest in the next; a model step takes the whole log) |
| `Open(v, k)` (lane RH2) | a serving machine admits `k`'s session: the log it holds admits `k` | `client/orgid` `Verifier.Check` (`logAdmits`) |
| `Recheck(v)` (lane RH2, part of `Deliver` and `Sync`) | entries a serving machine takes mid-session re-check its open sessions: one its new copy no longer admits is cut | `Identity.Changed`, `holdAdmission`; `serverGossip`'s check after the exchange |
| `Restart(v)` (lane RH2) | a serving machine restarts: its sessions end, it reads back every entry it held, on every branch (`log.jsonl`) | `orgid.Identity` / `orgmachine.Machine` `Reload` (`TakeLogFile`) |
| `Renew(s)` (lane CHECKPOINT) | the root or a delegated admin, not stolen, signs a checkpoint of the head and the CRL of issuers it holds at the clock's tick, at most once a tick | an admin machine's `nfltr daemon` (`orglog.NewCheckpoint`, `orglog.SignCheckpoint`; nfltr `orgcli` renewal) |
| `ForgeCp(h, r, t, b)` (lane CHECKPOINT) | the attacker signs a checkpoint with the issuer key, `X` or a stolen key, naming any chain that exists, dated the last tick | - |
| `DeliverCp(v, c)` (lane CHECKPOINT) | the relay hands a verifier any checkpoint; it keeps only its newest, and takes one only when it holds the head and CRL of issuers it names (`CpTakes`) | `client/orgid` `Verifier.TakeCheckpoint` (the log mailbox's `checkpoint`, a session's head exchange) |
| `RevokeIssuer` (lane CHECKPOINT) | the root revokes the issuer (its CRL of issuers) | `nfltr org issuer revoke` |
| `DeliverIcrl(v)` (lane CHECKPOINT) | the relay hands a verifier the CRL of issuers, or withholds it | `Verifier.TakeIssuerCRL` |
| `Tick` (lane CHECKPOINT) | the clock moves on; a session whose checkpoint lapses is cut | `Verifier.check`'s `fresh` (`Checked.Until` ends at the lapse) |
| `Open(v, k)` under `PreLogMode(v)` (lane LOGMIGRATE) | (its config: `MemberLogPreLog.cfg`) in an organisation from before the log (`PreLog`: the root-signed issuer certificate carries no member-log URI SAN) a verifier holding no valid entry admits any key the issuer certifies (the attacker holds the issuer key), as v2.1.96 did, unless it holds the CRL of issuers; its first valid entry ends that for good (`seen` only grows) | `client/orgid` `NamesMemberLog`, `Verifier.logAdmits`; `org/orgpki` `CertifyIssuer` (`WithoutMemberLog`), `Issuer.logOpts`, `IssuerRenewalRequest.MemberLog` |

The verifier's copy is the chain its fork choice picks from the valid
entries it holds (on one prefix the root's entry beats an admin's, then the
lowest entry id); an addition admits only from that chain; a removal or an
undelegation takes effect from any valid entry seen, on any branch.

## Invariants and mutants

| property | means | mutant (`mutants.txt`) |
|---|---|---|
| `AdmitOnlyLogged` | an admitted key has an add entry signed by the root, or by an admin delegated (not undelegated) on that entry's own prefix | `issuer-member` |
| `RevokedDelegateRefused` | no entry of an undelegated admin in a verifier's chain past its undelegation, nor outside the prefix of an undelegation it saw | `undelegate-ignored`, `revoke-not-retroactive` |
| `NoForkAccepted` | what a verifier admits comes from one chain of valid entries it holds | `admit-from-seen` |
| `Converge` | verifiers holding the same entries choose the same chain | `first-seen` (`MemberLogTwo.cfg`) |
| `RemovalTakesEffect` (liveness, `LiveSpec`: weak fairness on `Sync`) | a removal in the log ends the key at every verifier | `rm-in-copy-only` |
| `RevokedRootRefused` | no entry of the old root in a verifier's chain past the rotate, nor outside the prefix of a rotate it saw | `old-root-signs` (the verifier ignores the rotate; `MemberLogRotate.cfg`) |
| `OneShotOnce` | a one-shot key adds at most one key to a verifier's chain | `join-twice` (`MemberLogJoin.cfg`) |
| `UseBeforeExpiry` | the honest sequencer appends no use past its key's expiry | `redeem-after-expiry` (`MemberLogJoin.cfg`) |
| `OnlyRootDelegates` | every delegation in a verifier's chain is the root's of its position (PEOPLE: an admin never delegates) | `admin-delegates` (`MemberLogDlg.cfg`) |
| `SessionsAdmitted` (lane RH2) | no session stays open for a key its verifier's copy no longer admits: entries taken mid-session (`Deliver`, `Sync`) re-check every open session (`Recheck`: `Identity.Changed`) | `keep-session` |
| `SeenKept` (action property, lane RH2) | a verifier never holds fewer entries than before: a restart reads back every one, so a removal off its chain keeps denying | `restart-forgets` |
| `CheckpointBound` (lane CHECKPOINT, `MemberLogCheckpoint.cfg`) | a `Life` after a removal of `k` entered the log (or the root revoked the issuer), no verifier admits `k` (anyone), unless its fresh checkpoint is a stolen key's | `ignore-lapse`, `omit-removal`, `renew-old-head` |
| `CheckpointSigner` (lane CHECKPOINT) | a checkpoint a verifier holds valid is the root's or a delegated admin's of the head it names | `cp-any-signer` |
| `RenewedStaysFresh` (lane CHECKPOINT, liveness, `CpLiveSpec`: the root renews, `Sync` fair; `MemberLogCheckpointLive.cfg`) | every verifier ends up holding a fresh checkpoint for good: no admission needs a checkpoint newer than the life allows | - |
| `AdmitOnlyLogged`, `NoForkAccepted` (lane LOGMIGRATE, `MemberLogPreLog.cfg`) | save at a verifier holding no log in an organisation whose root's certificate names none | `relay-no-log` (the verifier takes "no log yet" from the relay or the issuer, not the root's certificate: caught on `MemberLog.cfg`, `PreLog = FALSE`), `prelog-with-log` |

`AdmitOnlyLogged`'s ground truth counts a use as logged only when it is
its key's first on its prefix and an `inv` of the true root or a true
delegate of that prefix authorised the key.

Witnesses (each violated): `W_AdminAdmits`, `W_RevokedForkRefused`,
`W_ForkSeen`, `W_IssuerRefused`, `W_RemovedOffChain` (`MemberLog.cfg`),
`W_Joined` (a key a one-shot key added, admitted: `MemberLogJoin.cfg`),
`W_SessionOpen` (lane RH2: a session open at a verifier), `W_PreLogOpen` and `W_PreLogUpgraded` (lane LOGMIGRATE, `MemberLogPreLog.cfg`: a session before the log, and one by the log after the upgrade), `W_Rotated` (the new root's entry in a chain) and `W_OldRootRefused` (the
stolen old root's entry, after a rotate the verifier saw, refused:
`MemberLogRotate.cfg`).

Configs (one machine key, one verifier, chains of three, one forged entry,
lane RH1's numbers under a load average of 14):

| config | adds | distinct states |
|---|---|---|
| `MemberLog.cfg` | one admin; forges add and rm | 25,804 |
| `MemberLogRotate.cfg` | no admin; the rotation, the old root stealable | 3,876 |
| `MemberLogJoin.cfg` | no admin; one one-shot key, stealable; forges use and add | 23,074 |
| `MemberLogDlg.cfg` | one admin; forges dlg (of `X`) | 26,216 |
| `MemberLogLive.cfg` | `MemberLog.cfg` under `LiveSpec`: `RemovalTakesEffect` | 25,804 |
| `MemberLogTwo.cfg` | `MemberLog.cfg` with two verifiers: `first-seen`, and nightly the whole check | see Evidence |
| `MemberLogCheckpoint.cfg` (lane CHECKPOINT) | no admin, one key, chains of two; checkpoints, the CRL of issuers, a life of 1 tick in 2; one forged checkpoint | 52,513 |
| `MemberLogCheckpointLive.cfg` | the same, no forgery, under `CpLiveSpec`: `RenewedStaysFresh` | 3,789 |
| `MemberLogCheckpointFull.cfg` (nightly, `full`) | `MemberLogCheckpoint.cfg` with 3 ticks | 312,399 |

`scripts/spec-rootheld.sh ci` (`make spec-rootheld-ci`, in `make ci`,
150 s at that load): the four check configs, live, every mutant on its
config, every witness on its config, and `-coverage 1` over the four
check configs, summed: an action (each a disjunct of its own in `Next`)
none of them takes fails (`Sync` is skipped: a `Deliver` of the canonical
head, apart only for its fairness). Each scope is its own config because
together they do not finish (the delegation config with two forged
entries passed a million states in a minute).

## Traces (`TraceMemberLog.tla`, lane RH1)

`client/orglog`'s tests built `-tags relaytrace` (`ROOTHELDTRACE=<dir>`)
write one line per step of each log (a merge that added an entry, an
append): every entry it holds as `<<prefix, item>>`, the same entries in
entry-id order, the chosen chain and the keys it admits, in the spec's
names (`r0`, `r1`, `rec`, `a<n>`, `k<n>`, `j<n>`, `iss` for any key the
log does not bind). `TraceMemberLog.tla` accepts a line when it is a step
of the spec (a merge a `Deliver`: the held set grows; an append an
`Append1` on the chain's head; genesis the empty chain) and the chain is
`ChainFrom` of the held set (the root's and the recovery key's items
first, then the lower entry id, the run's own tie-break for `Rank`) and
the admitted keys its additions less every valid removal held. Ops the
spec abstracts map to items of the same signer authority on a subject of
their own (`person-add`, `person-remove`: `rm` of `p<n>`, the root or an
admin; `machine-move`, `approvers`: `undlg` of `p<n>`, the root); any other
op is rejected. Traced tests (`TRACE_TESTS` in `scripts/spec-rootheld.sh`):
those whose logs the spec can express (no machine-signed entries, no
person removal, no entry off its `n`). The trace check found one bug
before landing: an `undelegate` also ended the admin's machine
(`TestUndelegateKeepsTheMachine`).

Fixtures (`testdata/reject-memberlog-*.ndjson`, each a real trace with its
last line changed; each rejected): `issuer-admit` (an issuer-signed add in
the chain and admitted: `AdmitOnlyLogged`), `revoked-fork` (the undelegated
admin's fork kept: `RevokedDelegateRefused`), `old-root-fork` (the old
root's fork behind the rotate kept: `RevokedRootRefused`), `higher-id` (the
higher-id sibling chosen: `Converge`'s fork choice), `join-twice` (a
one-shot key's second use: `OneShotOnce`), `removed-off-chain` (a key
removed on a losing branch still admitted: `RemovalTakesEffect`),
`unmodelled` (an op the spec does not model). `scripts/spec-rootheld.sh
traces`, in `ci` (about 12 s).

The issuer's append path (lane RH3): `org/orgpki`'s member-log tests
(`ISSUER_TRACE_TESTS`: the compare-and-set, a redeem's and a join's
enrolment, a removal, a move, a redeem signed before a removal) record
their issuer's copy of the log with the same hook (`Issuer.AppendLog` is
`orglog.Log.Append`), and `TraceMemberLog.tla` checks them the same way:
a stale entry refused leaves no line, an appended one is an `Append1`.

Not in the traces: `Expire` (a trace line holds no clock; the expiry is
`TestRedeemAfterExpiry` and the Go mutant `redeem-after-expiry`), and the
attacker's `Steal`/`Forge`, which appear only as the entries they sign.

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; only a key's holder signs with it | `Forge` signs only with the issuer key and stolen keys | `spec/proverif/rootheld.pv` |
| SHA-256 is collision resistant: an entry id binds its whole prefix | entries are `<<prefix, item>>` | FIPS 180-4 |
| the honest issuer appends only on its head (compare-and-set) | `Append1`, `StaleSign` | the design, section 3 |
| a file a member wrote (`log.jsonl`, by rename) is read back whole after a restart or a crash | `Restart` keeps `seen` | POSIX rename(2) atomicity; `org/internal/orgfiles` `Write` |
| every member session carries both ends' heads end to end | `Sync` and its fairness | the design, section 2; `spec/proverif/e2ee_tcp.pv` (the session is the members') |
| the sequencer's clock decides a one-shot key's expiry; no verifier check reads a clock | `Expire`, `UseBeforeExpiry` (a hostile issuer holding a stolen, expired, unused one-shot key can still admit one key for its person: the design's section 4) | the design, section 4 ("clock set back") |
| a recovery key is honest (whoever holds one is the organisation) | `Rotate` by `Rec` only; no `Steal` of it | the design, section 1 "Root custody" |
| a verifier's own clock decides a checkpoint's lapse (lane CHECKPOINT, the only clock in the verifier's rule); a signer's clock dates it | `Tick`, `Lapsed`, `CheckpointBound` (one clock for all: a verifier clock set forward stops it early, one set back, or a signer's clock ahead, extends the bound by as much) | owner decision 2026-11-30 (nfltr design doc section 10, question 1, answer (a)) |
| an honest signer's copy holds every removal and the CRL of issuers when it signs a checkpoint (it is the root's or an admin's machine, which signed or fetched them) | `Renew` names `log` and `irev` | the design, section 14 |
| `PreLog` is fixed for a run (lane LOGMIGRATE): the issuer certificate a verifier checks a leaf under is root-signed, so neither the relay nor the issuer sets or strips its member-log URI SAN; an organisation made with the log has it on every issuer certificate, and a renewal never takes it back. Residual not modelled: after an organisation from before the log is upgraded, its still-valid unmarked issuer certificate (at most `IssuerLife`, 30 days) keeps the pre-log rule at a verifier the relay keeps from the log | `PreLogMode`, `AdmitOnlyLogged`'s exception | RFC 5280 4.2.1.6 (a CA certificate's subjectAltName); `org/orgpki` `CertifyIssuer`, `Issuer.logOpts`, `SignIssuerRenewal` |

## Code map

| spec | code |
|---|---|
| MemberLog.tla (the verifier's rule: `Authorised`, `NotRevoked`, `Valid`, `ChainFrom`, `Removed`, `Admit`; the sequencer's `Append1`) | `client/orglog/state.go`, `client/orglog/log.go`, `client/orglog/entry.go` |
| TraceMemberLog.tla | `client/orglog/trace_on.go`, `client/orglog/trace.go` |
| MemberLog.tla (`PreLogMode`, lane LOGMIGRATE) | `client/orgid/orgid.go` (`NamesMemberLog`), `client/orgid/verify.go` (`logAdmits`), `org/orgpki/profile.go` (`CertifyIssuer`), `org/orgpki/memberlog.go` (`logOpts`), `org/orgpki/renew.go` |
| MemberLog.tla (the verifier after its check: `Open`, `Recheck`, `Restart`; lane RH2) | `client/orgid/verify.go`, `client/orgid/identity.go`, `org/orgmachine/orgmachine.go` |
| MemberLog.tla (`Sync`: the head exchange of a member session; lane RH2) | `client/orggossip/orggossip.go`, `client/orgid/gossip.go`, `client/agent/org.go`, `client/nfnet/org.go` |
| MemberLog.tla (lane CHECKPOINT: `Cp`, `CpAuthorised`, `CpValid`, `CpTakes`, `Fresh`, `Renew`, `DeliverCp`, `Tick`) | `client/orglog/checkpoint.go`, `client/orgid/verify.go` (`TakeCheckpoint`, `fresh`), `client/orgid/gossip.go`, `client/orggossip/orggossip.go`, `org/orgpki/memberlog.go` (`TakeCheckpoint`: the issuer carries, never signs), `org/orgenrol/memberlog.go` (`SendCheckpoint`, `followLog`) |

| MemberLog.tla (`Append1`, `StaleSign` at the issuer, lane RH3: the sequencer's compare-and-set, a leaf only for a logged key; a verifier holding no log admits no one, `client/orgid/verify.go` `logAdmits`) | `org/orgpki/memberlog.go`, `org/orgissuer/store.go` (`MemberLogFile`), `org/orgenrol/memberlog.go`, `client/orglog/state.go` (`OneShot`) |
