# The root-held member log (lane ROOTHELD, 2026-11-28, design)

nfltr `docs/decisions/root-held-membership-2026-11-28.md`. Every fact that
admits a machine key (which key is which machine of which person, in which
groups) is an entry of an append-only, hash-chained log signed by the root
or by an admin key the root delegated in the log; the issuer only orders
and carries the log and attests freshness (CRL, status) for keys already
in it. `MemberLog.tla` checks that the attacker, owning the relay AND the
issuer, can withhold and deny but never admit. Its message-level half
(signatures, the grant's approval, secrecy) is `spec/proverif/rootheld.pv`.

Lane RH1 (2026-11-30) extended the model, ahead of its code `org/orglog`,
with the root's rotation by a recovery key, invites and add codes (one kind
of one-shot signer: `inv` authorises the key, `use` is its one machine
add), the sequencer's refusal of a use past its key's expiry, and an
attacker key `X` an admin might delegate.

## Actions (`MemberLog.tla`)

| Action | who | design (the code lane names the Go) |
|---|---|---|
| `Delegate(a)`, `Undelegate(a)` | the root | `delegate`, `undelegate` entries |
| `Rotate` | the recovery key (honest; either of genesis's two stands for both) names the new root `r1`; the genesis root `r0` becomes a revoked signer, by the position rule of an undelegated admin | `rotate` |
| `Invite(s, j)` | the root or an admin authorises one-shot key `j` | `invite`, `code` |
| `Join(j, k)` | the device holding `j` adds its own key `k`, once on a chain | `join`, `redeem` |
| `Expire(j)` | time passes `j`'s expiry: the honest sequencer takes no use of `j` after it | `orglog.Log.Append`'s `now` |
| `Append1(i)` | an honest signer's entry the honest issuer sequenced on its head (the step `Delegate` .. `Remove` take) | the compare-and-set append |
| `Add(s, k)`, `Remove(s, k)` | the root or a delegated admin, on the head it holds | `machine-add`, `machine-remove` |
| `StaleSign(s, k, n)` | an honest signer whose copy is stale (the R85PREP stale-head case) signs on an old prefix; the honest issuer's compare-and-set refuses it, the entry exists | the issuer's refusal and the signer's re-sign |
| `Steal(a)` | the attacker takes an admin key, a one-shot key, or (with `Rotation`) the old root | - |
| `Forge(p, o, k, b)` | the attacker signs an op of `ForgeOps` with the issuer key, its own key `X` or a stolen key on any prefix (a fork or a later entry) | - |
| `Deliver(v, e)` | the relay hands a verifier any entry, any order, or none | the log mailbox, the status copy |
| `Sync(v)` | an honest carrier (a session with a member holding the log: head exchange) gives a verifier the whole log | the head exchange in member sessions |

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

`AdmitOnlyLogged`'s ground truth counts a use as logged only when it is
its key's first on its prefix and an `inv` of the true root or a true
delegate of that prefix authorised the key.

Witnesses (each violated): `W_AdminAdmits`, `W_RevokedForkRefused`,
`W_ForkSeen`, `W_IssuerRefused`, `W_RemovedOffChain` (`MemberLog.cfg`),
`W_Joined` (a key a one-shot key added, admitted: `MemberLogJoin.cfg`),
`W_Rotated` (the new root's entry in a chain) and `W_OldRootRefused` (the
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

`scripts/spec-rootheld.sh ci` (`make spec-rootheld-ci`, in `make ci`,
150 s at that load): the four check configs, live, every mutant on its
config, every witness on its config, and `-coverage 1` over the four
check configs, summed: an action (each a disjunct of its own in `Next`)
none of them takes fails (`Sync` is skipped: a `Deliver` of the canonical
head, apart only for its fairness). Each scope is its own config because
together they do not finish (the delegation config with two forged
entries passed a million states in a minute).

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; only a key's holder signs with it | `Forge` signs only with the issuer key and stolen keys | `spec/proverif/rootheld.pv` |
| SHA-256 is collision resistant: an entry id binds its whole prefix | entries are `<<prefix, item>>` | FIPS 180-4 |
| the honest issuer appends only on its head (compare-and-set) | `Append1`, `StaleSign` | the design, section 3 |
| every member session carries both ends' heads end to end | `Sync` and its fairness | the design, section 2; `spec/proverif/e2ee_tcp.pv` (the session is the members') |
| the sequencer's clock decides a one-shot key's expiry; no verifier check reads a clock | `Expire`, `UseBeforeExpiry` (a hostile issuer holding a stolen, expired, unused one-shot key can still admit one key for its person: the design's section 4) | the design, section 4 ("clock set back") |
| a recovery key is honest (whoever holds one is the organisation) | `Rotate` by `Rec` only; no `Steal` of it | the design, section 1 "Root custody" |

## Code map

| spec | code |
|---|---|
| MemberLog.tla | none yet (design: build lanes RH1-RH3 of the decision doc add the member log, its verifier in the client and the issuer as sequencer; each adds its package here) |
