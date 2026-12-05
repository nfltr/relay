# An organisation's default sign-in rule in TLA+ (2026-12-05)

An organisation of one has no IdP of its own, so the people it invites
cannot sign in. Decision (2026-12-05, binding): the relay operator may name
an OIDC provider. nfltr.xyz names its accounts service, which already signs
people in with an upstream (Google). At the first `nfltr login` the root
signs one sign-in rule for it: issuer URL, client id and issuer key pin.
The rule is shown as a named security decision, and the organisation can
replace or revoke it like any other rule. The IdP asserts only `sub`,
`email` and `email_verified` (passed through from upstream, never
self-asserted), plus the upstream provider, `aud` and `nonce`. It never
asserts organisation, role or membership. Those stay in the issuer's log.
`OrgIdP.tla` is the design, checked before any code
(`make spec-orgidp-ci`, about 20 s). It extends `spec/people` (`Join`,
`JoinNeedsInvite`) and `spec/appenrol` (`EnrolSSO`, `Reauth`) with the
world an outside IdP adds: addresses claimed by any account, addresses
reused or linked to a second provider, devices handed to someone else,
tokens seen in transit, and rules revoked.

## Invariants

| property | means | mutant that breaks it |
|---|---|---|
| EmailOwned | a join's sub owned the invited address (verified upstream) | `unverified-email` |
| SignerIsMember | the account that signed in is the member: membership binds to (rule, sub), never the address | `email-binding` |
| HolderIsMember | the admitted key's holder is the member's sub: a token seen in transit admits no other key | `nonce-unbound` |
| RuleLive | every admission is under a rule the root signed and has not revoked | `revoked-rule-admits` |
| MemberLive | a revoked member is never admitted again | `revoked-member-admits` |
| InviteValid | a join redeems an open invite within its 7 days, once | `invite-reused`, `invite-expired` |

Witnesses (each must be violated, the state reachable): `WitnessJoined`,
`WitnessReauth`, `WitnessRuleRevokedAfterJoin`, `WitnessReplacedRule` (a
join under a new rule after the first was revoked), `WitnessEmailReused`,
`WitnessHandedOver`, `WitnessMemberRevoked`. `-coverage 1` shows every
action taken.

Results (2026-12-05, `OrgIdP.cfg`: two accounts, one the attacker, two
addresses, two keys, two rules, one invite, MaxTime 2, two moves): 123,024
distinct states, every invariant holds; all 7 mutants caught; all 7
witnesses reached; every action taken.

## Environment assumptions

| assumption | source |
|---|---|
| the IdP echoes the authorization request's nonce in the ID token | OpenID Connect Core 1.0 §3.1.2.1, §3.1.3.7 |
| `sub` is unique and never reassigned within an issuer; `email` is not | OpenID Connect Core 1.0 §5.7 (claim stability) |
| `email_verified` is the upstream's assertion; nfltr.xyz copies Google's `verified_email` | Google OAuth 2.0 userinfo (verified_email), copied by nfltr.xyz's accounts service |
| an authorization code is bound to the device that started the request | RFC 7636 (PKCE), RFC 8252 §8.1 |
| the root verifies tokens against the pinned key, so a relay that swaps the IdP's keys forges nothing | RFC 7517 (JWK), RFC 7638 (thumbprint) |
| the IdP publishes its next signing key beside its current one before it signs with it, so a pin (every key the set holds) survives one rotation; a token under a key published after the pin is refused naming `nfltr org sso pin RULE` (the model does not track keys: a pin is one rule's fixed set; Go tests `TestSignInRuleKeyPin`, `TestSignInRulePinSurvivesRotation`, mutants `key-pin-ignored`, `pin-current-key-only`, `unpinned-no-repin`) | RFC 7517 §5 (a JWK Set holds several keys), OpenID Connect Core 1.0 §10.1.1 (rotation by publishing keys ahead) |
| the issuer's clock decides `exp` and an invite's 7 days | org/orgenrol (the issuer's `now`) |

## Code map

| model | code |
|---|---|
| SignRule, RevokeRule (the rule, its key pin) | `org/orgpki/signin.go` |
| Join, Reauth (the token, nonce, (issuer, sub) binding) | `org/orgpki/signin.go`, `org/orgpki/people.go` |
| RevokeMember | `org/orgpki/people.go` |
