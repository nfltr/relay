---------------------------- MODULE OrgIdP ----------------------------
\* Copyright 2026 nfltr
\* SPDX-License-Identifier: Apache-2.0
\* An organisation's default sign-in rule: the root signs one rule naming an
\* IdP (issuer, client id, key pin); the IdP vouches only for sub, email,
\* email_verified (its upstream's, passed through) and the nonce. A join
\* needs an open, unexpired invite, a verified email equal to the invite's,
\* the nonce naming the joining key, and a live rule. Membership binds to
\* (rule, sub), never to the email: a sign-in again on a member's device is
\* admitted only for that sub. Revoking the rule or the member ends every
\* later admission. See README.md.
EXTENDS Naturals, FiniteSets

CONSTANTS
    Subs,       \* accounts at the IdP (an upstream provider's account each)
    Emails,     \* addresses
    Keys,       \* device keys
    Rules,      \* rule ids the root may sign
    Invites,    \* invite ids
    Attacker,   \* a sub that may claim any address and use any token it sees
    InitOwner,  \* [Emails -> Subs]: who owns each address at the start
    InitHolder, \* [Keys -> Subs]: who holds each device key at the start
    Life,       \* an invite's life in ticks (7 days)
    MaxTime,
    MaxMoves,   \* email reuses plus device handovers
    Mutant

VARIABLES now, rules, inv, claim, owner, holder, members, log, moves
vars == <<now, rules, inv, claim, owner, holder, members, log, moves>>

None == "none"
\* A token the IdP of rule r mints for sub s with nonce n: its email is the
\* account's claimed address, verified only when the upstream says s owns it.
Verified(s) == owner[claim[s]] = s
\* The nonces a sub's client asks for: an honest client its own keys; the
\* attacker any (and every token is seen by the attacker: the relay carries it).
Nonces(s) == IF s = Attacker THEN Keys ELSE {k \in Keys : holder[k] = s}
\* A request with key k comes from its holder, with its own token, or, the
\* attacker's, with any token it saw.
Sends(k, s) == holder[k] = s \/ holder[k] = Attacker

TypeOK ==
    /\ now \in 0..MaxTime
    /\ rules \in [Rules -> {None, "live", "revoked"}]
    /\ inv \in [Invites -> [st: {None, "open", "used"}, email: Emails, rule: Rules, made: 0..MaxTime]]
    /\ claim \in [Subs -> Emails]
    /\ owner \in [Emails -> Subs]
    /\ holder \in [Keys -> Subs]
    /\ members \subseteq [rule: Rules, sub: Subs, email: Emails, key: Keys, live: BOOLEAN]
    /\ moves \in 0..MaxMoves

Init ==
    /\ now = 0
    /\ rules = [r \in Rules |-> None]
    /\ inv = [i \in Invites |-> [st |-> None, email |-> CHOOSE e \in Emails : TRUE, rule |-> CHOOSE r \in Rules : TRUE, made |-> 0]]
    /\ claim = [s \in Subs |-> CHOOSE e \in Emails : InitOwner[e] = s]
    /\ owner = InitOwner
    /\ holder = InitHolder
    /\ members = {}
    /\ log = {}
    /\ moves = 0

Tick == /\ now < MaxTime /\ now' = now + 1
        /\ UNCHANGED <<rules, inv, claim, owner, holder, members, log, moves>>

\* The root signs a rule (at first login: the default rule), or revokes one.
SignRule(r) == /\ rules[r] = None /\ rules' = [rules EXCEPT ![r] = "live"]
               /\ UNCHANGED <<now, inv, claim, owner, holder, members, log, moves>>
RevokeRule(r) == /\ rules[r] = "live" /\ rules' = [rules EXCEPT ![r] = "revoked"]
                 /\ UNCHANGED <<now, inv, claim, owner, holder, members, log, moves>>

\* The root invites an address under a live rule.
Invite(i, e, r) ==
    /\ inv[i].st = None /\ rules[r] = "live"
    /\ inv' = [inv EXCEPT ![i] = [st |-> "open", email |-> e, rule |-> r, made |-> now]]
    /\ UNCHANGED <<now, rules, claim, owner, holder, members, log, moves>>

\* The root removes a member (offboard, lost laptop).
RevokeMember(m) ==
    /\ m \in members /\ m.live
    /\ members' = (members \ {m}) \cup {[m EXCEPT !.live = FALSE]}
    /\ UNCHANGED <<now, rules, inv, claim, owner, holder, log, moves>>

\* The world: an account claims any address (unverified unless it owns it);
\* an address is given to another account (email reuse, or a second
\* provider linked to the same address); a device passes to another person.
Claim(s, e) == /\ claim' = [claim EXCEPT ![s] = e]
               /\ UNCHANGED <<now, rules, inv, owner, holder, members, log, moves>>
Reuse(e, s) == /\ moves < MaxMoves /\ owner[e] # s
               /\ owner' = [owner EXCEPT ![e] = s] /\ moves' = moves + 1
               /\ UNCHANGED <<now, rules, inv, claim, holder, members, log>>
Handover(k, s) == /\ moves < MaxMoves /\ holder[k] # s
                  /\ holder' = [holder EXCEPT ![k] = s] /\ moves' = moves + 1
                  /\ UNCHANGED <<now, rules, inv, claim, owner, members, log>>

KeyFree(k) == ~\E m \in members : m.key = k

\* Join: the holder of key k submits invite i (invites are forwarded, so
\* anyone may hold one) with a token of sub s for nonce n.
Join(i, s, n, k) ==
    LET e == inv[i].email
        r == inv[i].rule IN
    /\ n \in Nonces(s) /\ Sends(k, s)
    /\ inv[i].st = "open" \/ (Mutant = "invite-reused" /\ inv[i].st = "used")
    /\ now < inv[i].made + Life \/ Mutant = "invite-expired"
    /\ rules[r] = "live" \/ (Mutant = "revoked-rule-admits" /\ rules[r] = "revoked")
    /\ Verified(s) \/ Mutant = "unverified-email"
    /\ claim[s] = e
    /\ n = k \/ Mutant = "nonce-unbound"
    /\ KeyFree(k)
    /\ inv' = [inv EXCEPT ![i].st = "used"]
    /\ members' = members \cup {[rule |-> r, sub |-> s, email |-> e, key |-> k, live |-> TRUE]}
    /\ log' = log \cup {[act |-> "join", rule |-> r, sub |-> s, by |-> s, holder |-> holder[k],
                         ruleLive |-> rules[r] = "live",
                         inviteOk |-> inv[i].st = "open" /\ now < inv[i].made + Life,
                         emailOk |-> owner[e] = s,
                         memberLive |-> TRUE, t |-> now]}
    /\ UNCHANGED <<now, rules, claim, owner, holder, moves>>

\* A sign-in again on a member's device (the key renews by a sign-in): the
\* member is the one bound to (rule, sub); mutant email-binding takes any
\* account with the member's verified address.
Reauth(m, s, n) ==
    /\ m \in members
    /\ n \in Nonces(s) /\ Sends(m.key, s)
    /\ m.live \/ Mutant = "revoked-member-admits"
    /\ rules[m.rule] = "live" \/ (Mutant = "revoked-rule-admits" /\ rules[m.rule] = "revoked")
    /\ Verified(s) \/ Mutant = "unverified-email"
    /\ IF Mutant = "email-binding" THEN claim[s] = m.email ELSE m.sub = s
    /\ n = m.key \/ Mutant = "nonce-unbound"
    /\ log' = log \cup {[act |-> "reauth", rule |-> m.rule, sub |-> m.sub, by |-> s, holder |-> holder[m.key],
                         ruleLive |-> rules[m.rule] = "live", inviteOk |-> TRUE,
                         emailOk |-> owner[m.email] = m.sub, memberLive |-> m.live, t |-> now]}
    /\ UNCHANGED <<now, rules, inv, claim, owner, holder, members, moves>>

Next ==
    \/ Tick
    \/ \E r \in Rules : SignRule(r) \/ RevokeRule(r)
    \/ \E i \in Invites, e \in Emails, r \in Rules : Invite(i, e, r)
    \/ \E m \in members : RevokeMember(m)
    \/ \E s \in Subs, e \in Emails : Claim(s, e) \/ Reuse(e, s)
    \/ \E k \in Keys, s \in Subs : Handover(k, s)
    \/ \E i \in Invites, s \in Subs, n \in Keys, k \in Keys : Join(i, s, n, k)
    \/ \E m \in members, s \in Subs, n \in Keys : Reauth(m, s, n)

\* Model values for the checked configurations.
MCOwner == [e \in Emails |-> IF e = "ea" THEN "ana" ELSE "mal"]
MCHolder == [k \in Keys |-> IF k = "ka" THEN "ana" ELSE "mal"]

Spec == Init /\ [][Next]_vars

\* ---- Invariants (each admission's facts are the world's, not the checks') ----
\* Every admission is under a rule the root signed and has not revoked.
RuleLive == \A a \in log : a.ruleLive
\* Every join redeemed an open invite within its life, once.
InviteValid == \A a \in log : a.inviteOk
\* The admitted sub owned the invited address (verified upstream) when it joined.
EmailOwned == \A a \in log : a.act = "join" => a.emailOk
\* The device key's holder is the member's sub: no token, address or device
\* handed to someone else admits them as the member.
HolderIsMember == \A a \in log : a.holder = a.sub
\* The IdP account that signed in is the member's: membership binds to
\* (rule, sub), so an address reused or a second provider linked to it
\* inherits nothing.
SignerIsMember == \A a \in log : a.by = a.sub
\* A revoked member is never admitted again.
MemberLive == \A a \in log : a.memberLive

\* ---- Witnesses (each must be violated: the state is reachable) ----
WitnessJoined == ~\E a \in log : a.act = "join"
WitnessReauth == ~\E a \in log : a.act = "reauth"
WitnessRuleRevokedAfterJoin == ~(\E a \in log : a.act = "join") \/ ~\E r \in Rules : rules[r] = "revoked"
WitnessReplacedRule == ~\E a \in log : a.act = "join" /\ \E r \in Rules : rules[r] = "revoked" /\ r # a.rule
WitnessEmailReused == ~\E m \in members : owner[m.email] # m.sub
WitnessHandedOver == ~\E m \in members : holder[m.key] # m.sub
WitnessMemberRevoked == ~\E m \in members : ~m.live
=============================================================================
