---------------------------- MODULE Grant ----------------------------
\* Time-limited, approved access to one service (spec/grant/README.md;
\* nfltr docs/decisions/service-access-2026-11-25.md). Built in lane SA4;
\* the issuer as the member log's sequencer, never its authority, in lane
\* RH3 (nfltr docs/decisions/root-held-membership-2026-11-28.md, section 3:
\* "grant issuance: gone"; README "Code map").
\*
\* A principal (a person's device or a machine) asks for a service for a
\* duration; an approver signs that request with its own machine key (the
\* approval names the request, who, the service and until). The serving
\* agent admits a session only on such an approval by one of the
\* service's approvers in its own copy of the member log (the root's
\* `approvers` entry) or by one who approves any service (an admin the
\* root delegated, the owner's own machine among them: lane ADMINANY2), not the requester, for the approval's principal and
\* service, before its until, while the request is not on the issuer's
\* revocation list and that list is fresh (younger than CrlLife: RFC 5280
\* nextUpdate). The issuer signs nothing that admits: it carries the
\* approval and lists a revoked or denied request (deny only). The agent's
\* timer ends a session at until; a newer list naming the request ends it
\* on arrival; a list grown stale ends every grant session (fail closed for
\* elevated access only).
\*
\* The attacker owns the relay and the issuer's host: it replays any
\* approval, any number of times, withholds or delays every revocation
\* list, offers the agent any approval for any principal, and signs
\* anything with the issuer's key. Signatures are not modelled here (who
\* can forge or widen what is spec/proverif/rootheld.pv); an approval's
\* fields are what its approver signed.
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    P,          \* principals (persons' devices, machines)
    S,          \* services
    Approvers,  \* Approvers[s]: who may approve access to s (the log's approvers entry)
    AnyApprovers, \* who may approve access to any service: the root's delegated admins (the owner's own machine is one)
    Durs,       \* durations a request may ask for
    MaxReq,     \* requests (state bound)
    MaxGrants,  \* approvals signed, the issuer's included (state bound)
    MaxPub,     \* revocation lists published (state bound)
    MaxTime,    \* clock bound
    CrlLife,    \* a revocation list's life at the agent
    Mutant

Issuer == "issuer"

VARIABLES
    now,
    reqs,       \* reqs[i]: [p, s, d] or None
    approvals,  \* approvals signed: [id, by, p, s, until] (the relay replays any)
    rev,        \* rev[i]: when request i was revoked or denied at the issuer, or -1
    pubs,       \* <<[at, rev]>>: the issuer's revocation lists, in order
    acrl,       \* the index of the list the agent holds
    sess,       \* open sessions [p, s, a (the approval)]
    opened      \* history: approvals a session was opened with

vars == <<now, reqs, approvals, rev, pubs, acrl, sess, opened>>

None == [p |-> "none", s |-> "none", d |-> 0]
Approval == [id : 1..MaxReq, by : P \cup {Issuer}, p : P, s : S, until : 0..MaxTime]

\* Who the agent takes an approval of s from.
MayApprove(s) == Approvers[s] \cup AnyApprovers

TypeOK ==
    /\ now \in 0..MaxTime
    /\ \A i \in 1..MaxReq : reqs[i] = None \/ reqs[i] \in [p : P, s : S, d : Durs]
    /\ approvals \subseteq Approval
    /\ rev \in [1..MaxReq -> -1..MaxTime]
    /\ acrl \in 1..Len(pubs)
    /\ \A x \in sess : x.p \in P /\ x.s \in S /\ x.a \in Approval

Init ==
    /\ now = 0
    /\ reqs = [i \in 1..MaxReq |-> None]
    /\ approvals = {}
    /\ rev = [i \in 1..MaxReq |-> -1]
    /\ pubs = << [at |-> 0, rev |-> {}] >>
    /\ acrl = 1
    /\ sess = {}
    /\ opened = {}

Revoked == {i \in 1..MaxReq : rev[i] # -1}

\* A principal asks for a service.
Request(p, s, d) ==
    \E i \in 1..MaxReq :
        /\ reqs[i] = None
        /\ \A j \in 1..(i - 1) : reqs[j] # None
        /\ reqs' = [reqs EXCEPT ![i] = [p |-> p, s |-> s, d |-> d]]
        /\ UNCHANGED <<now, approvals, rev, pubs, acrl, sess, opened>>

\* Anyone signs any request (the attacker's own key included): the agent
\* judges the authority against its log. The approval names until, now
\* plus the request's duration (nfltr access approve: orgpki GrantAct).
Approve(a, i) ==
    /\ reqs[i] # None
    /\ now + reqs[i].d <= MaxTime
    /\ Cardinality(approvals) < MaxGrants
    /\ ~\E x \in approvals : x.id = i /\ x.by = a
    /\ approvals' = approvals \cup {[id |-> i, by |-> a, p |-> reqs[i].p, s |-> reqs[i].s, until |-> now + reqs[i].d]}
    /\ UNCHANGED <<now, reqs, rev, pubs, acrl, sess, opened>>

\* The issuer's key signs a grant of its own for any request (a hosted
\* issuer taken over): the agent must take nothing of it but a denial.
IssuerSigns(i, d) ==
    /\ reqs[i] # None
    /\ now + d <= MaxTime
    /\ Cardinality(approvals) < MaxGrants
    /\ ~\E x \in approvals : x.id = i /\ x.by = Issuer
    /\ approvals' = approvals \cup {[id |-> i, by |-> Issuer, p |-> reqs[i].p, s |-> reqs[i].s, until |-> now + d]}
    /\ UNCHANGED <<now, reqs, rev, pubs, acrl, sess, opened>>

\* An approver denies, or an approver, an admin or the owner revokes, request i at
\* the issuer: the request on its revocation list (deny only).
Revoke(i) ==
    /\ reqs[i] # None /\ rev[i] = -1
    /\ rev' = [rev EXCEPT ![i] = now]
    /\ UNCHANGED <<now, reqs, approvals, pubs, acrl, sess, opened>>

\* The issuer publishes its revocation list (the CRL it already signs).
Publish ==
    /\ Len(pubs) < MaxPub
    /\ pubs[Len(pubs)].rev # Revoked \/ pubs[Len(pubs)].at < now
    /\ pubs' = Append(pubs, [at |-> now, rev |-> Revoked])
    /\ UNCHANGED <<now, reqs, approvals, rev, acrl, sess, opened>>

\* The relay hands the agent a newer list, or never does.
Deliver(i) ==
    /\ i > acrl
    /\ acrl' = i
    /\ sess' = IF Mutant = "revoke-refuses-only" THEN sess
               ELSE {x \in sess : x.a.id \notin pubs[i].rev}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, opened>>

Fresh(t) == t < pubs[acrl].at + CrlLife \/ Mutant = "stale-list-admits"

\* A client presents approval a (any the relay carried) for p and s; the
\* agent checks it against its log (client/orgid grant.go).
Open(p, s, a) ==
    /\ a.by \in MayApprove(s) \/ Mutant = "agent-any-approver"
                             \/ (Mutant = "issuer-grants" /\ a.by = Issuer)
    /\ a.by # p \/ Mutant = "self-approve"
    /\ a.p = p \/ Mutant = "agent-any-principal"
    /\ a.s = s \/ Mutant = "agent-any-service"
    /\ now < a.until \/ Mutant = "agent-no-expiry-check"
    /\ a.id \notin pubs[acrl].rev \/ Mutant = "agent-no-rev-check"
    /\ Fresh(now)
    /\ [p |-> p, s |-> s, a |-> a] \notin sess
    /\ sess' = sess \cup {[p |-> p, s |-> s, a |-> a]}
    /\ opened' = opened \cup {a}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl>>

Close(x) ==
    /\ sess' = sess \ {x}
    /\ UNCHANGED <<now, reqs, approvals, rev, pubs, acrl, opened>>

\* Time passes; the agent's timers end what expired by its clock.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ sess' = {x \in sess :
                  /\ (now' < x.a.until \/ Mutant = "expiry-refuses-only")
                  /\ (Fresh(now') \/ Mutant = "stale-list-keeps")}
    /\ UNCHANGED <<reqs, approvals, rev, pubs, acrl, opened>>

Next ==
    \/ \E p \in P, s \in S, d \in Durs : Request(p, s, d)
    \/ \E a \in P, i \in 1..MaxReq : Approve(a, i)
    \/ \E i \in 1..MaxReq, d \in Durs : IssuerSigns(i, d)
    \/ \E i \in 1..MaxReq : Revoke(i)
    \/ Publish
    \/ \E i \in 1..Len(pubs) : Deliver(i)
    \/ \E p \in P, s \in S, a \in approvals : Open(p, s, a)
    \/ \E x \in sess : Close(x)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Fair: time passes (an honest relay; the safety properties assume none
\* of this).
LiveSpec == Spec /\ WF_vars(Tick)

---------------------------------------------------------------------------
\* Every open session is its approval's principal and service.
GrantedOnly == \A x \in sess : x.a.p = x.p /\ x.a.s = x.s

\* Every session stands on an approval one of the service's approvers in
\* the log signed, not the requester: the issuer admits no one.
ApprovedOnly == \A x \in sess : x.a.by \in MayApprove(x.s) /\ x.a.by # x.p

\* No session outlives its approval's until.
ExpiryBound == \A x \in sess : now < x.a.until

\* A revoked or denied request's sessions end within CrlLife of the
\* revoke, whatever the relay withholds.
RevokeBound == \A x \in sess : rev[x.a.id] # -1 => now < rev[x.a.id] + CrlLife

\* Every grant session ends (the agent's timer, not the client).
SessionsEnd == <>[](sess = {})

\* Witnesses: each must be violated (the state is reachable).
WitnessOpened == opened = {}
WitnessExpiredClosed == ~\E a \in opened : now >= a.until /\ rev[a.id] = -1
WitnessRevokedClosed == ~\E a \in opened : rev[a.id] # -1 /\ a.id \in pubs[acrl].rev
WitnessStaleClosed == ~\E a \in opened : rev[a.id] = -1 /\ now < a.until /\ ~Fresh(now)
WitnessIssuerSigned == ~\E a \in approvals : a.by = Issuer
WitnessAnyApproverOpened == ~\E a \in opened : a.by \notin Approvers[a.s]

\* The model's approvers: alice approves s1; s2 names alice and bob, so a
\* requester there is an approver too (self-approve has a target); carol
\* (an admin) approves any.
MCApprovers == [s \in S |-> IF s = "s1" THEN {"alice"} ELSE {"alice", "bob"}]
=============================================================================
