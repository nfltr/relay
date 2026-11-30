---------------------------- MODULE GroupIssuer ----------------------------
(***************************************************************************)
(* One set of groups, the issuer's half (lane ONEGROUP-C1, 2026-11-27;     *)
(* nfltr docs/decisions/one-group-2026-11-25.md), with the issuer as the   *)
(* member log's sequencer, never its authority (lane RH3, 2026-11-30;      *)
(* nfltr docs/decisions/root-held-membership-2026-11-28.md section 3).     *)
(* A key's membership and groups are entries of the organisation's member  *)
(* log (spec/rootheld/MemberLog.tla), signed by the root, an admin or a    *)
(* one-shot key on the head they saw; the issuer appends an entry only on  *)
(* its head (compare-and-set) and signs no entry. Its leaf certificates,   *)
(* CRLs and statuses are freshness only: a leaf only for a key its log     *)
(* admits, in the log's groups; a CRL listing every leaf of a key the log  *)
(* removed or moved; a status that copies the log and is signed with that  *)
(* CRL. relay-server spec/GroupMirror.tla models the relay's mirror by     *)
(* these guarantees.                                                       *)
(*                                                                         *)
(* Abstracted: time and lifetimes (spec/enrol/Enrol.tla); one              *)
(* organisation; which signer may sign which entry (MemberLog.tla: here a  *)
(* signed entry is one some signer with the authority signed on the head  *)
(* it names); the put to the relay (GroupMirror.tla Deliver, Lose, Reput). *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    K,          \* machine keys
    G,          \* groups in the issuer's root-signed bound
    Out,        \* a group outside the bound (an entry may name it)
    MaxLog,     \* entries appended
    MaxCert,    \* leaves issued
    MaxCRL,     \* CRLs signed
    MaxStatus,  \* statuses signed
    Mutant      \* "none" or a bug put back (scripts/spec-onegroup.sh mutants)

VARIABLES
    signed,     \* entries a signer signed: [e |-> entry, prev |-> the head (log length) it signed on]
    log,        \* the issuer's log: the entries it appended, in order
    certs,      \* the leaves it issued: [k, gs, at (the log length then)]
    crls,       \* the CRLs signed: each the set of leaf indices it lists
    statuses,   \* the statuses signed: [num (its CRL), at (log length), upto (leaves then)]
    moveDue     \* an entry moved or removed a key since the last CRL

vars == <<signed, log, certs, crls, statuses, moveDue>>

GS == {{g} : g \in G} \cup {{Out}}
First == CHOOSE g \in G : TRUE
Ops == {"add", "move", "remove"}
Entries == [op : Ops, k : K, gs : GS]

\* The log's state after its first n entries.
Added(n, k) == \E i \in 1..n : log[i].op = "add" /\ log[i].k = k
Removed(n, k) == \E i \in 1..n : log[i].op = "remove" /\ log[i].k = k
Admits(n, k) == Added(n, k) /\ ~Removed(n, k)
GroupsAt(n, k) ==
    LET is == {i \in 1..n : log[i].k = k /\ log[i].op \in {"add", "move"}}
    IN IF is = {} THEN {} ELSE log[CHOOSE i \in is : \A j \in is : j <= i].gs
\* A valid entry on the head n (orglog: an add of a new key; a move or a
\* removal of a key the log admits; a removed key never comes back).
ValidAt(n, e) ==
    CASE e.op = "add" -> ~Added(n, e.k)
      [] e.op = "move" -> Admits(n, e.k) /\ e.gs # GroupsAt(n, e.k)
      [] OTHER -> Admits(n, e.k) /\ e.gs = {First}

TypeOK ==
    /\ signed \subseteq [e : Entries, prev : 0..MaxLog]
    /\ Len(log) <= MaxLog /\ \A i \in 1..Len(log) : log[i] \in Entries
    /\ Len(certs) <= MaxCert
    /\ moveDue \in BOOLEAN

Init ==
    /\ signed = {}
    /\ log = <<>>
    /\ certs = <<>>
    /\ crls = <<{}>>
    /\ statuses = <<>>
    /\ moveDue = FALSE

\* A signer with the authority (the root, an admin, a join's or redeem's
\* one-shot key: orglog) signs an entry valid on the head it holds, the
\* issuer's now; two may sign on one head (the second is stale once the
\* first is appended: refused, it re-signs on the new head).
SignEntry(e) ==
    /\ Len(log) < MaxLog
    /\ ValidAt(Len(log), e)
    /\ [e |-> e, prev |-> Len(log)] \notin signed
    /\ Cardinality({s \in signed : s.prev = Len(log)}) < 2
    /\ signed' = signed \cup {[e |-> e, prev |-> Len(log)]}
    /\ UNCHANGED <<log, certs, crls, statuses, moveDue>>

\* Issuer.AppendLog (orglog.Log.Append): the compare-and-set. An entry is
\* appended only on the head it was signed on; a stale one is refused with
\* the newer entries (the signer re-signs). Mutants: append-stale (an
\* entry appended on another head than it was signed on: the issuer
\* reorders it, as after a removal), issuer-signs-entry (an entry no
\* signer signed: the issuer as the authority).
AppendEntry(e) ==
    /\ Len(log) < MaxLog
    /\ \/ [e |-> e, prev |-> Len(log)] \in signed
       \/ Mutant = "append-stale" /\ \E s \in signed : s.e = e /\ s.prev < Len(log)
       \/ Mutant = "issuer-signs-entry"
    /\ ValidAt(Len(log), e) \/ Mutant = "issuer-signs-entry"
    /\ log' = Append(log, e)
    /\ moveDue' = (moveDue \/ e.op \in {"move", "remove"})
    /\ UNCHANGED <<signed, certs, crls, statuses>>

\* Issuer.Enrol (a join's or redeem's key, after its entry), Issuer.Renew
\* (the keeper's): a leaf for key k in the log's groups now. Mutants:
\* leaf-unlogged-key (a key no entry added), leaf-removed-key (a key the
\* log removed), renew-old-groups (its last leaf's groups),
\* leaf-outside-bound (groups outside the issuer's bound).
Issue(k) ==
    LET n == Len(log)
        last == {i \in 1..Len(certs) : certs[i].k = k}
        gs == IF Mutant = "renew-old-groups" /\ last # {}
              THEN certs[CHOOSE i \in last : \A j \in last : j <= i].gs
              ELSE GroupsAt(n, k)
    IN
    /\ Len(certs) < MaxCert
    /\ \/ Admits(n, k)
       \/ Mutant = "leaf-unlogged-key"
       \/ Mutant = "leaf-removed-key" /\ Added(n, k)
    /\ gs \subseteq G \/ Mutant = "leaf-outside-bound"
    /\ certs' = Append(certs, [k |-> k, gs |-> gs, at |-> n])
    /\ UNCHANGED <<signed, log, crls, statuses, moveDue>>

\* A leaf the log no longer backs: its key removed or in other groups now.
Stale(i) == ~Admits(Len(log), certs[i].k) \/ certs[i].gs # GroupsAt(Len(log), certs[i].k)

\* Issuer.CRL: every leaf the log no longer backs. Mutants
\* move-keeps-old-cert (a moved key's leaves left out), removal-not-listed
\* (a removed key's leaves left out).
CRL ==
    /\ Len(crls) < MaxCRL
    /\ crls' = Append(crls, {i \in 1..Len(certs) :
                  /\ Stale(i)
                  /\ ~(Mutant = "move-keeps-old-cert" /\ Admits(Len(log), certs[i].k))
                  /\ ~(Mutant = "removal-not-listed" /\ ~Admits(Len(log), certs[i].k))})
    /\ moveDue' = FALSE
    /\ UNCHANGED <<signed, log, certs, statuses>>

\* Issuer.SignedStatus: a copy of the log signed with the last CRL, refused
\* while a move or a removal waits for one (ErrCRLDue). Mutant
\* status-before-crl.
Sign ==
    /\ Len(statuses) < MaxStatus
    /\ ~moveDue \/ Mutant = "status-before-crl"
    /\ statuses' = Append(statuses, [num |-> Len(crls), at |-> Len(log), upto |-> Len(certs)])
    /\ UNCHANGED <<signed, log, certs, crls, moveDue>>

Next ==
    \/ \E e \in Entries : SignEntry(e) \/ AppendEntry(e)
    \/ \E k \in K : Issue(k)
    \/ CRL \/ Sign

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Every entry of the log is one a signer signed on exactly the head it
\* follows: the issuer orders, never authors or reorders.
LogOnlySigned == \A i \in 1..Len(log) : [e |-> log[i], prev |-> i - 1] \in signed

\* A leaf only for a key the log admitted when it was issued, in the
\* log's groups then (the issuer admits nothing the log does not).
LeafLogged == \A i \in 1..Len(certs) :
    Admits(certs[i].at, certs[i].k) /\ certs[i].gs = GroupsAt(certs[i].at, certs[i].k)

\* Every leaf's groups are within the issuer's bound.
InBound == \A i \in 1..Len(certs) : certs[i].gs \subseteq G

\* Every status is signed with a CRL listing every leaf issued by then
\* that the log at the status no longer backs (a removed or moved key's).
StatusWithItsCRL == \A v \in 1..Len(statuses) : \A i \in 1..statuses[v].upto :
    LET n == statuses[v].at IN
    (~Admits(n, certs[i].k) \/ certs[i].gs # GroupsAt(n, certs[i].k)) => i \in crls[statuses[v].num]

-----------------------------------------------------------------------------
\* Witnesses (each must be violated: the configuration reaches it).
W_Moved == ~(\E i \in 1..Len(certs) : certs[i].gs # {First})
W_Removed == ~(\E v \in 1..Len(statuses) : \E i \in 1..statuses[v].upto : i \in crls[statuses[v].num] /\ ~Admits(statuses[v].at, certs[i].k))
W_StaleRefused == ~(\E s \in signed : s.prev < Len(log) /\ ~\E i \in 1..Len(log) : log[i] = s.e /\ i = s.prev + 1)
=============================================================================
