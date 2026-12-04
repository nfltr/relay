------------------------- MODULE TraceCrossGrant -------------------------
(* Trace check (spec/crossgrant/README.md "Traces"): the *)
(* serving machine's cross-organisation admission checks (client/orgid     *)
(* crossgrant.go CheckCrossGrant) that the tests write with -tags          *)
(* enroltrace (XGTRACE=<dir>), one JSON line each:                         *)
(*   open  grant req of organisation o for vendor organisation vorg, who,  *)
(*         svc, signed at, start nb, end until by by (the root, or a       *)
(*         person; ap: the approvers the customer's log names for svc);    *)
(*         the client's key, which the log of korg admits as person with   *)
(*         groups, opening one of svcs at t; the customer's CRL (next      *)
(*         cnext, listing the grant: crev), the vendor's CRL (vnext,       *)
(*         listing the key: vrev) and checkpoint (fresh until vcp): ok,    *)
(*         and the session's end u (CrossGrant.tla Open; Tick's timer);    *)
(*         a direct grant's (direct) also whether its key is the session's *)
(*         (dkey), its window within the root's cap (dcap) and a revoke of *)
(*         it by the root or its approver is held (drev).                  *)
(* Times are Unix seconds. Each admission must be one CrossGrant.tla's     *)
(* Open allows on those facts; a wrong one is reported by the property of  *)
(* the model mutant that names it, any other by Conforms. TraceDone is     *)
(* violated when every line was read: accepted.                            *)
EXTENDS Integers, Sequences, TLC, Json

CONSTANT TraceFile

Log == ndJsonDeserialize(TraceFile)

MaxLife == 7 * 24 * 3600 \* CrossGrant.tla MaxLife: orgid.MaxCrossGrantLife

VARIABLES l, bad

vars == <<l, bad>>

Init == l = 1 /\ bad = {}

E == Log[l]
Set(sq) == {sq[i] : i \in DOMAIN sq}

\* A direct grant's line (CrossGrant.tla with a key): the key it names is
\* the session's (dkey), its window within the root's cap (dcap), and no
\* revoke of it by the root or its approver held (drev).
DirectBad ==
    (IF E.dkey THEN {} ELSE {"direct-any-key"})
    \cup (IF E.dcap THEN {} ELSE {"direct-no-cap"})
    \cup (IF ~E.drev THEN {} ELSE {"direct-revoke-ignored"})

OpenBad ==
    IF ~E.ok THEN {}
    ELSE (IF E.by = "root" \/ E.by \in Set(E.ap) THEN {} ELSE {"approver-any-service"})
         \cup (IF E.vorg = E.korg THEN {} ELSE {"vorg-unpinned"})
         \cup (IF E.who = "person:" \o E.person \/ \E g \in Set(E.groups) : E.who = "group:" \o g THEN {} ELSE {"who-unchecked"})
         \cup (IF E.svc \in Set(E.svcs) THEN {} ELSE {"any-service"})
         \cup (IF E.nb <= E.t THEN {} ELSE {"no-start-check"})
         \cup (IF E.t < E.until THEN {} ELSE {"no-end-check"})
         \cup (IF E.at <= E.nb /\ E.until - E.at <= MaxLife THEN {} ELSE {"no-life-cap"})
         \cup (IF ~E.crev /\ E.t < E.cnext THEN {} ELSE {"stale-ccrl"})
         \cup (IF ~E.vrev THEN {} ELSE {"vremove-ignored"})
         \cup (IF E.t < E.vnext THEN {} ELSE {"vcrl-no-lapse"})
         \cup (IF E.t < E.vcp THEN {} ELSE {"vcp-no-lapse"})
         \cup (IF E.u <= E.until /\ E.u <= E.cnext /\ E.u <= E.vnext /\ E.u <= E.vcp THEN {} ELSE {"expiry-refuses-only"})
         \cup (IF "direct" \in DOMAIN E /\ E.direct THEN DirectBad ELSE {})

Next ==
    /\ l <= Len(Log) /\ l' = l + 1
    /\ bad' = bad \cup {<<b, l>> : b \in IF E.ev = "open" THEN OpenBad ELSE {"diverged"}}

None(names) == \A b \in bad : b[1] \notin names
Conforms == None({"diverged"})
CustomerOnly == None({"approver-any-service"})
NamedOnly == None({"vorg-unpinned", "who-unchecked", "any-service"})
InWindow == None({"no-start-check", "no-end-check"})
CRevokeBound == None({"no-life-cap"})
CRevokeCrlBound == None({"stale-ccrl"})
VRemoveBound == None({"vremove-ignored", "vcp-no-lapse"})
VRemoveCrlBound == None({"vcrl-no-lapse"})
HeldCuts == None({"expiry-refuses-only", "direct-revoke-ignored"})
DirectKeyOnly == None({"direct-any-key"})
CapOnly == None({"direct-no-cap"})
TraceDone == l <= Len(Log)
=============================================================================
