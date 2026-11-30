--------------------------- MODULE TraceMemberLog ---------------------------
(* Trace validation of MemberLog.tla's verifier rule against client/orglog   *)
(* (lane RH1; -tags relaytrace, client/orglog trace_on.go,                   *)
(* scripts/spec-rootheld.sh traces). Each line is one log's whole view    *)
(* after a step: every entry held (seen, as <<prefix, item>>; genesis is  *)
(* the empty prefix; an ancestor not held a "gap" item), the same entries *)
(* by entry id (order: the fork choice's tie-break, which MemberLog's     *)
(* Rank stands for), the chosen chain (copy) and the keys admitted. A     *)
(* line is accepted when it is one of the spec's steps: a merge is a      *)
(* Deliver (the held set grows) and an append an Append1 on the chain's   *)
(* head (the item authorised there, the chain one longer), genesis the   *)
(* empty chain (Init); in each the                                         *)
(* chain is MemberLog's ChainFrom of the held set, the root's and the     *)
(* recovery key's items first, then the lower id, and the admitted keys   *)
(* are its additions less every valid removal held (MemberLog's Valid,    *)
(* Authorised, NotRevoked, AddsIn). An op the spec does not model is      *)
(* rejected. Accepted when TLC reaches the trace's end: TraceUnfinished   *)
(* violated.                                                              *)
EXTENDS MemberLog, Json, TLC

CONSTANTS TraceFile

Log == ndJsonDeserialize(TraceFile)

VARIABLE l
traceVars == <<vars, l>>

E == Log[l]
Held(x) == {Entry(e.log, e.it) : e \in Range(x.seen)}
Order(x) == [i \in DOMAIN x.order |-> Entry(x.order[i].log, x.order[i].it)]
Pos(x, e) == CHOOSE i \in DOMAIN x.order : Order(x)[i] = e

\* MemberLog's ChainFrom with the run's own tie-break: the root's and the
\* recovery key's items first, then the lower entry id.
TBest(x, C) == CHOOSE e \in C : \A f \in C :
    LET re == e.it.by \in Roots \cup {Rec}
        rf == f.it.by \in Roots \cup {Rec}
    IN (re /\ ~rf) \/ (re = rf /\ Pos(x, e) <= Pos(x, f))
RECURSIVE TChain(_, _, _)
TChain(x, S, p) ==
    LET C == {e \in S : e.log = p /\ Authorised(p, e.it) /\ NotRevoked(S, e)}
    IN IF C = {} THEN p ELSE TChain(x, S, Append(p, TBest(x, C).it))
TRemoved(S, k) == \E e \in S : e.it.op = "rm" /\ e.it.subj = k /\ Valid(S, e)
TAdmit(S, c) == {k \in AddsIn(c) : ~TRemoved(S, k)}

Modelled(x) == \A e \in Range(x.seen) :
    \A it \in Range(e.log) \cup {e.it} : it.op \in {"add", "rm", "use", "dlg", "undlg", "inv", "rot", "gap"}

\* The view after the step: the spec's chain and admission of what is held.
Conforms(x) ==
    /\ Modelled(x)
    /\ x.copy = TChain(x, Held(x), <<>>)
    /\ Range(x.admit) = TAdmit(Held(x), x.copy)

VARIABLES held, chain
Step ==
    /\ Conforms(E)
    /\ held \subseteq Held(E)
    /\ CASE E.ev = "genesis" -> held = {} /\ E.copy = <<>>
         [] E.ev = "merge" -> Held(E) # held
         [] E.ev = "append" ->
              LET i == E.copy[Len(E.copy)] IN
              /\ Len(E.copy) = Len(chain) + 1
              /\ Take(E.copy, Len(chain)) = chain
              /\ Authorised(chain, i)
         [] OTHER -> Print(<<"unknown event", E.ev>>, FALSE)
    /\ held' = Held(E)
    /\ chain' = E.copy

TraceInit == Init /\ l = 1 /\ held = {} /\ chain = <<>>
TraceNext == l <= Len(Log) /\ Step /\ l' = l + 1 /\ UNCHANGED vars

\* Violated once every line was taken.
TraceUnfinished == l <= Len(Log)
=============================================================================
