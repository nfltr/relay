---------------------------- MODULE TraceBirthday ----------------------------
(* Trace validation of Birthday.tla (spec/README.md "Birthday traces"): one
   spray's steps in a real run (-tags relaytrace, client/agent
   trace_birthday_on.go; both ends in one test process, one file per
   exchange) must be a behaviour of Birthday. Start carries the hard
   side's auxiliary ports, Spray the probe's port, whether it went to the
   offered address (peer) and the easy side's bounds (n, rate); Arrive is
   a probe the hard side read: the Spray that sent it delivered it (the
   arrival is part of Spray in the model). The constants come from the
   trace: K its Start's ports, N and Rate its Spray lines', Bound its
   Ticks (one more with a Win), Ports every port it names. Accepted when TLC reaches the
   trace's end: TraceNotDone is then violated (scripts/spec.sh ptraces). *)
EXTENDS Json, Birthday, TLC, Sequences

CONSTANTS TraceFile

Log == ndJsonDeserialize(TraceFile)

ToSet(s) == {s[i] : i \in DOMAIN s}
Lines(ev) == {i \in DOMAIN Log : Log[i].ev = ev}
TraceK == LET s == Lines("Start") IN IF s = {} THEN 0 ELSE Len(Log[CHOOSE i \in s : TRUE].ports)
TraceN == LET s == Lines("Spray") IN IF s = {} THEN 0 ELSE Log[CHOOSE i \in s : TRUE].n
TraceRate == LET s == Lines("Spray") IN IF s = {} THEN 0 ELSE Log[CHOOSE i \in s : TRUE].rate
\* The ticks; one more when a dial won (it may win before the last tick:
\* only a return without a win waits for the bound).
TraceBound == Cardinality(Lines("Tick")) + (IF Lines("Win") = {} THEN 0 ELSE 1)
TracePorts == UNION {IF Log[i].ev = "Start" THEN ToSet(Log[i].ports)
                     ELSE IF "p" \in DOMAIN Log[i] THEN {Log[i].p} ELSE {} : i \in DOMAIN Log}

VARIABLE l
E == Log[l]

Step ==
    CASE E.ev = "Start" -> StartWith(ToSet(E.ports))
      [] E.ev = "Spray" -> /\ E.n = N /\ E.rate = Rate
                           /\ Spray(IF E.peer THEN "peer" ELSE "third", E.p)
      [] E.ev = "Tick" -> Tick
      [] E.ev = "Arrive" -> E.p \in arrived /\ UNCHANGED vars
      [] E.ev = "Answer" -> Answer(E.p)
      [] E.ev = "Win" -> Win(E.p)
      [] E.ev = "CloseAux" -> CloseAux(E.p)
      [] E.ev = "Return" -> Return
      [] OTHER -> Print(<<"unknown event", E>>, FALSE)

TraceInit == Init /\ l = 1
TraceNext == l <= Len(Log) /\ Step /\ l' = l + 1

\* Violated once every line was taken: the trace is a behaviour.
TraceNotDone == l <= Len(Log)
=============================================================================
