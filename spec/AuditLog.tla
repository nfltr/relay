---------------------------- MODULE AuditLog ----------------------------
\* A machine's session audit log (relay org/orgmachine audit.go; nfltr
\* docs/decisions/service-access-2026-11-25.md "SA5", "SA5 gaps"): every
\* process of the machine appends a session's open and close lines to one
\* file under one lock; the keeper ships the lines and the issuer
\* acknowledges a prefix. Two gaps closed here:
\*   (c) a killed process leaves an open with no close. Each process holds
\*       an owner file (its lock held for its life) listing the sessions it
\*       opened, written BEFORE the open line and pruned AFTER the close
\*       line. Any later process of the machine finds an owner file whose
\*       lock it can take (its process is gone) and, under the log's lock,
\*       writes a "lost" close for each listed session whose open is in the
\*       file and whose close is not; then deletes the owner file. The log is
\*       the truth; the owner file only says whose sessions they were.
\*   (a) the file is rotated: a prefix of lines the issuer acknowledged is
\*       dropped, never the last line (the next line chains to it: the same
\*       log goes on) and never an open whose close is not yet written
\*       (recovery reads it).
\* A process may crash between any two steps (Crash), also while it holds
\* the lock (flock is released with the process).
\* A refusal (an organisation client the machine refused, lane ONEREVOKE)
\* is one "refused" line under the lock: it opens no session, so nothing
\* closes it, recovery and rotation pass it (mutant refused-as-open: the
\* refusal written as a session's open).
\* Lane REFUSALREC: a client refused again within a minute of its line is
\* folded (Fold) and, when the minute is up, told by one more line (Flush),
\* also if it never comes back: every refusal is told (RefusalsTold,
\* EveryRefusalTold; mutants drop-refusal, count-waits-next).
\* Lane CATSPEED: an organisation session's open no longer waits for its
\* owner file's listing nor serializes its open line with the target's
\* dial. The owner file lists a session id ahead of any session (Intent,
\* no lock: the file is the process's own; a spare a later admitted
\* session takes, Admit), so a crash leaves a listed id with no open
\* (W_IntentOnly: nothing to close). An admitted session's open line
\* (OpenLine) and its target's dial (Dial) run side by side, in either
\* order, and the session serves (Serve) only once both are done:
\* ServedIsDurable (mutant serve-before-durable: a byte served before its
\* open line is in the file).
\* An open line the process cannot write (FailOpen: a full disk, no key) is
\* the session's refusal before its first byte: only a session whose open
\* line is in the log is served (finding F1, lane VENDORFLOW2; mutant
\* serve-after-failed-write, the code before: served anyway). The code
\* writes the open line in the handshake, before the target's dial (an
\* exec service's program never starts unrecorded): one of the two orders
\* Dial and OpenLine take here.
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
    Procs,     \* process incarnations of the machine (each runs once)
    MayCrash,  \* the ones that may be killed
    Sess,      \* session ids
    MaxRot,    \* rotations (state bound)
    MaxRef,    \* refused lines (state bound)
    Targets,   \* the sessions' target dials and serving modelled (AuditLogServe.cfg)
    Mutant

None == "none"

VARIABLES
    log,    \* every line the machine ever wrote, in order: [k, s, lost]
    base,   \* the local file holds log[base..Len(log)] (rotation dropped the rest)
    acked,  \* the issuer holds log[1..acked]
    logs,   \* log ids started (a line appended to an empty file starts one)
    st,     \* st[p]: "idle" (not started), "up", "dead"
    of,     \* of[p]: p's owner file exists
    owner,  \* owner[p]: the sessions p's owner file lists
    ses,    \* ses[s]: "new", "intent", "admitted", "open", "closing", "done",
            \* "failed" (its open line not written: refused)
    tgt,    \* tgt[s]: "none", "dialled" (its target), "served" (a byte of it crossed)
    who,    \* who[s]: the process that opened s
    lock,   \* the log's lock: a process or None
    rots,
    refs,   \* refusals that happened (each a line, or folded into one)
    held,   \* held[p]: p's refusals folded, not yet told by a line
    told,   \* refusals the refused lines tell (each line 1 + its Repeats)
    gone    \* folded refusals a killed process took with it

vars == <<log, base, acked, logs, st, of, owner, ses, tgt, who, lock, rots, refs, held, told, gone>>

Idx(k, s) == {i \in 1..Len(log) : log[i].k = k /\ log[i].s = s}
InFile(i) == i >= base
Closes(s) == Idx("close", s)
OpenInFile(s) == \E i \in Idx("open", s) : InFile(i)
ClosedInFile(s) == \E i \in Closes(s) : InFile(i)
\* Recovery writes a close for s: its open is in the file, its close is not
\* (recover-no-log-check: every listed session).
NeedsClose(s) == IF Mutant = "recover-no-log-check" THEN TRUE ELSE OpenInFile(s) /\ ~ClosedInFile(s)
\* q's process is gone: its owner lock can be taken (recover-live: any other).
Gone(q) == IF Mutant = "recover-live" THEN st[q] # "idle" ELSE st[q] = "dead"

TypeOK ==
    /\ base \in 1..Len(log) + 1 /\ acked \in 0..Len(log)
    /\ st \in [Procs -> {"idle", "up", "dead"}]
    /\ of \in [Procs -> BOOLEAN] /\ owner \in [Procs -> SUBSET Sess]
    /\ ses \in [Sess -> {"new", "intent", "admitted", "open", "closing", "done", "failed"}]
    /\ tgt \in [Sess -> {"none", "dialled", "served"}]
    /\ who \in [Sess -> Procs \cup {None}]
    /\ lock \in Procs \cup {None}
    /\ held \in [Procs -> Nat] /\ refs \in Nat /\ told \in Nat /\ gone \in Nat

Init ==
    /\ log = <<>> /\ base = 1 /\ acked = 0 /\ logs = 0
    /\ st = [p \in Procs |-> "idle"] /\ of = [p \in Procs |-> FALSE]
    /\ owner = [p \in Procs |-> {}]
    /\ ses = [s \in Sess |-> "new"] /\ tgt = [s \in Sess |-> "none"] /\ who = [s \in Sess |-> None]
    /\ lock = None /\ rots = 0
    /\ refs = 0 /\ held = [p \in Procs |-> 0] /\ told = 0 /\ gone = 0

\* AppendAudit: a line after the file's last; to an empty file, a new log.
Write(l) ==
    /\ log' = Append(log, l)
    /\ logs' = IF base > Len(log) THEN logs + 1 ELSE logs

Start(p) ==
    /\ st[p] = "idle"
    /\ st' = [st EXCEPT ![p] = "up"] /\ of' = [of EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, owner, ses, tgt, who, lock, rots>>

\* The owner file lists a session id first (no lock: p's own file), ahead of
\* any session: a spare an admitted session takes (open-before-intent: the
\* session is admitted unlisted) ...
Intent(p, s) ==
    /\ st[p] = "up" /\ ses[s] = "new"
    /\ ses' = [ses EXCEPT ![s] = "intent"] /\ who' = [who EXCEPT ![s] = p]
    /\ owner' = [owner EXCEPT ![p] = @ \cup {s}]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, tgt, lock, rots>>

\* ... a session's handshake admitted it: it takes the listed id ...
Admit(p, s) ==
    /\ st[p] = "up"
    /\ \/ ses[s] = "intent" /\ who[s] = p /\ UNCHANGED <<refs, held, told, gone, owner, who>>
       \/ Mutant = "open-before-intent" /\ ses[s] = "new" /\ who' = [who EXCEPT ![s] = p] /\ UNCHANGED owner
    /\ ses' = [ses EXCEPT ![s] = "admitted"]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, tgt, lock, rots>>

\* ... and, under one hold of the log's lock, its open line (written
\* durably: the write then an fsync, or on Linux one write to the log
\* opened O_DSYNC; lane CATOPEN3) ...
OpenLine(p, s) ==
    /\ st[p] = "up" /\ lock = None /\ ses[s] = "admitted" /\ who[s] = p
    /\ Write([k |-> "open", s |-> s, lost |-> FALSE])
    /\ ses' = [ses EXCEPT ![s] = "open"]
    /\ UNCHANGED <<refs, held, told, gone, base, acked, st, of, owner, tgt, who, lock, rots>>

\* ... or its open line is not written: the session is refused, its owner
\* file still listing it (nothing to close) ...
FailOpen(p, s) ==
    /\ st[p] = "up" /\ lock = None /\ ses[s] = "admitted" /\ who[s] = p
    /\ ses' = [ses EXCEPT ![s] = IF Mutant = "serve-after-failed-write" THEN "open" ELSE "failed"]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, owner, tgt, who, lock, rots>>

\* ... beside its target's dial, in either order ...
Dial(p, s) ==
    /\ Targets /\ st[p] = "up" /\ ses[s] \in {"admitted", "open"} /\ who[s] = p /\ tgt[s] = "none"
    /\ tgt' = [tgt EXCEPT ![s] = "dialled"]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, owner, ses, who, lock, rots>>

\* ... and only with both done does a byte of it cross (serve-before-durable:
\* once dialled, its open line maybe still being written).
Serve(p, s) ==
    /\ st[p] = "up" /\ who[s] = p /\ tgt[s] = "dialled"
    /\ ses[s] = "open" \/ (Mutant = "serve-before-durable" /\ ses[s] = "admitted")
    /\ tgt' = [tgt EXCEPT ![s] = "served"]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, owner, ses, who, lock, rots>>

\* The session ended: under the lock its close line, then the owner file
\* forgets it.
CloseLine(p, s) ==
    /\ st[p] = "up" /\ lock = None /\ ses[s] = "open" /\ who[s] = p
    /\ Write([k |-> "close", s |-> s, lost |-> FALSE])
    /\ lock' = p /\ ses' = [ses EXCEPT ![s] = "closing"]
    /\ UNCHANGED <<refs, held, told, gone, base, acked, st, of, owner, tgt, who, rots>>

Forget(p, s) ==
    /\ st[p] = "up" /\ lock = p /\ ses[s] = "closing" /\ who[s] = p
    /\ owner' = [owner EXCEPT ![p] = @ \ {s}]
    /\ lock' = None /\ ses' = [ses EXCEPT ![s] = "done"]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, of, tgt, who, rots>>

\* The process is killed: its flocks go with it, its files stay.
Crash(p) ==
    /\ st[p] = "up" /\ p \in MayCrash
    /\ st' = [st EXCEPT ![p] = "dead"]
    /\ lock' = IF lock = p THEN None ELSE lock
    /\ gone' = gone + held[p] /\ held' = [held EXCEPT ![p] = 0]
    /\ UNCHANGED <<refs, told, log, base, acked, logs, of, owner, ses, tgt, who, rots>>

\* A live process (its keeper's round) finds q's owner file free: one lost
\* close per listed session the file has open (no-recovery: never).
Recover(p, q, s) ==
    /\ Mutant # "no-recovery"
    /\ st[p] = "up" /\ q # p /\ Gone(q) /\ of[q] /\ lock = None
    /\ s \in owner[q] /\ NeedsClose(s)
    /\ Write([k |-> "close", s |-> s, lost |-> TRUE])
    /\ UNCHANGED <<refs, held, told, gone, base, acked, st, of, owner, ses, tgt, who, lock, rots>>

\* ... and, every listed session closed or never opened, deletes the file.
RecoverDone(p, q) ==
    /\ Mutant # "no-recovery"
    /\ st[p] = "up" /\ q # p /\ Gone(q) /\ of[q] /\ lock = None
    /\ \A s \in owner[q] : ~(OpenInFile(s) /\ ~ClosedInFile(s))
    /\ of' = [of EXCEPT ![q] = FALSE] /\ owner' = [owner EXCEPT ![q] = {}]
    /\ UNCHANGED <<refs, held, told, gone, log, base, acked, logs, st, ses, tgt, who, lock, rots>>

\* A client refused: its line under the lock, no session's (refused-as-open:
\* a session's open, of a session never admitted). The line tells n
\* refusals: itself and n - 1 of p's folded ones (Repeats: a client's
\* refusal after its window carries the window's count).
Refuse(p, n) ==
    /\ st[p] = "up" /\ lock = None /\ refs < MaxRef /\ n \in 1..held[p] + 1
    /\ IF Mutant = "refused-as-open"
       THEN \E s \in Sess : ses[s] = "new" /\ Write([k |-> "open", s |-> s, lost |-> FALSE])
       ELSE Write([k |-> "refused", s |-> None, lost |-> FALSE])
    /\ refs' = refs + 1 /\ told' = told + n /\ held' = [held EXCEPT ![p] = @ - (n - 1)]
    /\ UNCHANGED <<gone, base, acked, st, of, owner, ses, tgt, who, lock, rots>>

\* Lane REFUSALREC: a client refused again within RefusedEvery of its
\* line is folded: counted, no line (a retry loop does not grow the log;
\* drop-refusal: neither, the refusal silent) ...
Fold(p) ==
    /\ st[p] = "up" /\ refs < MaxRef
    /\ refs' = refs + 1
    /\ held' = IF Mutant = "drop-refusal" THEN held ELSE [held EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<told, gone, log, base, acked, logs, st, of, owner, ses, tgt, who, lock, rots>>

\* ... and when its window ends, n folded refusals are one refused line
\* (count-waits-next, the code before: the count waited for the client's
\* next refusal, so a client that stopped left its burst unrecorded).
Flush(p, n) ==
    /\ Mutant # "count-waits-next"
    /\ st[p] = "up" /\ lock = None /\ n \in 1..held[p]
    /\ Write([k |-> "refused", s |-> None, lost |-> FALSE])
    /\ told' = told + n /\ held' = [held EXCEPT ![p] = @ - n]
    /\ UNCHANGED <<refs, gone, base, acked, st, of, owner, ses, tgt, who, lock, rots>>

\* The keeper's post answered: the issuer holds the lines up to n, the
\* complete ones the keeper read (no lock: lines written since are the
\* next post's).
Ship(n) ==
    /\ n \in acked + 1..Len(log)
    /\ acked' = n
    /\ UNCHANGED <<refs, held, told, gone, log, base, logs, st, of, owner, ses, tgt, who, lock, rots>>
ShipSome == \E n \in 1..Len(log) : Ship(n)

\* The keeper rotates the file under the lock: drops log[base..b-1].
\* rotate-unacked: lines the issuer lacks; rotate-all: the last line too;
\* rotate-drops-open: an open still without its close.
Droppable(b) ==
    /\ b > base
    /\ b <= acked + 1 \/ Mutant = "rotate-unacked"
    /\ b <= Len(log) \/ (Mutant = "rotate-all" /\ b = Len(log) + 1)
    /\ Mutant = "rotate-drops-open" \/
       \A i \in base..b - 1 : log[i].k = "open" => Closes(log[i].s) # {}
Rotate(p) ==
    /\ st[p] = "up" /\ lock = None /\ rots < MaxRot
    /\ \E b \in 1..Len(log) + 1 : Droppable(b) /\ base' = b
    /\ rots' = rots + 1
    /\ UNCHANGED <<refs, held, told, gone, log, acked, logs, st, of, owner, ses, tgt, who, lock>>

Next ==
    \/ \E p \in Procs : Start(p) \/ Crash(p) \/ Rotate(p) \/ Fold(p)
    \/ \E p \in Procs, n \in 1..MaxRef : Refuse(p, n) \/ Flush(p, n)
    \/ \E p \in Procs, s \in Sess : Intent(p, s) \/ Admit(p, s) \/ OpenLine(p, s) \/ FailOpen(p, s) \/ Dial(p, s) \/ Serve(p, s) \/ CloseLine(p, s) \/ Forget(p, s)
    \/ \E p, q \in Procs, s \in Sess : Recover(p, q, s)
    \/ \E p, q \in Procs : RecoverDone(p, q)
    \/ ShipSome

Spec == Init /\ [][Next]_vars

\* Fair: every process starts, a session of a live process ends, the
\* keepers recover and ship. MayCrash # Procs: some process stays up.
LiveSpec == Spec
    /\ (\A p \in Procs : WF_vars(Start(p)))
    /\ (\A p \in Procs, s \in Sess : WF_vars(OpenLine(p, s)) /\ WF_vars(CloseLine(p, s)) /\ WF_vars(Forget(p, s)))
    /\ (\A p, q \in Procs, s \in Sess : WF_vars(Recover(p, q, s)))
    /\ (\A p, q \in Procs : WF_vars(RecoverDone(p, q)))
    /\ WF_vars(ShipSome)
    /\ (\A p \in Procs : WF_vars(\E n \in 1..MaxRef : Flush(p, n)))

----------------------------------------------------------------------------
\* Safety.

\* A session has at most one close.
AtMostOneClose == \A s \in Sess : Cardinality(Closes(s)) <= 1

\* Every close follows its open.
CloseHasOpen == \A s \in Sess : \A i \in Closes(s) : \E j \in Idx("open", s) : j < i

\* A session its live process still serves is not recorded closed.
LiveOpenNotClosed == \A s \in Sess : (ses[s] = "open" /\ st[who[s]] = "up") => Closes(s) = {}

\* Rotation drops only what the issuer holds.
NothingLost == base <= acked + 1

\* Every open line is an admitted session's: a refusal opens none.
OpenIsAdmitted == \A i \in 1..Len(log) : log[i].k = "open" => ses[log[i].s] \notin {"new", "intent"}

\* No byte of a session crosses before its open line is in the file; a
\* session is served (open) only once its open line is written (F1).
ServedIsDurable == \A s \in Sess :
    (tgt[s] = "served" \/ ses[s] \in {"open", "closing", "done"}) => Idx("open", s) # {}

\* Every refusal is told by a line, or still folded in its live process,
\* or went with a killed one (lane REFUSALREC; mutant drop-refusal).
RECURSIVE Sum(_)
Sum(S) == IF S = {} THEN 0 ELSE LET p == CHOOSE p \in S : TRUE IN held[p] + Sum(S \ {p})
RefusalsTold == refs = told + gone + Sum(Procs)

\* The machine keeps one log: rotation never starts a new one.
OneLog == logs <= 1

\* Liveness (LiveSpec): every open is closed, also a killed process's.
EveryOpenCloses == \A s \in Sess : (Idx("open", s) # {}) ~> (Closes(s) # {})

\* ... and a folded refusal is told by a line, also when its client stops
\* (mutant count-waits-next).
EveryRefusalTold == \A p \in Procs : held[p] > 0 ~> held[p] = 0

\* Witnesses (each must be violated: reachable).
W_LostClose == ~\E i \in 1..Len(log) : log[i].lost
\* A process killed between its close line and its owner file's prune:
\* recovery finds the close and writes none.
W_CloseThenKilled == ~\E p \in Procs, s \in Sess : st[p] = "dead" /\ s \in owner[p] /\ Closes(s) # {} /\ of[p] /\ ses[s] = "closing"
\* ... between its owner file's line and its open line: nothing to close.
W_IntentOnly == ~\E p \in Procs, s \in Sess : st[p] = "dead" /\ ses[s] = "intent" /\ who[s] = p /\ ~of[p]
W_Rotated == ~(base > 1 /\ Len(log) >= base + 1)
\* The overlap is reachable both ways, and a session serves.
W_DialFirst == ~\E s \in Sess : tgt[s] = "dialled" /\ ses[s] = "admitted"
W_LineFirst == ~\E s \in Sess : tgt[s] = "none" /\ ses[s] = "open"
W_Served == ~\E s \in Sess : tgt[s] = "served"
W_Refused == ~\E i \in 1..Len(log) : log[i].k = "refused"
W_Folded == \A p \in Procs : held[p] = 0
W_FailedOpen == ~\E s \in Sess : ses[s] = "failed"
=============================================================================
