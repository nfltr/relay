----------------------------- MODULE MemberLog -----------------------------
(***************************************************************************)
(* The root-held member log (lane ROOTHELD, 2026-11-28, design; nfltr      *)
(* docs/decisions/root-held-membership-2026-11-28.md). Every fact that     *)
(* admits a machine key is an entry of an append-only, hash-chained log    *)
(* signed by the root, by an admin key the root delegated in the log, or   *)
(* by a one-shot key (an invite or an add code) a root or admin entry      *)
(* authorised. The attacker owns the relay AND the issuer: it carries,     *)
(* orders, withholds and replays every entry, signs anything with the      *)
(* issuer key, its own key X and every key it stole (admin keys, the old   *)
(* root, one-shot keys), and forks the log at any prefix. Honest: the      *)
(* recovery key, the root, the admins it did not steal (they sign only on  *)
(* the head their own copy holds; a stale copy signs a fork, the R85PREP   *)
(* stale-head case), the verifiers (serving machines).                     *)
(*                                                                         *)
(* An entry is <<prefix, item>>: the hash chain binds an item to its whole *)
(* prefix (prev = the head's hash), so two entries on one prefix are a     *)
(* fork. A verifier's copy is the chain its fork-choice rule picks from    *)
(* the valid entries it has seen; an addition admits only from that copy;  *)
(* a removal or undelegation takes effect from any valid entry seen, on    *)
(* any branch (denial is monotone: only a valid signer can deny).          *)
(*                                                                         *)
(* Lane RH1 (client/orglog) added: rotate (the recovery key names a new root; *)
(* the old root becomes a revoked signer by the same position rule as an   *)
(* undelegated admin), invites and add codes as one kind of one-shot       *)
(* signer (inv authorises it, use is its one machine add: once per chain;  *)
(* the code's extra authority, a machine of the person, and the person and *)
(* groups the use inherits are client/orglog's table tests), and expiry: the  *)
(* honest sequencer (orglog.Log.Append, the issuer) refuses a use past its *)
(* one-shot key's expiry; a verifier checks no clock, so a hostile issuer  *)
(* holding a stolen, expired, unused one-shot key can still admit one key  *)
(* for that person (the design's residual, its section 4).                 *)
(*                                                                         *)
(* Abstracted: time beyond expiry, the issuer's CRL and status (it can     *)
(* only deny), groups and persons (an add item stands for the whole (key,  *)
(* machine, person, groups) fact it signs), the signatures                 *)
(* (spec/proverif/rootheld.pv), a second rotation and the second recovery  *)
(* key (either one signs; one stands for both).                            *)
(*                                                                         *)
(* Lane CHECKPOINT (owner decision 2026-11-30, the design's question 1,    *)
(* answer (a), 7 days): a checkpoint, signed by the root or a delegated    *)
(* admin, names a head of the log, whether the root's CRL of issuers has   *)
(* revoked the issuer, the time it was issued at, and its life. A verifier *)
(* takes one only when it holds what it names (the head's entries, the     *)
(* CRL of issuers) and admits nothing once its newest valid checkpoint has *)
(* lapsed, by its own clock: the only clock in the verifier's rule, and    *)
(* fail closed (a clock set forward stops it early, one set back extends   *)
(* the bound by as much). Time is the clock's ticks; Life of them is the  *)
(* 7 days. Abstracted: the CRL of issuers is one root act revoking the one *)
(* issuer (every leaf is its own, so a verifier holding it admits no one   *)
(* until a new issuer, which is not modelled).                             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Keys,       \* machine keys an entry may add or remove
    Admins,     \* admin device keys the root may delegate
    OneShot,    \* invite and add-code keys
    V,          \* verifiers
    Names,      \* a sequence of every subject and signer: the fork choice's order
    MaxLen,     \* the longest chain anyone signs on
    MaxForge,   \* entries the attacker signs
    ForgeOps,   \* the ops the attacker signs
    Rotation,   \* TRUE: the recovery key may rotate (its configs: MemberLogRotate.cfg)
    Checkpoints, \* TRUE: checkpoints, the clock and the CRL of issuers (MemberLogCheckpoint.cfg)
    PreLog,     \* TRUE: the organisation predates the member log: the root-signed issuer certificate carries no member-log marker (lane LOGMIGRATE, MemberLogPreLog.cfg)
    Life,       \* a checkpoint's life in ticks (the 7 days)
    MaxTime,    \* the last tick
    Mutant      \* "none" or a bug put back (scripts/spec-rootheld.sh mutants)

R0 == "r0"      \* the genesis root
R1 == "r1"      \* the root a rotate names
Rec == "rec"    \* a recovery key named in genesis (honest)
Iss == "iss"
X == "x"        \* the attacker's own key (it may delegate it: MemberLogDlg.cfg)
Roots == {R0, R1}
Signers == Roots \cup {Rec, Iss, X} \cup Admins \cup OneShot

VARIABLES
    log,        \* the canonical log: what the honest issuer sequenced
    signed,     \* every entry anyone signed (the attacker sees them all)
    stolen,     \* keys the attacker holds: admins, the old root, one-shot keys
    forged,     \* entries the attacker signed
    stale,      \* an honest signer signed on a stale copy (once)
    expiry,     \* the canonical length at which each one-shot key expired
    seen,       \* the entries each verifier has received
    copy,       \* each verifier's chosen chain
    sess,       \* the keys each verifier holds a session open for (lane RH2)
    clock,      \* now (lane CHECKPOINT; every verifier's clock: one is set wrong only by its owner)
    cps,        \* every checkpoint anyone signed
    renewed,    \* the checkpoints honest signers signed (the ground truth for CheckpointBound)
    hcp,        \* the newest checkpoint each verifier took (NoCp: none)
    irevAt,     \* when the root revoked the issuer (its CRL of issuers); NoTime: not
    rmAt,       \* when each key's removal entered the canonical log (ground truth); NoTime: never
    icrl        \* each verifier holds that CRL of issuers

vars == <<log, signed, stolen, forged, stale, expiry, seen, copy, sess, clock, cps, renewed, hcp, irevAt, icrl, rmAt>>
cpVars == <<clock, cps, renewed, hcp, irevAt, icrl, rmAt>>

Never == MaxLen + 1
NoTime == MaxTime + 1
irev == irevAt < NoTime
Item(o, s, b) == [op |-> o, subj |-> s, by |-> b]
Items ==
    {Item(o, s, b) : o \in {"add", "rm", "use"}, s \in Keys, b \in Signers}
    \cup {Item(o, s, b) : o \in {"dlg", "undlg"}, s \in Admins \cup {X}, b \in Signers}
    \cup {Item("inv", s, b) : s \in OneShot, b \in Signers}
    \cup {Item("rot", R1, b) : b \in Signers}
Entry(p, i) == [log |-> p, it |-> i]
Range(s) == {s[i] : i \in DOMAIN s}
Take(s, n) == SubSeq(s, 1, n)
IsPrefix(p, s) == Len(p) <= Len(s) /\ Take(s, Len(p)) = p
\* The entries a chain consists of.
EntriesOf(c) == {Entry(Take(c, i - 1), c[i]) : i \in 1..Len(c)}
Has(p, o, s) == \E i \in DOMAIN p : p[i].op = o /\ p[i].subj = s

\* The root on prefix p in truth (the recovery key is honest, so every rot
\* entry is its own) ...
TrueRoot(p) == IF \E i \in DOMAIN p : p[i].op = "rot" /\ p[i].by = Rec THEN R1 ELSE R0
\* ... and by the verifier's rule. The root on prefix p: the genesis root until a rotate (mutant
\* old-root-signs: the verifier ignores the rotate).
Rotated(p) == \E i \in DOMAIN p : p[i].op = "rot"
Root(p) == IF Rotated(p) /\ Mutant # "old-root-signs" THEN R1 ELSE R0

\* a is delegated on prefix p (whose entries are valid): a dlg, no undlg.
Delegated(p, a) ==
    /\ Has(p, "dlg", a)
    /\ (Mutant = "undelegate-ignored" \/ ~Has(p, "undlg", a))

\* The verifier's rule: who may sign item i on prefix p. The root signs
\* every op but rot; a delegated admin adds, removes and invites (never
\* delegates); a recovery key rotates, once; a one-shot key adds one key,
\* once on its chain, after an inv for it; nothing else (the issuer signs no
\* entry).
Authorised(p, i) ==
    \/ i.by = Root(p) /\ i.op \in {"add", "rm", "dlg", "undlg", "inv"}
    \/ /\ i.by \in Admins /\ Delegated(p, i.by)
       /\ i.op \in {"add", "rm", "inv"} \cup (IF Mutant = "admin-delegates" THEN {"dlg"} ELSE {})
    \/ i.by = Rec /\ i.op = "rot" /\ ~Rotated(p)
    \/ /\ i.by \in OneShot /\ i.op = "use" /\ Has(p, "inv", i.by)
       /\ (Mutant = "join-twice" \/ ~\E j \in DOMAIN p : p[j].op = "use" /\ p[j].by = i.by)
    \/ Mutant = "issuer-member" /\ i.by = Iss /\ i.op = "add"

\* u revokes signer b: the root's undelegation of admin b, or a rotate (it
\* revokes the old root).
Revokes(u, b) ==
    \/ b \in Admins /\ u.it.op = "undlg" /\ u.it.subj = b
    \/ b = R0 /\ u.it.op = "rot" /\ Mutant # "old-root-signs"

\* An entry of a revoked signer is refused once the revocation is seen
\* anywhere, unless the entry lies in that revocation's own prefix (signed
\* before it, on the chain it extends): a fork a stolen key signs behind
\* its undelegation, or the old root behind the rotate, is refused
\* retroactively.
NotRevoked(S, e) ==
    \/ e.it.by \notin Admins \cup {R0}
    \/ e.it.by \in Admins /\ Mutant \in {"revoke-not-retroactive", "undelegate-ignored"}
    \/ \A u \in S : Revokes(u, e.it.by) => IsPrefix(Append(e.log, e.it), u.log)

\* c is a chain of valid entries for a verifier holding S: each is held,
\* authorised on its prefix and not revoked.
ValidChain(S, c) ==
    \A i \in 1..Len(c) :
        LET e == Entry(Take(c, i - 1), c[i])
        IN e \in S /\ Authorised(e.log, e.it) /\ NotRevoked(S, e)
Valid(S, e) == ValidChain(S, Append(e.log, e.it))

\* Fork choice: on one prefix the root's and the recovery key's items beat
\* the others'; then the lower rank (the item's hash, Tailnet Lock's
\* lowest-hash tie-break). The configs' order (TLC configs take no sequence
\* literal).
CfgNames == <<"a1", "j1", "x", "k1", "r1", "k2">>
Idx(x) == CHOOSE i \in 1..Len(Names) : Names[i] = x
OpRank(o) == CASE o = "rot" -> 0 [] o = "dlg" -> 1 [] o = "undlg" -> 2 [] o = "inv" -> 3
                [] o = "add" -> 4 [] o = "rm" -> 5 [] o = "use" -> 6
SignerRank(b) == IF b \in Roots \cup {Rec} THEN 0 ELSE IF b = Iss THEN 9 ELSE Idx(b)
Rank(i) == SignerRank(i.by) * 100 + OpRank(i.op) * 10 + Idx(i.subj)
Best(C) == CHOOSE e \in C : \A f \in C : Rank(e.it) <= Rank(f.it)

RECURSIVE ChainFrom(_, _)
ChainFrom(S, p) ==
    LET C == {e \in S : e.log = p /\ Authorised(p, e.it) /\ NotRevoked(S, e)}
    IN IF C = {} THEN p ELSE ChainFrom(S, Append(p, Best(C).it))

\* The verifier's new copy after receiving entries.
NewCopy(v, S) ==
    IF Mutant = "first-seen"
    THEN \* keeps the branch it took first: extends only its own chain
         LET c == ChainFrom(S, <<>>)
         IN IF IsPrefix(copy[v], c) THEN c ELSE ChainFrom(S, copy[v])
    ELSE ChainFrom(S, <<>>)

AddsIn(c) == {c[i].subj : i \in {j \in DOMAIN c : c[j].op \in {"add", "use"}}}
\* A key is removed for v by any valid removal it has seen, on any branch.
Removed(v, k) ==
    IF Mutant = "rm-in-copy-only"
    THEN Has(copy[v], "rm", k)
    ELSE \E e \in seen[v] : e.it.op = "rm" /\ e.it.subj = k /\ Valid(seen[v], e)

\* Lane CHECKPOINT. A checkpoint: the head it names (a chain), whether
\* the CRL of issuers it saw revokes the issuer, when it was issued, and
\* its signer.
Cp(h, r, t, b) == [head |-> h, iss |-> r, at |-> t, by |-> b]
NoCp == Cp(<<>>, FALSE, 0, "none")
\* Who may sign one, judged on the head it names: the root, or an admin
\* delegated there (mutant cp-any-signer: any key) ...
CpAuthorised(c) ==
    \/ c.by = Root(c.head)
    \/ c.by \in Admins /\ Delegated(c.head, c.by)
    \/ Mutant = "cp-any-signer"
\* ... and not revoked by any valid entry the verifier holds (an undelegated
\* admin's or the rotated-out root's checkpoints are all refused).
CpValid(S, c) == CpAuthorised(c) /\ ~\E u \in S : Revokes(u, c.by) /\ Valid(S, u)
\* v takes a checkpoint only when it holds what it names, and keeps only
\* its newest (a later issue, or any valid one in place of one no longer
\* valid: an undelegated signer's).
CpTakes(v, c) ==
    /\ c # hcp[v]
    /\ hcp[v] = NoCp \/ c.at > hcp[v].at \/ ~CpValid(seen[v], hcp[v])
    /\ CpValid(seen[v], c)
    /\ EntriesOf(c.head) \subseteq seen[v]
    /\ (c.iss => icrl[v])
Lapsed(c) == clock >= c.at + Life
\* v's newest checkpoint is valid and has not lapsed (mutant ignore-lapse:
\* however old).
Fresh(v) == hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) /\ (~Lapsed(hcp[v]) \/ Mutant = "ignore-lapse")

\* The keys v admits now (the issuer's CRL and status may only shrink this).
LogAdmit(v) ==
    IF Mutant = "admit-from-seen"
    THEN {k \in Keys : (\E e \in seen[v] : e.it.op \in {"add", "use"} /\ e.it.subj = k /\ Valid(seen[v], e)) /\ ~Removed(v, k)}
    ELSE {k \in AddsIn(copy[v]) : ~Removed(v, k)}
\* Under checkpoints: nothing while v's newest checkpoint has lapsed (or it
\* holds none), nothing once it holds the CRL of issuers (every leaf is
\* the revoked issuer's).
\* Lane LOGMIGRATE: in an organisation from before the member log (PreLog,
\* the root's own word: its issuer certificate names no member log) a
\* verifier that holds no log admits by the issuer's certificates, as
\* before the log: the attacker holds the issuer key, so any key, until the
\* root revokes the issuer. Its first valid entry ends that for good
\* (seen only grows: SeenKept). Mutants: relay-no-log takes "no log yet"
\* from the relay or the issuer, not the root's certificate; prelog-with-log
\* keeps the issuer's word once a log is held.
PreLogMode(v) ==
    /\ PreLog \/ Mutant = "relay-no-log"
    /\ copy[v] = <<>> \/ Mutant = "prelog-with-log"
Admit(v) ==
    IF PreLogMode(v) THEN (IF icrl[v] THEN {} ELSE Keys)
    ELSE IF ~Checkpoints THEN LogAdmit(v)
    ELSE IF Fresh(v) /\ ~icrl[v] THEN LogAdmit(v) ELSE {}

TypeOK ==
    /\ log \in Seq(Items)
    /\ signed \subseteq [log : Seq(Items), it : Items]
    /\ stolen \subseteq Admins \cup OneShot \cup {R0}
    /\ forged \in 0..MaxForge
    /\ stale \in BOOLEAN
    /\ expiry \in [OneShot -> 0..Never]
    /\ seen \in [V -> SUBSET signed]
    /\ copy \in [V -> Seq(Items)]
    /\ sess \in [V -> SUBSET Keys]
    /\ clock \in 0..MaxTime
    /\ cps \subseteq [head : Seq(Items), iss : BOOLEAN, at : 0..MaxTime, by : Signers]
    /\ renewed \subseteq cps
    /\ hcp \in [V -> cps \cup {NoCp}]
    /\ irevAt \in 0..NoTime
    /\ rmAt \in [Keys -> 0..NoTime]
    /\ icrl \in [V -> BOOLEAN]

Init ==
    /\ log = <<>>
    /\ signed = {}
    /\ stolen = {}
    /\ forged = 0
    /\ stale = FALSE
    /\ expiry = [j \in OneShot |-> Never]
    /\ seen = [v \in V |-> {}]
    /\ copy = [v \in V |-> <<>>]
    /\ sess = [v \in V |-> {}]
    /\ clock = 0
    /\ cps = {}
    /\ renewed = {}
    /\ hcp = [v \in V |-> NoCp]
    /\ irevAt = NoTime
    /\ rmAt = [k \in Keys |-> NoTime]
    /\ icrl = [v \in V |-> FALSE]

\* An honest signer appends i to the canonical log (it held the head; the
\* honest issuer's compare-and-set took it, and refuses a use past its
\* one-shot key's expiry: mutant redeem-after-expiry).
Append1(i) ==
    /\ Len(log) < MaxLen
    /\ Authorised(log, i)
    /\ (i.op = "use" /\ Mutant # "redeem-after-expiry" => Len(log) < expiry[i.by])
    /\ signed' = signed \cup {Entry(log, i)}
    /\ log' = Append(log, i)
    /\ rmAt' = IF i.op = "rm" THEN [rmAt EXCEPT ![i.subj] = clock] ELSE rmAt
    /\ UNCHANGED <<clock, cps, renewed, hcp, irevAt, icrl, stolen, forged, stale, expiry, seen, copy, sess>>

Once(i) == i \notin Range(log)
Added(k) == Has(log, "add", k) \/ Has(log, "use", k)
Delegate(a) == Once(Item("dlg", a, TrueRoot(log))) /\ Append1(Item("dlg", a, TrueRoot(log)))
Undelegate(a) ==
    /\ Has(log, "dlg", a)
    /\ ~Has(log, "undlg", a)
    /\ Append1(Item("undlg", a, TrueRoot(log)))
\* The recovery key's holder names the new root.
Rotate == Rotation /\ Append1(Item("rot", R1, Rec))
\* s: the root or an admin (honest, or its owner before it was stolen).
Add(s, k) == ~Added(k) /\ Append1(Item("add", k, s))
Remove(s, k) ==
    /\ Added(k)
    /\ ~Has(log, "rm", k)
    /\ Append1(Item("rm", k, s))
Invite(s, j) == ~Has(log, "inv", j) /\ Append1(Item("inv", j, s))
\* The device holding one-shot key j adds its own key k.
Join(j, k) == ~Added(k) /\ Append1(Item("use", k, j))
\* Time passes past j's expiry (the canonical log's length then).
Expire(j) ==
    /\ expiry[j] = Never
    /\ Has(log, "inv", j)
    /\ expiry' = [expiry EXCEPT ![j] = Len(log)]
    /\ UNCHANGED <<cpVars, log, signed, stolen, forged, stale, seen, copy, sess>>

\* An honest signer whose copy is stale signs i on an older prefix; the
\* honest issuer refuses it (the head moved) and the signer re-signs on the
\* head it is sent, but the entry exists and the attacker may carry it.
StaleSign(s, k, n) ==
    /\ ~stale
    /\ n < Len(log)
    /\ Authorised(Take(log, n), Item("add", k, s))
    /\ signed' = signed \cup {Entry(Take(log, n), Item("add", k, s))}
    /\ stale' = TRUE
    /\ UNCHANGED <<cpVars, log, stolen, forged, expiry, seen, copy, sess>>

\* The attacker takes an admin key, the old root, or a one-shot key.
Steal(a) ==
    /\ a \notin stolen
    /\ stolen' = stolen \cup {a}
    /\ UNCHANGED <<cpVars, log, signed, forged, stale, expiry, seen, copy, sess>>

\* The attacker signs any item of ForgeOps with the issuer key, its own key
\* or a stolen key, on any prefix of a chain that exists (a fork, or a
\* later entry).
Prefixes == {<<>>} \cup {Append(e.log, e.it) : e \in signed}
Forge(p, o, k, b) ==
    /\ forged < MaxForge
    /\ Len(p) < MaxLen
    /\ b \in {Iss, X} \cup stolen
    /\ signed' = signed \cup {Entry(p, Item(o, k, b))}
    /\ forged' = forged + 1
    /\ UNCHANGED <<cpVars, log, stolen, stale, expiry, seen, copy, sess>>

\* Lane RH2, the verifier after its check (client/orgid Verifier.TakeLog,
\* Identity's log.jsonl): entries a verifier takes mid-session re-check
\* every open session at once (Identity.Changed): one the new copy no
\* longer admits is cut (mutant keep-session).
Recheck(v) ==
    sess' = [sess EXCEPT ![v] = IF Mutant = "keep-session" THEN @ ELSE @ \cap Admit(v)']

\* The relay (the attacker) hands v any signed chain (an entry with its
\* prefix: a verifier asks for what it lacks), any branch, in any order, or
\* none.
Deliver(v, e) ==
    /\ e \notin seen[v]
    /\ seen' = [seen EXCEPT ![v] = @ \cup EntriesOf(Append(e.log, e.it))]
    /\ copy' = [copy EXCEPT ![v] = NewCopy(v, seen'[v])]
    /\ UNCHANGED <<cpVars, log, signed, stolen, forged, stale, expiry>>
    /\ Recheck(v)

\* An honest carrier (a session with a member that holds the canonical
\* log: every session exchanges heads end to end) gives v the whole log.
\* Lane CHECKPOINT: the same session carries the CRL of issuers and the
\* honest signers' checkpoints, which v takes by its rule.
Sync(v) ==
    /\ \/ ~(EntriesOf(log) \subseteq seen[v])
       \/ irev /\ ~icrl[v]
       \/ \E c \in renewed : CpTakes(v, c)
    /\ seen' = [seen EXCEPT ![v] = @ \cup EntriesOf(log)]
    /\ copy' = [copy EXCEPT ![v] = NewCopy(v, seen'[v])]
    /\ icrl' = [icrl EXCEPT ![v] = @ \/ irev]
    /\ hcp' = [hcp EXCEPT ![v] = \* the newest honest one it then holds what it names of
                  LET T == {c \in renewed : CpValid(seen'[v], c) /\ (c.iss => icrl'[v])
                                            /\ EntriesOf(c.head) \subseteq seen'[v]
                                            /\ (@ = NoCp \/ c.at > @.at \/ ~CpValid(seen'[v], @))}
                  IN IF T = {} THEN @ ELSE CHOOSE c \in T : \A d \in T : d.at <= c.at]
    /\ UNCHANGED <<clock, cps, renewed, irevAt, rmAt, log, signed, stolen, forged, stale, expiry>>
    /\ Recheck(v)

\* v admits k's session: k's holder proved its key (rootheld.pv); the log
\* admits k.
Open(v, k) ==
    /\ k \in Admit(v)
    /\ k \notin sess[v]
    /\ sess' = [sess EXCEPT ![v] = @ \cup {k}]
    /\ UNCHANGED <<cpVars, log, signed, stolen, forged, stale, expiry, seen, copy>>

\* v restarts: its sessions end; it reads back every entry it held, on
\* every branch (log.jsonl), never fewer (mutant restart-forgets: a copy
\* that kept only its chain, or nothing, forgets a removal off it).
Restart(v) ==
    /\ seen' = [seen EXCEPT ![v] = IF Mutant = "restart-forgets" THEN EntriesOf(copy[v]) ELSE @]
    /\ copy' = [copy EXCEPT ![v] = NewCopy(v, seen'[v])]
    /\ sess' = [sess EXCEPT ![v] = {}]
    /\ UNCHANGED <<cpVars, log, signed, stolen, forged, stale, expiry>>

\* Lane CHECKPOINT. An honest signer (the root, or an admin delegated on
\* the canonical log) signs a checkpoint of the head it holds and of the
\* CRL of issuers it holds (both the canonical ones: an honest signer's
\* copy, nfltr daemon's renewal). Mutants: renew-old-head extends its last
\* checkpoint's time without naming the current head; omit-removal names
\* the longest prefix without its removals.
NoRm(p) == ~\E i \in DOMAIN p : p[i].op = "rm"
RenewHead(s) ==
    CASE Mutant = "renew-old-head" /\ \E c \in renewed : c.by = s ->
            (CHOOSE c \in renewed : c.by = s /\ \A d \in renewed : d.by = s => d.at <= c.at).head
      [] Mutant = "omit-removal" ->
            Take(log, CHOOSE n \in 0..Len(log) : NoRm(Take(log, n)) /\ \A m \in 0..Len(log) : NoRm(Take(log, m)) => m <= n)
      [] OTHER -> log
Renew(s) ==
    /\ Checkpoints
    /\ s \notin stolen
    /\ ~\E c \in renewed : c.by = s /\ c.at = clock \* at most once a tick
    /\ CpAuthorised(Cp(log, irev, clock, s))
    /\ Cp(RenewHead(s), irev, clock, s) \notin cps
    /\ cps' = cps \cup {Cp(RenewHead(s), irev, clock, s)}
    /\ renewed' = renewed \cup {Cp(RenewHead(s), irev, clock, s)}
    /\ UNCHANGED <<clock, hcp, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, copy, sess>>

\* The attacker signs a checkpoint with the issuer key, its own key or a
\* stolen key, naming any chain that exists, dated the last tick (the
\* latest lapse: an earlier date is weaker), sharing MaxForge.
ForgeCp(h, r, t, b) ==
    /\ Checkpoints
    /\ forged < MaxForge
    /\ b \in {Iss, X} \cup stolen
    /\ cps' = cps \cup {Cp(h, r, t, b)}
    /\ forged' = forged + 1
    /\ UNCHANGED <<clock, renewed, hcp, irevAt, rmAt, icrl, log, signed, stolen, stale, expiry, seen, copy, sess>>

\* The relay hands v a checkpoint; v takes it by its rule (CpTakes).
DeliverCp(v, c) ==
    /\ CpTakes(v, c)
    /\ hcp' = [hcp EXCEPT ![v] = c]
    /\ UNCHANGED <<clock, cps, renewed, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, copy>>
    /\ Recheck(v)

\* The root revokes the issuer (nfltr org issuer revoke): its CRL of issuers.
RevokeIssuer ==
    /\ Checkpoints
    /\ ~irev
    /\ irevAt' = clock
    /\ UNCHANGED <<clock, cps, renewed, hcp, icrl, rmAt, log, signed, stolen, forged, stale, expiry, seen, copy, sess>>

\* The relay hands v the CRL of issuers (or withholds it).
DeliverIcrl(v) ==
    /\ irev
    /\ ~icrl[v]
    /\ icrl' = [icrl EXCEPT ![v] = TRUE]
    /\ UNCHANGED <<clock, cps, renewed, hcp, irevAt, rmAt, log, signed, stolen, forged, stale, expiry, seen, copy>>
    /\ Recheck(v)

\* Time passes; a session whose checkpoint lapses is cut (as a removal's).
Tick ==
    /\ Checkpoints
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<cps, renewed, hcp, irevAt, rmAt, icrl, log, signed, stolen, forged, stale, expiry, seen, copy>>
    /\ sess' = [v \in V |-> IF Mutant = "keep-session" THEN sess[v] ELSE sess[v] \cap Admit(v)']

Subjects(o) == CASE o \in {"dlg", "undlg"} -> Admins \cup {X}
                 [] o = "inv" -> OneShot
                 [] o = "rot" -> {R1}
                 [] OTHER -> Keys
\* One action per disjunct: TLC's -coverage counts each disjunct apart.
Honest == {TrueRoot(log)} \cup Admins
Next ==
    \/ \E a \in Admins : Delegate(a)
    \/ \E a \in Admins : Undelegate(a)
    \/ \E a \in Admins \cup OneShot \cup (IF Rotation THEN {R0} ELSE {}) : Steal(a)
    \/ Rotate
    \/ \E s \in Honest, k \in Keys : Add(s, k)
    \/ \E s \in Honest, k \in Keys : Remove(s, k)
    \/ \E s \in Honest, j \in OneShot : Invite(s, j)
    \/ \E j \in OneShot, k \in Keys : Join(j, k)
    \/ \E j \in OneShot : Expire(j)
    \/ \E s \in Honest, k \in Keys, n \in 0..MaxLen : StaleSign(s, k, n)
    \/ \E p \in Prefixes, o \in ForgeOps, b \in Signers : \E k \in Subjects(o) : Forge(p, o, k, b)
    \/ \E v \in V : \E e \in signed : Deliver(v, e)
    \/ \E v \in V : Sync(v)
    \/ \E v \in V, k \in Keys : Open(v, k)
    \/ \E v \in V : Restart(v)
    \/ \E s \in Honest : Renew(s)
    \/ \E h \in Prefixes, r \in BOOLEAN, b \in Signers : ForgeCp(h, r, MaxTime, b)
    \/ \E v \in V : \E c \in cps : DeliverCp(v, c)
    \/ RevokeIssuer
    \/ \E v \in V : DeliverIcrl(v)
    \/ Tick

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ \A v \in V : WF_vars(Sync(v))
\* Lane CHECKPOINT: an admin (here the root) renews, and an honest carrier
\* reaches every verifier.
CpLiveSpec == LiveSpec /\ WF_vars(Renew(TrueRoot(log)))

-----------------------------------------------------------------------------
\* Ground truth, independent of the verifier's rule (and of its mutants):
\* who really held each authority on a prefix. The recovery key is honest,
\* so every rot entry is its own.
\* a was delegated on p by the root of that position, and not undelegated.
TrueDlg(p, a) ==
    /\ \E i \in DOMAIN p : p[i] = Item("dlg", a, TrueRoot(Take(p, i - 1)))
    /\ ~Has(p, "undlg", a)
\* An entry e may admit its subject: an add by the root or a delegate of
\* its own prefix, or the first use of a one-shot key an inv of the root
\* or a delegate authorised on that prefix.
RootOrDelegate(e) ==
    \/ e.it.op = "add" /\ e.it.by = TrueRoot(e.log)
    \/ e.it.op = "add" /\ e.it.by \in Admins /\ TrueDlg(e.log, e.it.by)
    \/ /\ e.it.op = "use"
       /\ \E i \in DOMAIN e.log :
            /\ e.log[i].op = "inv" /\ e.log[i].subj = e.it.by
            /\ e.log[i].by = TrueRoot(Take(e.log, i - 1)) \/ TrueDlg(Take(e.log, i - 1), e.log[i].by)
       /\ ~\E i \in DOMAIN e.log : e.log[i].op = "use" /\ e.log[i].by = e.it.by

\* 1. No admission without a root-, delegate- or one-shot-signed add in the log,
\* save (lane LOGMIGRATE) at a verifier holding no log in an organisation
\* the root's certificate says predates the log.
AdmitOnlyLogged ==
    \A v \in V : \A k \in Admit(v) :
        \/ \E e \in signed : e.it.op \in {"add", "use"} /\ e.it.subj = k /\ RootOrDelegate(e)
        \/ PreLog /\ copy[v] = <<>>

\* 2. A revoked delegate's later entries are refused: no entry of an
\* undelegated admin in a verifier's copy past the undelegation in the
\* chain, nor outside the prefix of any undelegation the verifier saw.
RevokedDelegateRefused ==
    \A v \in V : \A i \in 1..Len(copy[v]) :
        copy[v][i].by \in Admins =>
            /\ ~Has(Take(copy[v], i - 1), "undlg", copy[v][i].by)
            /\ \A u \in seen[v] : u.it.op = "undlg" /\ u.it.subj = copy[v][i].by => IsPrefix(Take(copy[v], i), u.log)

\* 2b. The same for the old root after a rotate.
RevokedRootRefused ==
    \A v \in V : \A i \in 1..Len(copy[v]) :
        copy[v][i].by = R0 =>
            /\ ~\E j \in 1..(i - 1) : copy[v][j].op = "rot"
            /\ \A u \in seen[v] : u.it.op = "rot" => IsPrefix(Take(copy[v], i), u.log)

\* 2c. A one-shot key adds at most one key to a verifier's chain.
OneShotOnce ==
    \A v \in V : \A i, j \in DOMAIN copy[v] :
        copy[v][i].op = "use" /\ copy[v][j].op = "use" /\ copy[v][i].by = copy[v][j].by => i = j

\* 2d. Only the root delegates: every dlg in a verifier's chain is the
\* root's of its position (PEOPLE: an admin never delegates).
OnlyRootDelegates ==
    \A v \in V : \A i \in DOMAIN copy[v] :
        copy[v][i].op = "dlg" => copy[v][i].by = TrueRoot(Take(copy[v], i - 1))

\* 2e. The honest sequencer appends no use past its key's expiry.
UseBeforeExpiry ==
    \A i \in DOMAIN log : log[i].op = "use" => i <= expiry[log[i].by]

\* 3. A verifier never accepts a forked log: what it admits comes from one
\* chain of valid entries it holds, never from two branches at once ...
NoForkAccepted ==
    \A v \in V :
        /\ Admit(v) \subseteq AddsIn(copy[v]) \/ (PreLog /\ copy[v] = <<>>) \* lane LOGMIGRATE: no chain yet
        /\ \A i \in 1..Len(copy[v]) : Entry(Take(copy[v], i - 1), copy[v][i]) \in seen[v]
\* ... and every verifier that holds the same entries picks the same chain
\* (no split view survives an exchange of entries).
Converge ==
    \A v, w \in V : seen[v] = seen[w] => copy[v] = copy[w]

\* Liveness: a removal in the canonical log ends the key at every verifier
\* once an honest carrier reached it, and for good.
RemovalTakesEffect ==
    \A k \in Keys : (\E i \in DOMAIN log : log[i].op = "rm" /\ log[i].subj = k)
        ~> (\A v \in V : k \notin Admit(v))

\* 4. (lane RH2) No session stays open for a key its verifier's copy no
\* longer admits: a removal (or an undelegation that voids an add) taken
\* mid-session cuts it.
SessionsAdmitted == \A v \in V : sess[v] \subseteq Admit(v)
\* 5. (lane RH2) A verifier never forgets an entry it took: a restart
\* reads back every one (log.jsonl), so a removal it saw keeps denying.
SeenKept == [][\A v \in V : seen[v] \subseteq seen'[v]]_vars

\* 6. (lane CHECKPOINT) The bound. A Life after a removal of k entered the
\* canonical log (or after the root revoked the issuer), no verifier
\* admits k (anyone), whatever the relay and the issuer withhold, unless
\* the checkpoint that keeps it fresh is a stolen key's (the residual of a
\* stolen admin key, as for its entries, until its undelegation reaches
\* the verifier). Every honest checkpoint issued after the removal names
\* it; every one issued before has lapsed.
StolenFresh(v) == Fresh(v) /\ hcp[v].by \in stolen
CheckpointBound ==
    \A v \in V : \A k \in Admit(v) :
        \/ StolenFresh(v)
        \/ /\ clock < irevAt + Life
           /\ clock < rmAt[k] + Life
\* 7. (lane CHECKPOINT) A checkpoint a verifier takes is the root's or a
\* delegated admin's of the head it names (never the issuer's, the relay's
\* or the attacker's own key).
CheckpointSigner ==
    \A v \in V : hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) =>
        \/ hcp[v].by = TrueRoot(hcp[v].head)
        \/ hcp[v].by \in Admins /\ TrueDlg(hcp[v].head, hcp[v].by)
\* 8. (lane CHECKPOINT, liveness) No admission needs a checkpoint newer
\* than the life allows: when an admin renews and an honest carrier
\* reaches every verifier, each holds a fresh checkpoint for good.
RenewedStaysFresh == <>[](\A v \in V : Fresh(v))

-----------------------------------------------------------------------------
\* Witnesses: each must be violated (reachable).
W_AdminAdmits == ~\E v \in V : \E i \in DOMAIN copy[v] :
    copy[v][i].op = "add" /\ copy[v][i].by \in Admins /\ copy[v][i].subj \in Admit(v)
\* A stolen admin's fork behind its undelegation, seen and refused.
W_RevokedForkRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by \in stolen \cap Admins /\ e.it.op = "add" /\ (\E u \in seen[v] : Revokes(u, e.it.by)) /\ ~Valid(seen[v], e)
\* Two valid siblings seen by one verifier (a fork), one chain kept.
W_ForkSeen == ~\E v \in V : \E e, f \in seen[v] :
    e # f /\ e.log = f.log /\ Valid(seen[v], e) /\ Valid(seen[v], f)
\* An issuer-signed add delivered and not admitted.
W_IssuerRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by = Iss /\ e.it.op = "add" /\ e.it.subj \notin Admit(v) /\ EntriesOf(e.log) \subseteq seen[v]
\* A removal on a losing branch still denies.
W_RemovedOffChain == ~\E v \in V, k \in Keys :
    k \in AddsIn(copy[v]) /\ Removed(v, k) /\ ~Has(copy[v], "rm", k)
\* A key a one-shot key added is admitted.
W_Joined == ~\E v \in V : \E i \in DOMAIN copy[v] :
    copy[v][i].op = "use" /\ copy[v][i].subj \in Admit(v)
\* A rotation taken: the new root's entry in a verifier's chain.
W_Rotated == ~\E v \in V : \E i \in DOMAIN copy[v] : copy[v][i].by = R1
\* A session open at a verifier (lane RH2).
W_SessionOpen == ~\E v \in V : sess[v] # {}
\* Lane LOGMIGRATE (MemberLogPreLog.cfg): a verifier holding no log admits in a
\* pre-log organisation, and one that took the log admits by it.
W_PreLogOpen == ~\E v \in V : copy[v] = <<>> /\ sess[v] # {}
W_PreLogUpgraded == ~\E v \in V : copy[v] # <<>> /\ sess[v] # {} /\ PreLog
\* The stolen old root's entry, after a rotate the verifier saw, refused.
W_OldRootRefused == ~\E v \in V : \E e \in seen[v] :
    e.it.by = R0 /\ R0 \in stolen /\ (\E u \in seen[v] : u.it.op = "rot") /\ EntriesOf(e.log) \subseteq seen[v] /\ ~Valid(seen[v], e)
\* Lane CHECKPOINT: a logged key refused only because the newest checkpoint lapsed.
W_CpLapsed == ~\E v \in V :
    hcp[v] # NoCp /\ CpValid(seen[v], hcp[v]) /\ Lapsed(hcp[v]) /\ ~icrl[v] /\ LogAdmit(v) # {}
\* A key admitted under a renewed checkpoint (issued after the clock moved).
W_CpRenewedAdmits == ~\E v \in V : Admit(v) # {} /\ hcp[v].at > 0
\* A revoked issuer refused through the checkpoint: v took one naming the CRL of issuers.
W_CpCarriesIssuers == ~\E v \in V : hcp[v].iss /\ icrl[v] /\ LogAdmit(v) # {}
\* An attacker's checkpoint delivered and refused.
W_CpForgedRefused == ~\E c \in cps : c.by \in {Iss, X} /\ \E v \in V : EntriesOf(c.head) \subseteq seen[v] /\ ~CpTakes(v, c)
=============================================================================
