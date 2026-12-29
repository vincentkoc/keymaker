------------------------- MODULE SshAgentLifecycle -------------------------
EXTENDS TLC

VARIABLES route, state, signer, groupOwned, releasedOwned

vars == <<route, state, signer, groupOwned, releasedOwned>>
Routes == {"vault", "ssh-agent"}

\* One SSH or Mosh invocation. The transport leader remains unreaped until cleanup.
\* The model abstracts OS signals and does not cover an uncatchable process kill.
Init ==
    /\ route = "none"
    /\ state = "selecting"
    /\ signer = "none"
    /\ groupOwned = FALSE
    /\ releasedOwned = FALSE

Resolve(selected, available, runtimeToken) ==
    /\ state = "selecting"
    /\ route' = selected
    /\ IF available /\ (~runtimeToken \/ selected = "vault")
       THEN /\ state' = "ready"
            /\ signer' = IF selected = "vault" THEN "owned" ELSE "borrowed"
       ELSE /\ state' = "refused"
            /\ signer' = "none"
    /\ UNCHANGED <<groupOwned, releasedOwned>>

Start ==
    /\ state = "ready"
    /\ state' = "running"
    /\ groupOwned' = TRUE
    /\ UNCHANGED <<route, signer, releasedOwned>>

Suspend ==
    /\ state = "running"
    /\ state' = "paused"
    /\ UNCHANGED <<route, signer, groupOwned, releasedOwned>>

Resume ==
    /\ state = "paused"
    /\ state' = "running"
    /\ UNCHANGED <<route, signer, groupOwned, releasedOwned>>

Interrupt ==
    /\ state \in {"running", "paused"}
    /\ state' = "closing"
    /\ UNCHANGED <<route, signer, groupOwned, releasedOwned>>

Close ==
    /\ state \in {"ready", "running", "paused", "closing"}
    /\ releasedOwned' = (signer = "owned")
    /\ signer' = "none"
    /\ groupOwned' = FALSE
    /\ state' = "closed"
    /\ UNCHANGED route

Next == Start \/ Suspend \/ Resume \/ Interrupt \/ Close \/
    (\E selected \in Routes, available \in BOOLEAN, runtimeToken \in BOOLEAN :
        Resolve(selected, available, runtimeToken))

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ route \in Routes \cup {"none"}
    /\ state \in {"selecting", "ready", "running", "paused", "closing", "refused", "closed"}
    /\ signer \in {"owned", "borrowed", "none"}
    /\ groupOwned \in BOOLEAN
    /\ releasedOwned \in BOOLEAN

Ownership ==
    /\ (signer = "owned" => route = "vault")
    /\ (signer = "borrowed" => route = "ssh-agent")
    /\ (releasedOwned => route = "vault" /\ state = "closed")

TransportRequiresSigner ==
    /\ (groupOwned <=> state \in {"running", "paused", "closing"})
    /\ (groupOwned => signer # "none")

SelectedRouteStaysSelected == [][route # "none" => route' = route]_vars
=============================================================================
