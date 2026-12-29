------------------------- MODULE SshAgentLifecycle -------------------------
EXTENDS TLC

VARIABLES route, state, signer, releasedOwned

vars == <<route, state, signer, releasedOwned>>
Routes == {"vault", "ssh-agent"}

\* One invocation, through resolution, transport, and normal return.
\* Process interruption and terminal ownership are outside this model.
Init ==
    /\ route = "none"
    /\ state = "selecting"
    /\ signer = "none"
    /\ releasedOwned = FALSE

Resolve(selected, available, runtimeToken) ==
    /\ state = "selecting"
    /\ route' = selected
    /\ IF available /\ (~runtimeToken \/ selected = "vault")
       THEN /\ state' = "ready"
            /\ signer' = IF selected = "vault" THEN "owned" ELSE "borrowed"
       ELSE /\ state' = "refused"
            /\ signer' = "none"
    /\ UNCHANGED releasedOwned

Start ==
    /\ state = "ready"
    /\ state' = "running"
    /\ UNCHANGED <<route, signer, releasedOwned>>

Close ==
    /\ state \in {"ready", "running"}
    /\ releasedOwned' = (signer = "owned")
    /\ signer' = "none"
    /\ state' = "closed"
    /\ UNCHANGED route

Next == Start \/ Close \/
    (\E selected \in Routes, available \in BOOLEAN, runtimeToken \in BOOLEAN :
        Resolve(selected, available, runtimeToken))

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ route \in Routes \cup {"none"}
    /\ state \in {"selecting", "ready", "running", "refused", "closed"}
    /\ signer \in {"owned", "borrowed", "none"}
    /\ releasedOwned \in BOOLEAN

Ownership ==
    /\ (signer = "owned" => route = "vault")
    /\ (signer = "borrowed" => route = "ssh-agent")
    /\ (releasedOwned => route = "vault" /\ state = "closed")

TransportRequiresSigner ==
    state = "running" => signer # "none"

SelectedRouteStaysSelected == [][route # "none" => route' = route]_vars
=============================================================================
