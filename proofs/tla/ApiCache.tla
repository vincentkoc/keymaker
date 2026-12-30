----------------------------- MODULE ApiCache -----------------------------
EXTENDS Naturals, Integers

\* This model starts after a registered API key has been selected for caching.
\* Concrete Rust ceiling: maxCacheAgeSeconds = 604800 (7d).
CONSTANTS Clients, Fresh, MaxAge, Cooldown, ClockLimit

VARIABLES clock, generation, storedGeneration, fetchedAt, retryAt, owner, startedGeneration,
          result, grantAge, grantBound

vars == <<clock, generation, storedGeneration, fetchedAt, retryAt, owner, startedGeneration,
          result, grantAge, grantBound>>

Bound == storedGeneration = generation
Age == clock - fetchedAt
Usable == Bound /\ fetchedAt >= 0 /\ Age < MaxAge
FreshHit == Usable /\ Age < Fresh
CoolingDown == Bound /\ retryAt > clock

Init ==
    /\ clock = 0 /\ generation = 1 /\ storedGeneration = 0 /\ fetchedAt = -1 /\ retryAt = 0
    /\ owner = 0 /\ startedGeneration = 0
    /\ result = "none" /\ grantAge = 0 /\ grantBound = FALSE

Tick ==
    /\ clock < ClockLimit
    /\ clock' = clock + 1
    /\ UNCHANGED <<generation, storedGeneration, fetchedAt, retryAt, owner, startedGeneration,
                   result, grantAge, grantBound>>

Rotate ==
    /\ generation = 1
    /\ generation' = 2
    /\ UNCHANGED <<clock, storedGeneration, fetchedAt, retryAt, owner, startedGeneration,
                   result, grantAge, grantBound>>

Hit ==
    /\ owner = 0 /\ FreshHit
    /\ result' = "fresh" /\ grantAge' = Age /\ grantBound' = Bound
    /\ UNCHANGED <<clock, generation, storedGeneration, fetchedAt, retryAt, owner, startedGeneration>>

Start(client) ==
    /\ owner = 0 /\ ~FreshHit /\ ~CoolingDown
    /\ owner' = client /\ startedGeneration' = generation
    /\ UNCHANGED <<clock, generation, storedGeneration, fetchedAt, retryAt, result, grantAge, grantBound>>

Success(client) ==
    /\ owner = client
    /\ fetchedAt' = clock /\ storedGeneration' = startedGeneration /\ retryAt' = 0
    /\ owner' = 0 /\ startedGeneration' = 0
    /\ UNCHANGED <<clock, generation, result, grantAge, grantBound>>

RateLimit(client) ==
    /\ owner = client
    /\ owner' = 0 /\ startedGeneration' = 0
    /\ retryAt' = clock + Cooldown
    /\ IF Usable /\ startedGeneration = generation
       THEN /\ result' = "rate-limited" /\ grantAge' = Age /\ grantBound' = Bound
            /\ UNCHANGED <<fetchedAt, storedGeneration>>
       ELSE /\ result' = "denied" /\ grantAge' = 0 /\ grantBound' = FALSE
            /\ fetchedAt' = -1 /\ storedGeneration' = startedGeneration
    /\ UNCHANGED <<clock, generation>>

Deny(client) ==
    /\ owner = client
    /\ owner' = 0 /\ startedGeneration' = 0
    /\ fetchedAt' = -1 /\ storedGeneration' = 0 /\ retryAt' = 0
    /\ result' = "denied" /\ grantAge' = 0 /\ grantBound' = FALSE
    /\ UNCHANGED <<clock, generation>>

Suppressed ==
    /\ owner = 0 /\ CoolingDown
    /\ IF Usable
       THEN /\ result' = "rate-limited" /\ grantAge' = Age /\ grantBound' = Bound
            /\ UNCHANGED fetchedAt
       ELSE /\ result' = "denied" /\ grantAge' = 0 /\ grantBound' = FALSE
            /\ fetchedAt' = -1
    /\ UNCHANGED <<clock, generation, storedGeneration, retryAt, owner, startedGeneration>>

Clear ==
    /\ owner = 0
    /\ fetchedAt' = -1 /\ retryAt' = 0 /\ storedGeneration' = 0
    /\ UNCHANGED <<clock, generation, owner, startedGeneration, result, grantAge, grantBound>>

Next == Tick \/ Rotate \/ Hit \/ Suppressed \/ Clear \/
    (\E client \in Clients : Start(client) \/ Success(client) \/ RateLimit(client) \/ Deny(client))
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ clock \in 0..ClockLimit
    /\ generation \in 1..2 /\ storedGeneration \in 0..2
    /\ fetchedAt \in (-1)..clock
    /\ retryAt \in 0..(ClockLimit + Cooldown)
    /\ owner \in Clients \cup {0}
    /\ startedGeneration \in 0..2
    /\ (owner = 0) = (startedGeneration = 0)
    /\ result \in {"none", "fresh", "rate-limited", "denied"}
    /\ grantAge \in 0..ClockLimit /\ grantBound \in BOOLEAN

SafeGrants ==
    /\ (result = "fresh" => (grantBound /\ grantAge < Fresh /\ grantAge < MaxAge))
    /\ (result = "rate-limited" => (grantBound /\ grantAge < MaxAge))

OnlySuccessfulRefreshRenews == [][(fetchedAt' > fetchedAt) => (owner # 0 /\ owner' = 0 /\ fetchedAt' = clock)]_vars
NoNewFetchDuringCooldown == [][(owner = 0 /\ owner' # 0) => ~CoolingDown]_vars
=============================================================================
