use keymaker::env_scrub::{allow_env_pair_allowlist, scrub_pairs_excluding};
use keymaker::policy::{handle_mutation_outcome, MutationOutcome, NextAction};

#[test]
fn lean_and_rust_share_policy_cases() {
    let fixture = include_str!("fixtures/policy.tsv");
    assert!(!fixture.is_empty());
    for (index, line) in fixture.lines().enumerate() {
        let cells = line.split('\t').collect::<Vec<_>>();
        let pass = match cells.as_slice() {
            ["env", names, key, value, expectation] => {
                let names = names.split(',').map(str::to_owned).collect::<Vec<_>>();
                let keep = scrub_pairs_excluding([(*key, *value)], &names).contains_key(*key);
                matches!((*expectation, keep), ("keep", true) | ("drop", false))
            }
            ["env-allowlist", names, allowlist, key, value, expectation] => {
                let names = names.split(',').map(str::to_owned).collect::<Vec<_>>();
                let allowlist = allowlist.split(',').map(str::to_owned).collect::<Vec<_>>();
                let keep = allow_env_pair_allowlist(key, value, &names, &allowlist);
                matches!((*expectation, keep), ("keep", true) | ("drop", false))
            }
            ["cache-lifetime", refresh, max, expected] => {
                let refresh = refresh.parse::<u64>().unwrap();
                let max = max.parse::<u64>().unwrap();
                let ok = refresh > 0
                    && refresh <= max
                    && max <= keymaker::config::MAX_CACHE_AGE_SECS;
                ok == expected.parse::<bool>().unwrap()
            }
            ["cache-key", name, registered, expected] => {
                keymaker::cache::key_supported(name, registered.parse::<bool>().unwrap())
                    == expected.parse::<bool>().unwrap()
            }
            ["keychain-mode", store, requested, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                keymaker::policy::allow_noninteractive_keychain(store, flag(requested))
                    == flag(expected)
            }
            ["keychain-status", status, expected] => {
                keymaker::policy::keychain_status_allows_data(status.parse().unwrap())
                    == expected.parse::<bool>().unwrap()
            }
            ["keychain-preflight", status, unlocked, expected] => {
                keymaker::policy::keychain_ready_for_read(
                    status.parse().unwrap(),
                    unlocked.parse().unwrap(),
                ) == expected.parse::<bool>().unwrap()
            }
            ["ssh-pin-sources", local, reference, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                keymaker::policy::allow_ssh_pin_sources(flag(local), flag(reference))
                    == flag(expected)
            }
            ["ssh-pin-match", pin, expected] => {
                let matched = match *pin {
                    "same" => Some(true),
                    "different" => Some(false),
                    "none" => None,
                    _ => panic!("unknown SSH pin comparison '{pin}'"),
                };
                keymaker::policy::allow_ssh_identity(matched) == expected.parse::<bool>().unwrap()
            }
            ["ssh-auth", available, vault, runtime, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                keymaker::policy::allow_ssh_auth_route(flag(available), flag(vault), flag(runtime))
                    == flag(expected)
            }
            ["ssh-route", length, seen, same_authority, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                keymaker::policy::allow_ssh_route_step(
                    length.parse().unwrap(),
                    flag(seen),
                    flag(same_authority),
                ) == flag(expected)
            }
            ["ssh-forward", local, remote, expected] => {
                keymaker::policy::allow_ssh_forward_ports(
                    local.parse().unwrap(),
                    remote.parse().unwrap(),
                ) == expected.parse::<bool>().unwrap()
            }
            ["mosh-mode", tty, forwarding, fixed, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                keymaker::policy::allow_mosh_transport(flag(tty), flag(forwarding), flag(fixed))
                    == flag(expected)
            }
            ["mosh-ports", first, last, expected] => {
                keymaker::policy::allow_mosh_ports(first.parse().unwrap(), last.parse().unwrap())
                    == expected.parse::<bool>().unwrap()
            }
            ["cache-store", platform, store, expected] => {
                keymaker::cache::store_supported(platform, store)
                    == expected.parse::<bool>().unwrap()
            }
            ["cache", bound, age, refresh, max, limited, expected] => {
                let flag = |value: &str| value.parse::<bool>().unwrap();
                let time = |value: &str| value.parse::<u64>().unwrap();
                keymaker::cache::may_serve(
                    flag(bound),
                    time(age),
                    time(refresh),
                    time(max),
                    flag(limited),
                ) == flag(expected)
            }
            ["mutation", outcome, action] => {
                let outcome = match *outcome {
                    "confirmed" => MutationOutcome::Confirmed,
                    "failed-before-write" => MutationOutcome::FailedBeforeWrite,
                    "uncertain-timeout" => MutationOutcome::UncertainTimeout,
                    _ => panic!("unknown outcome '{outcome}'"),
                };
                let action = match *action {
                    "finish" => NextAction::Finish,
                    "refuse" => NextAction::ReportRefusal,
                    "stop" => NextAction::StopUnknownNoRetry,
                    _ => panic!("unknown action '{action}'"),
                };
                handle_mutation_outcome(outcome) == action
            }
            _ => false,
        };
        assert!(pass, "shared policy case {} failed: {line}", index + 1);
    }
}
