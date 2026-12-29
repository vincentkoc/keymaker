# Keymaker development

- Changes to credential resolution, caching, or access policy must update the relevant Lean specifications, proofs, and shared Rust/Lean cases in the same change. Update the TLA+ model and TLC checks when the change affects state transitions or concurrency.
- Run the Lean build, axiom audit, shared policy cases, and affected TLC models before landing. Test the corresponding Rust behavior and qualify the actual OS credential store on every supported platform. Record gaps explicitly. A passing model does not verify the Rust implementation or the OS store.
- Use generic credential identifiers in public examples, fixtures, and release notes. Use synthetic credential values in tests and keep real credentials out of fixtures, release artifacts, logs, and review output.
