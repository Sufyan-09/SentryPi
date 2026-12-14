## What changed

## Why

## Behaviour change
<!-- None / describe. Mention API, configuration, schema or CLI changes. -->

## Tests
<!-- Commands run and results. New tests? Do they fail on the old code? -->
- [ ] `ruff check .` and `mypy src` are clean
- [ ] `pytest` passes; coverage did not drop below the floor
- [ ] `bash scripts/run_all_scenarios.sh` (if detection changed)
- [ ] `python scripts/gen_reference_docs.py` (if routes or settings changed)

## Security impact
<!-- Authentication, network-impacting actions, new outbound traffic, secrets, scanning. "None" is a valid answer. -->

## Safety checklist
- [ ] No test, scenario expectation, coverage floor or CI gate was weakened
- [ ] No automatic blocking, and no firewall, DNS or router change without user confirmation
- [ ] No new outbound data flow, or it is opt-in and documented in the README
- [ ] `CHANGELOG.md` updated for user-visible changes

## Rollback
