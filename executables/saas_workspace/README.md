# Team workspace: the first executable (EXE-SAAS-WORKSPACE, from blueprint BP-SAAS)

A paid team workspace that runs end to end, built only from this library's own systems. People sign up, confirm
their email, sign in, make a workspace, invite teammates as Readers or Editors, start a plan, pay (simulated),
write notes up to their plan's monthly limit, read the audit trail, export their own data, and the service reports
whether it is ready.

It is level 4 of the prebuild ladder: small actions make larger actions, those make full prebuilds (the systems in
`saas_templates/`), and full prebuilds make an executable you can run.

## Run it

```
cd executables/saas_workspace
python -m pip install -r requirements.txt
python -m saas_workspace            # http://127.0.0.1:8000/
```

Dev mode (the default) prints the mail it would send (verification and invitation codes) in the terminal, and adds a
"Simulate payment" button. No money moves and nothing leaves the machine. `SAAS_DEV_MODE=0` turns the simulator
route off. Data goes to `./data` (`--data DIR` or `SAAS_DATA_DIR` to change it). Secrets you do not set are made
once and kept in `DATA/secrets.json` (readable by its owner only on Linux and macOS), so a restart keeps sign-ins,
emailed codes and export links working; `SAAS_AUTH_SECRET_KEY`, `SAAS_JWT_SECRET`, `SAAS_WEBHOOK_SECRET`,
`SAAS_LINK_SECRET` and `SAAS_INTERNAL_TOKEN` override them and are never written there. The payment simulator keeps
its subscriptions in `DATA/payments_sim.db`, so a plan started before a restart can still be paid or cancelled.

Run the tests: `python -m pytest tests -q` (CI runs them on every change: the `executables` job).
`tests/test_e2e.py` proves the blueprint's checks; `tests/test_review_fixes.py` proves the fixes to PR 24's review.

## What it is made of

| Part | Library system | What it does here |
|---|---|---|
| Page | WEB-FRAMEWORK (AIR `prebuild:web:framework:v1`) | the one page: skip link, one main region, responsive |
| Who signed in | `auth_system` | sign-up, email code (a new one on request), password sign-in; this app keeps a server session in an HttpOnly cookie |
| Which workspace | `organizations_teams` | workspaces, invitations, roles (Owner, Editor = admin, Reader = member) |
| Who may act | `permissions_rbac` | each action's lowest role (`config.ACTIONS`); an action with no rule is denied |
| Audit | `audit_logging` | one audit file per workspace: action, result, time; the actor as a random reference |
| Your data | `data_export_compliance` | JSON or CSV export of your own records, behind a signed link that expires |
| Retries | `idempotency_keys` | an `Idempotency-Key` per write; a retry replays the first answer |
| Plans | `billing_subscriptions` | starts a subscription (against the payment simulator) |
| Paid access | `stripe_webhook_entitlements` | only a verified, in-order payment event changes a workspace's plan |
| Limits | `quotas_rate_limiting` | monthly note writes per workspace (`config.PLANS`), rate limits |
| Readiness | `health_checks` | `/health` (pass or fail only), `/health/ready` (per part, internal token) |

The joining code is `saas_workspace/workspace.py`; each workspace's own files are in `saas_workspace/tenant.py`.

## The blueprint's checks, and the test that proves each

| BP-SAAS step | Check | Test |
|---|---|---|
| 2 shell | one main region, a working skip link | `test_step2_page_has_one_main_region_and_a_skip_link` |
| 3 identity | expired, revoked and missing sessions get nothing; sign-out ends the session | `test_step3_identity_sessions_expire_and_sign_out_ends_them` |
| 4 membership | a nonmember or removed member cannot open the workspace | `test_step4_only_members_open_a_workspace` |
| 5 permissions | a Reader cannot edit; another tenant's admin sees nothing; a missing rule denies | `test_step5_roles_decide_who_may_act_and_a_missing_rule_denies` |
| 6 audit | events stay in their tenant and hold no emails, passwords or links | `test_step6_audit_trail_is_tenant_scoped_and_holds_no_secrets` |
| 7 data | same record names in two tenants stay apart; exports hold approved fields only | `test_step7_records_and_exports_stay_inside_their_tenant` |
| 8 retries | duplicates (also concurrent) have one effect; changed input is refused; tenants reuse labels | `test_step8_retries_have_one_effect_per_tenant` |
| 9-10 plans | unpaid, unknown, tampered, duplicate and stale events grant nothing; a cancelled or past-due plan loses paid features | `test_step9_10_only_a_verified_payment_grants_the_plan`, `test_step9_failed_renewal_removes_paid_features` |
| 11 limits | the last allowed request succeeds, the next is refused, a retry costs nothing, the other tenant is untouched | `test_step11_limits_count_once_and_stay_per_tenant` |
| 12 health | a lost dependency makes the service unready; the public answer shows nothing private | `test_step12_health_shows_unready_without_leaking_details` |
| - | cross-site requests are refused; `python -m saas_workspace` starts and answers | `test_cross_site_requests_are_refused`, `test_the_program_starts_and_answers` |

Step 1 (scope) is `saas_workspace/config.py`. Step 13 (a human reviews a tested release) is outside the code.

## Before going live (not done here)

- Payments: replace `payments_sim.SimulatedStripe` with the real provider and its webhook secret.
- Mail: wire a mailer (`Workspace._mail`); dev mode only prints.
- Exports: pass a real S3 client instead of `object_store.LocalObjectStore`.
- Put TLS in front and set `SAAS_SECURE_COOKIE=1`.
- One lock serializes requests: correct, not fast. Run one process per data folder.
- Slow clients are bounded (one read deadline per request, at most 64 connections at once), but a public listener
  still needs a proxy that limits clients.
- In the library but not wired here: two-factor sign-in, account deletion, OAuth sign-in.

Made 2026-12-18 by a Claude Code session from AIR records `prebuild:bp:saas:v1` and `decision:prebuild-ladder-rule-2026-12-18`.
Wiring it found one library bug, fixed in the same change: `idempotency_keys`' default clock was a number.
