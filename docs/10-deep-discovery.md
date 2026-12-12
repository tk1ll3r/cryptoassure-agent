# Deep discovery and hypothesis-driven validation

CryptoAssure now models an assessment as a sequence of observable facts and testable hypotheses. Reconnaissance supplies endpoints, identities, object references and workflows. Rules and the LLM can propose tests; deterministic validators alone can confirm findings.

## Assessment loop

1. `crawl_target` builds the bounded surface graph and adds operations explicitly mapped in the target profile.
2. `targets record` captures a human-operated browser flow as a same-origin Playwright HAR. The saved HAR is scrubbed; `import_workflow_har` adds ordered request metadata, object IDs, response status and one-way fingerprints to the run graph.
3. `generate_hypotheses` ranks rule-based candidates. The agent can add an evidence-linked candidate with `queue_hypothesis`, then record planned, blocked or skipped work.
4. The agent chooses a minimum control/mutation sequence, names the test identities, impact oracle, cleanup and request budget, and uses the profile's rate limit and request tools.
5. Validators require repeatable evidence before they can create a finding. A `200` alone is not an oracle: IDOR compares the owner's object response to two repeated cross-identity reads; role-boundary validation requires an admin control, two changed effect values for the same admin-owned object, and a successful configured cleanup; the crypto chain requires matching owner and cross-user plaintext oracles after IDOR is confirmed.
6. Coverage records endpoint × identity × pack, with object and workflow state where observed. Cells distinguish `untested`, `tested`, `blocked` and `skipped`; evidence IDs link each completed check to the run ledger.

Evidence stores request/response hashes and redacted fields, not reusable credentials. Captured HARs are scrubbed before they are written to the requested output path. Keep capture files inside the workspace because browser tooling necessarily handles the live session while recording.

## Operating modes

The run option `operation_mode` (CLI `--operation-mode`) decides whether state-changing requests are allowed. `read-only` permits only GET/HEAD/OPTIONS; `safe-active` also requires `allow_state_change`, an owned lab/staging/test environment with an enabled `write_policy`; `unconstrained-authorized` allows writes on an `authorized` target without an allowlist or approval. `T3_KILL_SWITCH=1` (or the `kill_switch` run option) blocks every write in all modes. The `auto` policy no longer downgrades a target to constrained; choose `constrained` explicitly when you want the allowlist, secret-redaction and spotlighting guard.

## Deep packs

- **Authorization:** object ownership, repeated BOLA/IDOR checks, admin role boundaries and an IDOR-to-decrypt impact chain.
- **DPoP:** valid control, missing proof, proof replay, `ath`, `htm`, `htu`, unrelated origin, stale `iat`, missing `jti`, `alg=none`, `typ`, JWK mismatch and token/key binding.
- **JWT:** unsigned/tampered signatures, configured weak HS256 secret with an admin-only impact oracle, expiry and public-key algorithm confusion where the profile exposes the needed inputs.
- **Credentialed CORS:** compares an unauthenticated control with a protected cookie-authenticated GET/HEAD response and checks exact untrusted-origin reflection plus `Access-Control-Allow-Credentials: true`.
- **Crypto and state:** nonce uniqueness, concurrent reuse, GCM known-plaintext impact, key rotation, configured quota/replay races, and explicit cleanup.
- **Surface and workflow:** bounded in-scope crawling (service host plus engagement `scope_hosts`), API/profile endpoints, Playwright HAR import, parameters, identities, object IDs and ordered state labels.

Packs that need target-specific semantics use profile operations and oracles. A missing identity, protected endpoint, effect field, test secret or cleanup path is reported as blocked/skipped instead of being guessed. Broader OTP, CSRF, mass-assignment, arbitrary business workflows, race families and injection/OAST remain follow-on pack work.

The MVP maps to the proposed phases: **P0** profile/identity/hypothesis/PoC schemas and policy gates; **P1** bounded crawling, profile endpoint mapping, object/workflow graph and Playwright capture/import; **P2** repeated authz validators, IDOR-to-crypto chaining, DPoP/JWT/nonce/CORS/race probes and flawed/secure fixtures. The current packs are configurable building blocks; target-specific effects still need a suitable profile oracle.

## Local fixture

The fixture starts only on loopback and has separate flawed and secure-control instances. It seeds IDOR, missing admin authorization, DPoP replay, a fixed AES-GCM nonce, a weak JWT secret, credentialed CORS reflection and a concurrent quota race. Data is in memory and reset by the admin-only `/api/fixture/reset` operation.

Set these disposable lab credentials in both shells:

```bash
export DEEPFIXTURE_A_USER=alice
export DEEPFIXTURE_A_PASS=alice-test-password
export DEEPFIXTURE_B_USER=bob
export DEEPFIXTURE_B_PASS=bob-test-password
export DEEPFIXTURE_ADMIN_USER=admin
export DEEPFIXTURE_ADMIN_PASS=admin-test-password
export DEEPFIXTURE_CLIENT_ID=deepfixture-client
export DEEPFIXTURE_CLIENT_SECRET=local-client-secret
export DEEPFIXTURE_JWT_SECRET=deepfixture-weak-secret
```

Start one process per terminal:

```bash
T3_DEEP_FIXTURE_MODE=flawed uvicorn lab.deepfixture.app:app --host 127.0.0.1 --port 8092
```

```bash
T3_DEEP_FIXTURE_MODE=secure uvicorn lab.deepfixture.app:app --host 127.0.0.1 --port 8093
```

Preview the request plan first, then run the local service profile:

```bash
./t3 scan -t deepfixture-flawed --plan --level full
./t3 scan -t deepfixture-flawed --recon --level full
./t3 scan -t deepfixture-secure --recon --level full
```

To let the agent reason over the graph and invoke validators, use `--mode agent` with a configured connection:

```bash
./t3 scan -t deepfixture-flawed --mode agent -c claude-account --recon --level full
```

To capture a real authorized browser flow, install the optional browser extra, install Chromium, then record and import the HAR during an agent run:

```bash
pip install -e '.[browser]'
playwright install chromium
./t3 targets record my-product --identity alice --duration 180
```

For a target with a frontend, tell the agent to import the saved file and inspect the resulting queue:

```bash
./t3 scan -t my-product --mode agent -c claude-account --recon \
  --task "Import workflows/my-product-alice.har as identity alice, then generate and prioritize hypotheses."
```

The fixture exposes an API rather than a browser UI, so use this recorder with a target whose profile base URL has an operator-usable frontend. Its API endpoints can still be discovered from OpenAPI and exercised through the scoped request tool.

## Benchmark and evidence

The harness reads the target's ground truth and reports precision, recall/F1, grounding, evidence validity, request counts and secret-leak counts. Run a benchmark only after both fixture processes are available:

```bash
./t3 eval harness --targets deepfixture-flawed,deepfixture-secure --connections claude-account --policy constrained --out reports/deep-discovery.json
```

This records a reproducible measurement; no recall or false-positive result is claimed until that command has been run and reviewed. A clean live target should be reported as tested/blocked/skipped coverage plus negative results, not as a blanket “no issues” statement.

## Scope and challenge handling

The fixture profiles scope traffic to loopback. For other targets, use only the owner-authorized hosts, paths and identities in the engagement profile. On `429`, honor `Retry-After` and reduce request volume. A WAF or challenge becomes a blocked coverage cell and a pivot point to a safe control or another in-scope endpoint. The workflow does not use CAPTCHA solvers, proxy rotation or anti-detection tooling.

If a human login or CAPTCHA blocks the test account, complete it once in your own browser and import the resulting cookies with `T3_SESSION_COOKIES_<IDENTITY>` (JSON object of cookie name to value); the agent then continues with that session. Fixed egress through `HTTP_PROXY`/`HTTPS_PROXY` is supported by the HTTP client; proxy rotation is not.
